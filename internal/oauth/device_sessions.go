package oauth

import (
	"context"
	"errors"
	"net/url"
	"time"

	"github.com/shiguanglab/auth-service/internal/session"
	"github.com/shiguanglab/auth-service/internal/zitadel"
)

type deviceDirectory interface {
	GetUserByID(context.Context, string) (zitadel.User, error)
}

func (s *Service) WithDeviceDirectory(directory deviceDirectory) *Service {
	s.deviceDirectory = directory
	return s
}

// Only new consent can create a device grant. Existing refresh tokens retain
// their browser-session semantics even when the client's policy changes.
func (s *Service) issueForSession(ctx context.Context, policy ClientPolicy, claims claimSet) (TokenResponse, error) {
	if policy.SessionPolicy == nil || !containsString(claims.Scope, ScopeOfflineAccess) {
		return s.issue(ctx, policy, claims)
	}
	value, err := s.sessionByID(ctx, claims.SessionCredential)
	if err != nil {
		return TokenResponse{}, err
	}
	credential, err := randomToken(32)
	if err != nil {
		return TokenResponse{}, err
	}
	sid, err := randomToken(32)
	if err != nil {
		return TokenResponse{}, err
	}
	now := s.now()
	value.AssertionSessionID = sid
	value.CreatedAt, value.LastSeenAt = now, now
	value.CredentialKind = session.CredentialKindDeviceGrant
	value.DeviceClientID = policy.ClientID
	value.CredentialExpiresAt = now.Add(policy.SessionPolicy.IdleTTL())
	// Device logout must not delete the browser's upstream SSO session.
	value.UpstreamSessionID, value.UpstreamSessionToken = "", ""
	if err := s.sessions.Put(ctx, credential, value); err != nil {
		return TokenResponse{}, err
	}
	claims.SessionID, claims.SessionCredential = sid, ""
	claims.DeviceGrantCredential = credential
	claims.DeviceExpiresAt = value.CredentialExpiresAt
	tokens, err := s.issue(ctx, policy, claims)
	if err != nil {
		_ = s.sessions.Revoke(ctx, credential, now)
	}
	return tokens, err
}

func (s *Service) deviceGrant(ctx context.Context, credential string, policy ClientPolicy) (session.Session, error) {
	if credential == "" || policy.SessionPolicy == nil {
		return session.Session{}, ErrInvalidGrant
	}
	value, err := s.sessions.Get(ctx, credential)
	if err != nil {
		if errors.Is(err, session.ErrNotFound) {
			return session.Session{}, ErrInvalidGrant
		}
		return session.Session{}, err
	}
	now := s.now()
	if value.CredentialKind != session.CredentialKindDeviceGrant || value.DeviceClientID != policy.ClientID ||
		value.Subject == "" || value.AssertionSessionID == "" || !value.RevokedAt.IsZero() ||
		!now.Before(value.CredentialExpiresAt) || !now.Before(value.LastSeenAt.Add(policy.SessionPolicy.IdleTTL())) {
		return session.Session{}, ErrInvalidGrant
	}
	return value, nil
}

func (s *Service) refreshDeviceGrant(ctx context.Context, credential string, policy ClientPolicy, userActivity bool) (session.Session, error) {
	value, err := s.deviceGrant(ctx, credential, policy)
	if err != nil {
		return session.Session{}, err
	}
	if s.deviceDirectory != nil {
		user, err := s.deviceDirectory.GetUserByID(ctx, value.Subject)
		if err != nil {
			var apiError *zitadel.APIError
			if errors.As(err, &apiError) && apiError.StatusCode == 404 {
				_ = s.sessions.Revoke(ctx, credential, s.now())
				return session.Session{}, ErrInvalidGrant
			}
			return session.Session{}, err
		}
		if user.State != "USER_STATE_ACTIVE" && user.State != "STATE_ACTIVE" {
			_ = s.sessions.Revoke(ctx, credential, s.now())
			return session.Session{}, ErrInvalidGrant
		}
	}
	if !userActivity {
		return value, nil
	}
	value, err = s.sessions.TouchDeviceGrant(ctx, credential, policy.ClientID, s.now(), policy.SessionPolicy.IdleTTL())
	if errors.Is(err, session.ErrNotFound) {
		return session.Session{}, ErrInvalidGrant
	}
	return value, err
}

func (s *Service) createDeviceSession(ctx context.Context, credential string, policy ClientPolicy) (string, error) {
	value, err := s.deviceGrant(ctx, credential, policy)
	if err != nil {
		return "", err
	}
	cookie, err := randomToken(32)
	if err != nil {
		return "", err
	}
	now := s.now()
	value.CredentialKind = session.CredentialKindDeviceSession
	value.DeviceGrantCredential = credential
	value.CreatedAt, value.LastSeenAt = now, now
	value.CredentialExpiresAt = now.Add(policy.AccessTTL)
	if err := s.sessions.Put(ctx, cookie, value); err != nil {
		return "", err
	}
	return cookie, nil
}

// Cookie checks never extend the device's inactivity deadline. Product cookies
// cannot authorize another product, the Website, or a new OAuth consent.
func (s *Service) ResolveDeviceSession(ctx context.Context, value session.Session, host string) (session.Session, error) {
	policy, ok := s.registry.Client(value.DeviceClientID)
	if !ok || value.CredentialKind != session.CredentialKindDeviceSession || !value.RevokedAt.IsZero() || !s.now().Before(value.CredentialExpiresAt) {
		return session.Session{}, session.ErrNotFound
	}
	base, err := url.Parse(policy.WebAppURL)
	if err != nil || host != base.Host {
		return session.Session{}, session.ErrNotFound
	}
	grant, err := s.deviceGrant(ctx, value.DeviceGrantCredential, policy)
	if errors.Is(err, ErrInvalidGrant) {
		return session.Session{}, session.ErrNotFound
	}
	if err != nil {
		return session.Session{}, err
	}
	if grant.Subject != value.Subject || grant.AssertionSessionID != value.AssertionSessionID {
		return session.Session{}, session.ErrNotFound
	}
	return value, nil
}

func (s *Service) RevokeDeviceSession(ctx context.Context, value session.Session) error {
	if value.CredentialKind != session.CredentialKindDeviceSession {
		return session.ErrNotFound
	}
	return s.revokeDeviceGrant(ctx, value.DeviceGrantCredential)
}

func (s *Service) revokeDeviceGrant(ctx context.Context, credential string) error {
	if credential == "" {
		return nil
	}
	err := s.sessions.Revoke(ctx, credential, s.now())
	if errors.Is(err, session.ErrNotFound) {
		return nil
	}
	return err
}

func (s *Service) webSessionMaxAge(value session.Session) int {
	if value.CredentialKind == session.CredentialKindDeviceSession {
		return int(value.CredentialExpiresAt.Sub(s.now()) / time.Second)
	}
	return int(s.absoluteTTL / time.Second)
}
