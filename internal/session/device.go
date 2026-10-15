package session

import (
	"context"
	"errors"
	"time"
)

const (
	CredentialKindDeviceGrant   = "device_grant"
	CredentialKindDeviceSession = "device_session"
)

var ErrDeviceSessionUnavailable = errors.New("device session unavailable")

// Policy is an opt-in OAuth client policy. A missing policy retains browser-session semantics.
type Policy struct {
	Type               string `json:"type"`
	IdleTimeoutSeconds int64  `json:"idleTimeoutSeconds"`
}

func (p Policy) Validate() error {
	if p.Type != "device" || p.IdleTimeoutSeconds <= 0 || p.IdleTimeoutSeconds > 90*24*60*60 {
		return errors.New("sessionPolicy must be device with idleTimeoutSeconds between 1 and 7776000")
	}
	return nil
}

func (p Policy) IdleTTL() time.Duration { return time.Duration(p.IdleTimeoutSeconds) * time.Second }

// DeviceSessions resolves short-lived product cookies against independent device grants.
type DeviceSessions interface {
	ResolveDeviceSession(context.Context, Session, string) (Session, error)
	RevokeDeviceSession(context.Context, Session) error
}

func touchDevice(value Session, clientID string, now time.Time, ttl time.Duration) (Session, error) {
	if value.CredentialKind != CredentialKindDeviceGrant || value.DeviceClientID != clientID ||
		!value.RevokedAt.IsZero() || !now.Before(value.CredentialExpiresAt) || ttl <= 0 {
		return Session{}, ErrNotFound
	}
	if now.After(value.LastSeenAt) {
		value.LastSeenAt = now
		value.CredentialExpiresAt = now.Add(ttl)
	}
	return value, nil
}
