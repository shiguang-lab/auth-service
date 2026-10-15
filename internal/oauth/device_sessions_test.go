package oauth

import (
	"context"
	"encoding/json"
	"errors"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/shiguanglab/auth-service/internal/authorize"
	"github.com/shiguanglab/auth-service/internal/session"
	"github.com/shiguanglab/auth-service/internal/zitadel"
)

func enableDevicePolicy(h *harness) {
	policy := h.service.registry.clients[testClientID]
	policy.SessionPolicy = &session.Policy{Type: "device", IdleTimeoutSeconds: 30 * 24 * 60 * 60}
	policy.WebAppURL = "https://doc.shiguanglab.com"
	h.service.registry.clients[testClientID] = policy
}
func deviceTokens(t *testing.T, h *harness) TokenResponse {
	t.Helper()
	h.seedSession(t, "sess-1", testSubject, []string{testEntitle})
	verifier, challenge := pkcePair(t)
	req := defaultAuthorizeRequest(challenge)
	req.Scope = "web:session offline_access"
	code := queryParam(t, h.authorizeAndConsent(t, req, true), "code")
	tokens, err := h.service.ExchangeCode(context.Background(), code, testClientID, testRedirect, verifier)
	if err != nil {
		t.Fatal(err)
	}
	return tokens
}
func deviceCookie(t *testing.T, h *harness, tokens TokenResponse) (string, session.Session) {
	t.Helper()
	ctx := context.Background()
	ticket, err := h.service.CreateWebSessionTicket(ctx, tokens.AccessToken, "https://doc.shiguanglab.com/assets")
	if err != nil {
		t.Fatal(err)
	}
	consumed, err := h.service.ConsumeWebSessionTicket(ctx, queryParam(t, ticket.URL, "ticket"))
	if err != nil {
		t.Fatal(err)
	}
	value, err := h.sessions.Get(ctx, consumed.SessionCredential)
	if err != nil {
		t.Fatal(err)
	}
	return consumed.SessionCredential, value
}
func TestDevicePolicySurvivesBrowserExpiryAndSlidesOnlyOnUse(t *testing.T) {
	h := newHarness(t)
	enableDevicePolicy(h)
	ctx := context.Background()
	first := deviceTokens(t, h)
	original, err := h.sessions.Get(ctx, "sess-1")
	if err != nil {
		t.Fatal(err)
	}
	_, cookie := deviceCookie(t, h, first)
	if cookie.DeviceGrantCredential == "sess-1" || cookie.CredentialKind != session.CredentialKindDeviceSession {
		t.Fatal("device cookie reused browser credential")
	}
	if cookie.CredentialExpiresAt.Sub(h.clock()) != 15*time.Minute {
		t.Fatal("cookie is not short-lived")
	}
	h.advance(29 * 24 * time.Hour)
	second, err := h.service.Refresh(ctx, first.RefreshToken, testClientID, true)
	if err != nil {
		t.Fatalf("29 days unused: %v", err)
	}
	after, err := h.sessions.Get(ctx, "sess-1")
	if err != nil {
		t.Fatal(err)
	}
	if !after.LastSeenAt.Equal(original.LastSeenAt) || !after.CreatedAt.Equal(original.CreatedAt) {
		t.Fatal("device refresh changed browser lifecycle")
	}
	if _, err := h.service.sessionByID(ctx, "sess-1"); !errors.Is(err, ErrNoSession) {
		t.Fatalf("browser should have expired: %v", err)
	}
	h.advance(29 * 24 * time.Hour)
	third, err := h.service.Refresh(ctx, second.RefreshToken, testClientID, true)
	if err != nil {
		t.Fatalf("58 days since initial login, but only 29 idle: %v", err)
	}
	h.advance(30 * 24 * time.Hour)
	if _, err := h.service.Refresh(ctx, third.RefreshToken, testClientID, true); !errors.Is(err, ErrInvalidGrant) {
		t.Fatalf("exactly 30 idle days must expire: %v", err)
	}
}
func TestDeviceCookiesAreProductScopedAndNeverExtendDeviceGrant(t *testing.T) {
	h := newHarness(t)
	enableDevicePolicy(h)
	ctx := context.Background()
	token := deviceTokens(t, h)
	credential, cookie := deviceCookie(t, h, token)
	before, err := h.sessions.Get(ctx, cookie.DeviceGrantCredential)
	if err != nil {
		t.Fatal(err)
	}
	h.advance(10 * time.Minute)
	if _, err := h.service.ResolveDeviceSession(ctx, cookie, "doc.shiguanglab.com"); err != nil {
		t.Fatal(err)
	}
	after, err := h.sessions.Get(ctx, cookie.DeviceGrantCredential)
	if err != nil {
		t.Fatal(err)
	}
	if !after.LastSeenAt.Equal(before.LastSeenAt) || !after.CredentialExpiresAt.Equal(before.CredentialExpiresAt) {
		t.Fatal("background cookie checks kept device alive")
	}
	for _, host := range []string{"shiguanglab.com", "studio.plasmic.shiguanglab.com", "other.example"} {
		if _, err := h.service.ResolveDeviceSession(ctx, cookie, host); !errors.Is(err, session.ErrNotFound) {
			t.Fatalf("cookie accepted by %s: %v", host, err)
		}
	}
	for _, raw := range []string{credential, cookie.DeviceGrantCredential} {
		if _, err := h.service.sessionByID(ctx, raw); !errors.Is(err, ErrNoSession) {
			t.Fatal("device credential used as website SSO")
		}
	}
	h.advance(5 * time.Minute)
	if _, err := h.service.ResolveDeviceSession(ctx, cookie, "doc.shiguanglab.com"); !errors.Is(err, session.ErrNotFound) {
		t.Fatal("short cookie survived expiry")
	}
}
func TestExistingOAuthClientsAndOldRefreshTokensRetainBrowserLifetime(t *testing.T) {
	for _, enableAfterIssue := range []bool{false, true} {
		h := newHarness(t)
		token := deviceTokens(t, h)
		if enableAfterIssue {
			enableDevicePolicy(h)
		}
		h.advance(13 * time.Hour)
		if _, err := h.service.Refresh(context.Background(), token.RefreshToken, testClientID, true); !errors.Is(err, ErrInvalidGrant) {
			t.Fatalf("legacy token gained device lifetime: %v", err)
		}
	}
	// Even an opted-in client's old App, which only requests web:session, retains its existing flow.
	h := newHarness(t)
	enableDevicePolicy(h)
	h.seedSession(t, "sess-1", testSubject, []string{testEntitle})
	verifier, challenge := pkcePair(t)
	req := defaultAuthorizeRequest(challenge)
	req.Scope = "web:session"
	code := queryParam(t, h.authorizeAndConsent(t, req, true), "code")
	token, err := h.service.ExchangeCode(context.Background(), code, testClientID, testRedirect, verifier)
	if err != nil {
		t.Fatal(err)
	}
	credential, _ := deviceCookie(t, h, token)
	if credential != "sess-1" || token.RefreshToken != "" {
		t.Fatal("old App flow changed")
	}
}
func TestDeviceRevocationAndReplayDoNotRevokeBrowser(t *testing.T) {
	for _, mode := range []string{"revoke", "replay", "logout", "wrong-client"} {
		t.Run(mode, func(t *testing.T) {
			h := newHarness(t)
			enableDevicePolicy(h)
			ctx := context.Background()
			token := deviceTokens(t, h)
			_, cookie := deviceCookie(t, h, token)
			switch mode {
			case "revoke":
				if err := h.service.Revoke(ctx, token.RefreshToken); err != nil {
					t.Fatal(err)
				}
			case "logout":
				if err := h.service.RevokeDeviceSession(ctx, cookie); err != nil {
					t.Fatal(err)
				}
			case "wrong-client":
				if _, err := h.service.Refresh(ctx, token.RefreshToken, "other-client", true); !errors.Is(err, ErrInvalidGrant) {
					t.Fatal(err)
				}
			case "replay":
				if _, err := h.service.Refresh(ctx, token.RefreshToken, testClientID, true); err != nil {
					t.Fatal(err)
				}
				if _, err := h.service.Refresh(ctx, token.RefreshToken, testClientID, true); !errors.Is(err, ErrInvalidGrant) {
					t.Fatal(err)
				}
			}
			if _, err := h.service.ResolveDeviceSession(ctx, cookie, "doc.shiguanglab.com"); !errors.Is(err, session.ErrNotFound) {
				t.Fatal("revoked device cookie still works")
			}
			if _, err := h.service.sessionByID(ctx, "sess-1"); err != nil {
				t.Fatalf("device action revoked browser: %v", err)
			}
		})
	}
}

type failingDeviceDirectory struct {
	err   error
	state string
}

func (d failingDeviceDirectory) GetUserByID(context.Context, string) (zitadel.User, error) {
	return zitadel.User{State: d.state}, d.err
}
func TestDeviceRefreshPreservesCredentialOnDirectoryOutageAndRejectsDisabledUser(t *testing.T) {
	h := newHarness(t)
	enableDevicePolicy(h)
	ctx := context.Background()
	token := deviceTokens(t, h)
	outage := errors.New("directory unavailable")
	h.service.WithDeviceDirectory(failingDeviceDirectory{err: outage})
	if _, err := h.service.Refresh(ctx, token.RefreshToken, testClientID, true); !errors.Is(err, outage) {
		t.Fatal(err)
	}
	h.service.WithDeviceDirectory(failingDeviceDirectory{state: "USER_STATE_ACTIVE"})
	next, err := h.service.Refresh(ctx, token.RefreshToken, testClientID, true)
	if err != nil {
		t.Fatalf("outage consumed credential: %v", err)
	}
	h.service.WithDeviceDirectory(failingDeviceDirectory{state: "USER_STATE_INACTIVE"})
	if _, err := h.service.Refresh(ctx, next.RefreshToken, testClientID, true); !errors.Is(err, ErrInvalidGrant) {
		t.Fatal("inactive user refreshed")
	}
}
func TestGatewayAcceptsDeviceCookieOnlyForRegisteredProduct(t *testing.T) {
	h := newHarness(t)
	enableDevicePolicy(h)
	ctx := context.Background()
	token := deviceTokens(t, h)
	credential, cookie := deviceCookie(t, h, token)
	gateway := authorize.NewService(h.sessions, testSigner, testCookieName, 12*time.Hour, 7*24*time.Hour).WithDeviceSessions(h.service)
	req := authorize.Request{Cookie: cookieFor(credential), Host: "doc.shiguanglab.com", ProductID: "asset-hub", Audience: "asset-hub-api", RequiredEntitlements: []string{testEntitle}}
	if result := gateway.Decide(ctx, req); !result.Allow {
		t.Fatalf("product cookie denied: %#v", result)
	}
	req.Host = "shiguanglab.com"
	if result := gateway.Decide(ctx, req); result.Allow {
		t.Fatal("device cookie accepted by Website")
	}
	req.Host = "doc.shiguanglab.com"
	req.Cookie = cookieFor(cookie.DeviceGrantCredential)
	if result := gateway.Decide(ctx, req); result.Allow {
		t.Fatal("raw device grant accepted as cookie")
	}
	req.Cookie = cookieFor("sess-1")
	req.Host = "shiguanglab.com"
	if result := gateway.Decide(ctx, req); !result.Allow {
		t.Fatal("normal browser cookie changed")
	}
	policy := h.service.registry.clients[testClientID]
	policy.SessionPolicy = nil
	h.service.registry.clients[testClientID] = policy
	req.Cookie = cookieFor(credential)
	req.Host = "doc.shiguanglab.com"
	if result := gateway.Decide(ctx, req); result.Allow {
		t.Fatal("disabled device policy still authorizes")
	}
}

func TestBackgroundRefreshCanRestoreShortCookiesButCannotKeepDeviceLoggedIn(t *testing.T) {
	h := newHarness(t)
	enableDevicePolicy(h)
	ctx := context.Background()
	first := deviceTokens(t, h)
	_, cookie := deviceCookie(t, h, first)
	before, err := h.sessions.Get(ctx, cookie.DeviceGrantCredential)
	if err != nil {
		t.Fatal(err)
	}
	h.advance(29 * 24 * time.Hour)
	second, err := h.service.Refresh(ctx, first.RefreshToken, testClientID, false)
	if err != nil {
		t.Fatal(err)
	}
	_, short := deviceCookie(t, h, second)
	if short.CredentialExpiresAt.Sub(h.clock()) != 15*time.Minute {
		t.Fatal("background work did not get a short session")
	}
	after, err := h.sessions.Get(ctx, cookie.DeviceGrantCredential)
	if err != nil {
		t.Fatal(err)
	}
	if !after.LastSeenAt.Equal(before.LastSeenAt) || !after.CredentialExpiresAt.Equal(before.CredentialExpiresAt) {
		t.Fatal("background work extended device inactivity")
	}
	stored, err := h.oauthStore.Refresh(ctx, hashToken(second.RefreshToken))
	if err != nil {
		t.Fatal(err)
	}
	if !h.oauthStore.refresh[stored.TokenHash].expiresAt.Equal(before.CredentialExpiresAt) {
		t.Fatal("background rotation extended refresh credential expiry")
	}
	h.advance(24 * time.Hour)
	if _, err := h.service.Refresh(ctx, second.RefreshToken, testClientID, false); !errors.Is(err, ErrInvalidGrant) {
		t.Fatalf("background rotations kept device alive after 30 days: %v", err)
	}
}

func TestDeviceHTTPContractPreservesInactiveDeadlineAndSetsShortCookie(t *testing.T) {
	h := newHarness(t)
	enableDevicePolicy(h)
	ctx := context.Background()
	first := deviceTokens(t, h)
	_, cookie := deviceCookie(t, h, first)
	initial, err := h.sessions.Get(ctx, cookie.DeviceGrantCredential)
	if err != nil {
		t.Fatal(err)
	}
	handler := NewHandler(h.service, nil)
	refresh := func(token string, active bool) TokenResponse {
		t.Helper()
		form := url.Values{"grant_type": {"refresh_token"}, "client_id": {testClientID}, "refresh_token": {token}}
		if active {
			form.Set("user_activity", "true")
		}
		req := httptest.NewRequest("POST", "https://shiguanglab.com/oauth/token", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		res := httptest.NewRecorder()
		handler.Token(res, req)
		if res.Code != 200 {
			t.Fatalf("refresh status %d", res.Code)
		}
		var response struct {
			Access  string `json:"access_token"`
			Refresh string `json:"refresh_token"`
		}
		if err := json.Unmarshal(res.Body.Bytes(), &response); err != nil {
			t.Fatal(err)
		}
		return TokenResponse{AccessToken: response.Access, RefreshToken: response.Refresh}
	}
	h.advance(24 * time.Hour)
	second := refresh(first.RefreshToken, false)
	after, err := h.sessions.Get(ctx, cookie.DeviceGrantCredential)
	if err != nil {
		t.Fatal(err)
	}
	if !after.CredentialExpiresAt.Equal(initial.CredentialExpiresAt) {
		t.Fatal("HTTP default refresh renewed inactivity")
	}
	h.advance(24 * time.Hour)
	third := refresh(second.RefreshToken, true)
	after, err = h.sessions.Get(ctx, cookie.DeviceGrantCredential)
	if err != nil {
		t.Fatal(err)
	}
	if !after.LastSeenAt.Equal(h.clock()) || !after.CredentialExpiresAt.Equal(h.clock().Add(30*24*time.Hour)) {
		t.Fatal("HTTP foreground use did not update device activity")
	}
	ticket, err := h.service.CreateWebSessionTicket(ctx, third.AccessToken, "https://doc.shiguanglab.com/")
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest("GET", ticket.URL, nil)
	res := httptest.NewRecorder()
	handler.WebSession(res, req)
	cookies := res.Result().Cookies()
	if res.Code != 302 || len(cookies) != 1 || cookies[0].MaxAge != 900 || !cookies[0].HttpOnly || !cookies[0].Secure {
		t.Fatalf("invalid short session cookie: status=%d cookies=%#v", res.Code, cookies)
	}
}
