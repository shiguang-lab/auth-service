package login

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/shiguanglab/auth-service/internal/session"
)

type loginDeviceSessions struct {
	err     error
	revoked bool
}

func (d *loginDeviceSessions) ResolveDeviceSession(_ context.Context, value session.Session, host string) (session.Session, error) {
	if d.err != nil {
		return session.Session{}, d.err
	}
	if host != "reader.example" || d.revoked {
		return session.Session{}, session.ErrNotFound
	}
	return value, nil
}
func (d *loginDeviceSessions) RevokeDeviceSession(context.Context, session.Session) error {
	d.revoked = true
	return nil
}

type deviceLogoutUpstream struct {
	zitadelSessionClient
	deletions int
}

func (c *deviceLogoutUpstream) DeleteSession(context.Context, string, string) error {
	c.deletions++
	return nil
}
func TestDeviceSessionInspectionAndLogoutLeaveBrowserSessionIntact(t *testing.T) {
	svc, _, upstream, store := newDirectLoginTestService()
	ctx := context.Background()
	now := time.Now().UTC()
	device := &loginDeviceSessions{}
	svc.WithDeviceSessions(device)
	recorder := &deviceLogoutUpstream{zitadelSessionClient: upstream}
	svc.zitadel = recorder
	svc.cfg.AllowedReturnOrigins = append(svc.cfg.AllowedReturnOrigins, "https://reader.example")
	browser := session.Session{Subject: "user", CreatedAt: now, LastSeenAt: now, AuthenticationTime: now, AssertionSessionID: "browser", UpstreamSessionID: "upstream-browser"}
	if err := store.Put(ctx, "browser", browser); err != nil {
		t.Fatal(err)
	}
	cookie := browser
	cookie.CredentialKind = session.CredentialKindDeviceSession
	cookie.DeviceGrantCredential = "grant"
	cookie.CredentialExpiresAt = now.Add(15 * time.Minute)
	if err := store.Put(ctx, "device-cookie", cookie); err != nil {
		t.Fatal(err)
	}
	request := func(method, path, credential, host string) *http.Request {
		req := httptest.NewRequest(method, "https://"+host+path, nil)
		req.AddCookie(&http.Cookie{Name: svc.cfg.SessionCookieName, Value: credential})
		req.Header.Set("Origin", "https://"+host)
		return req
	}
	for _, host := range []string{"reader.example", "shiguanglab.com"} {
		res := httptest.NewRecorder()
		svc.Session(res, request("GET", "/api/auth/session", "device-cookie", host))
		want := 200
		if host != "reader.example" {
			want = 401
		}
		if res.Code != want {
			t.Fatalf("%s: %d", host, res.Code)
		}
	}
	res := httptest.NewRecorder()
	svc.Logout(res, request("POST", "/api/auth/logout", "device-cookie", "reader.example"))
	if res.Code != 200 || !device.revoked || recorder.deletions != 0 {
		t.Fatalf("device logout altered upstream SSO: %d, %#v", res.Code, recorder)
	}
	stored, err := store.Get(ctx, "browser")
	if err != nil || !stored.RevokedAt.IsZero() {
		t.Fatal("browser revoked by device logout")
	}
	res = httptest.NewRecorder()
	svc.Session(res, request("GET", "/api/auth/session", "browser", "shiguanglab.com"))
	if res.Code != 200 {
		t.Fatal("browser no longer authenticated")
	}
	res = httptest.NewRecorder()
	svc.Logout(res, request("POST", "/api/auth/logout", "browser", "shiguanglab.com"))
	if res.Code != 200 || recorder.deletions != 1 {
		t.Fatal("normal browser logout changed")
	}
}
func TestDeviceDependencyFailureIsServiceUnavailable(t *testing.T) {
	svc, _, _, store := newDirectLoginTestService()
	svc.WithDeviceSessions(&loginDeviceSessions{err: errors.New("grant store unavailable")})
	if err := store.Put(context.Background(), "device", session.Session{CredentialKind: session.CredentialKindDeviceSession}); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest("GET", "https://reader.example/api/auth/session", nil)
	req.AddCookie(&http.Cookie{Name: svc.cfg.SessionCookieName, Value: "device"})
	res := httptest.NewRecorder()
	svc.Session(res, req)
	if res.Code != 503 {
		t.Fatalf("device outage reported as sign-out: %d %s", res.Code, res.Body.String())
	}
}
