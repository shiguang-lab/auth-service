package login

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/shiguanglab/auth-service/internal/session"
)

type logoutFaultStore struct {
	session.Store
	getErr, revokeErr error
	revocations       int
	writeThenFail     bool
}

func (s *logoutFaultStore) Get(ctx context.Context, id string) (session.Session, error) {
	if s.getErr != nil {
		return session.Session{}, s.getErr
	}
	return s.Store.Get(ctx, id)
}
func (s *logoutFaultStore) Revoke(ctx context.Context, id string, at time.Time) error {
	s.revocations++
	if s.writeThenFail {
		if err := s.Store.Revoke(ctx, id, at); err != nil {
			return err
		}
		return errors.New("isolated lost write acknowledgement")
	}
	if s.revokeErr != nil {
		return s.revokeErr
	}
	return s.Store.Revoke(ctx, id, at)
}

func TestLogoutRetryAfterUncertainRevocation(t *testing.T) {
	service, _, _, memory := newDirectLoginTestService()
	now := time.Now().UTC()
	if err := memory.Put(context.Background(), "current", session.Session{Subject: "current", CreatedAt: now, LastSeenAt: now}); err != nil {
		t.Fatal(err)
	}
	store := &logoutFaultStore{Store: memory, writeThenFail: true}
	service.sessions = store
	invoke := func() *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/api/auth/logout", nil)
		req.Header.Set("Origin", service.cfg.PublicOrigin)
		req.AddCookie(&http.Cookie{Name: service.cfg.SessionCookieName, Value: "current"})
		res := httptest.NewRecorder()
		service.Logout(res, req)
		return res
	}
	first := invoke()
	if first.Code != http.StatusServiceUnavailable || len(first.Result().Cookies()) != 0 {
		t.Fatal("uncertain revocation lost its retry cookie")
	}
	second := invoke()
	if second.Code != http.StatusOK || store.revocations != 1 || len(second.Result().Cookies()) != 1 {
		t.Fatal("retry did not acknowledge the already revoked session")
	}
}

type logoutRoleOutage struct{ calls int }

func (r *logoutRoleOutage) Refresh(context.Context, string, session.Session) (session.Session, error) {
	r.calls++
	return session.Session{}, errors.New("isolated role service failure")
}

func TestLogoutPreservesRetryOnStoreFailure(t *testing.T) {
	for _, stage := range []string{"get", "revoke"} {
		t.Run(stage, func(t *testing.T) {
			service, _, _, memory := newDirectLoginTestService()
			now := time.Now().UTC()
			for _, id := range []string{"current", "other"} {
				if err := memory.Put(context.Background(), id, session.Session{Subject: id, CreatedAt: now, LastSeenAt: now}); err != nil {
					t.Fatal(err)
				}
			}
			store := &logoutFaultStore{Store: memory}
			service.sessions = store
			if stage == "get" {
				store.getErr = errors.New("private-store-address-and-credential")
			} else {
				store.revokeErr = errors.New("private-store-address-and-credential")
			}
			invoke := func() *httptest.ResponseRecorder {
				req := httptest.NewRequest(http.MethodPost, "/api/auth/logout", nil)
				req.Header.Set("Origin", service.cfg.PublicOrigin)
				req.AddCookie(&http.Cookie{Name: service.cfg.SessionCookieName, Value: "current"})
				res := httptest.NewRecorder()
				service.Logout(res, req)
				return res
			}
			failed := invoke()
			if failed.Code != http.StatusServiceUnavailable || len(failed.Result().Cookies()) != 0 || strings.Contains(failed.Body.String(), "private-store") {
				t.Fatalf("failed logout status=%d body=%s cookies=%v", failed.Code, failed.Body.String(), failed.Result().Cookies())
			}
			original, _ := memory.Get(context.Background(), "current")
			if !original.RevokedAt.IsZero() {
				t.Fatal("failed operation changed session")
			}
			store.getErr, store.revokeErr = nil, nil
			success := invoke()
			if success.Code != http.StatusOK || !strings.Contains(success.Body.String(), `"redirect":"/"`) || len(success.Result().Cookies()) != 1 || success.Result().Cookies()[0].MaxAge != -1 {
				t.Fatalf("retry=%d %s", success.Code, success.Body.String())
			}
			current, _ := memory.Get(context.Background(), "current")
			other, _ := memory.Get(context.Background(), "other")
			if current.RevokedAt.IsZero() || !other.RevokedAt.IsZero() {
				t.Fatal("session revocation boundary failed")
			}
			if replay := invoke(); replay.Code != http.StatusOK {
				t.Fatalf("replay=%d", replay.Code)
			}
		})
	}
}

func TestLogoutDoesNotDependOnRoleRefresh(t *testing.T) {
	service, _, _, memory := newDirectLoginTestService()
	now := time.Now().UTC()
	if err := memory.Put(context.Background(), "current", session.Session{Subject: "current", CreatedAt: now, LastSeenAt: now}); err != nil {
		t.Fatal(err)
	}
	refresher := &logoutRoleOutage{}
	service.roleRefresher = refresher
	req := httptest.NewRequest(http.MethodPost, "/api/auth/logout", nil)
	req.Header.Set("Origin", service.cfg.PublicOrigin)
	req.AddCookie(&http.Cookie{Name: service.cfg.SessionCookieName, Value: "current"})
	res := httptest.NewRecorder()
	service.Logout(res, req)
	value, _ := memory.Get(context.Background(), "current")
	if res.Code != http.StatusOK || value.RevokedAt.IsZero() || refresher.calls != 0 {
		t.Fatalf("logout=%d revoked=%v role-calls=%d", res.Code, !value.RevokedAt.IsZero(), refresher.calls)
	}
}

func TestLogoutRejectsAmbiguousCookiesAndForeignOrigin(t *testing.T) {
	for _, mode := range []string{"duplicate", "foreign"} {
		t.Run(mode, func(t *testing.T) {
			service, _, _, memory := newDirectLoginTestService()
			store := &logoutFaultStore{Store: memory}
			service.sessions = store
			req := httptest.NewRequest(http.MethodPost, "/api/auth/logout", nil)
			req.Header.Set("Origin", service.cfg.PublicOrigin)
			req.AddCookie(&http.Cookie{Name: service.cfg.SessionCookieName, Value: "one"})
			expected := http.StatusBadRequest
			if mode == "duplicate" {
				req.AddCookie(&http.Cookie{Name: service.cfg.SessionCookieName, Value: "two"})
			} else {
				req.Header.Set("Origin", "https://foreign.invalid")
				expected = http.StatusForbidden
			}
			res := httptest.NewRecorder()
			service.Logout(res, req)
			if res.Code != expected || store.revocations != 0 || len(res.Result().Cookies()) != 0 {
				t.Fatalf("status=%d revocations=%d", res.Code, store.revocations)
			}
		})
	}
}

func TestLogoutMissingOrExpiredCookieIsIdempotent(t *testing.T) {
	for _, id := range []string{"", "gone"} {
		service, _, _, _ := newDirectLoginTestService()
		req := httptest.NewRequest(http.MethodPost, "/api/auth/logout", nil)
		req.Header.Set("Origin", service.cfg.PublicOrigin)
		if id != "" {
			req.AddCookie(&http.Cookie{Name: service.cfg.SessionCookieName, Value: id})
		}
		res := httptest.NewRecorder()
		service.Logout(res, req)
		if res.Code != http.StatusOK {
			t.Fatalf("logout=%d", res.Code)
		}
	}
}
