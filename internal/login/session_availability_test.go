package login

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/shiguanglab/auth-service/internal/session"
)

type sessionTouchFault struct{ session.Store }

func (s sessionTouchFault) Update(context.Context, string, string, session.Changes) (session.Session, error) {
	return session.Session{}, errors.New("private-store-address-and-credential")
}

func TestSessionDistinguishesUnavailableFromUnauthenticated(t *testing.T) {
	for _, mode := range []string{"healthy", "missing", "no-cookie", "revoked", "expired", "store-read", "idle-write", "roles"} {
		t.Run(mode, func(t *testing.T) {
			service, _, _, store := newDirectLoginTestService()
			now := time.Now().UTC()
			value := session.Session{Subject: "actor", CreatedAt: now, LastSeenAt: now}
			switch mode {
			case "revoked":
				value.RevokedAt = now
			case "expired":
				value.CreatedAt = now.Add(-8 * 24 * time.Hour)
			case "idle-write":
				value.LastSeenAt = now.Add(-10 * time.Minute)
			}
			if mode != "missing" {
				if err := store.Put(context.Background(), "current", value); err != nil {
					t.Fatal(err)
				}
			}
			switch mode {
			case "store-read":
				service.sessions = &logoutFaultStore{Store: store, getErr: errors.New("private-store-address-and-credential")}
			case "idle-write":
				service.sessions = sessionTouchFault{store}
			case "roles":
				service.roleRefresher = &logoutRoleOutage{}
			}
			request := httptest.NewRequest(http.MethodGet, "/api/auth/session", nil)
			if mode != "no-cookie" {
				request.AddCookie(&http.Cookie{Name: service.cfg.SessionCookieName, Value: "current"})
			}
			response := httptest.NewRecorder()
			service.Session(response, request)
			var body map[string]any
			if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
				t.Fatal(err)
			}
			switch mode {
			case "store-read", "idle-write", "roles":
				if response.Code != 503 || len(body) != 1 || body["error"] != "session_unavailable" {
					t.Fatalf("unavailable response=%d %s", response.Code, response.Body.String())
				}
			case "healthy":
				if response.Code != 200 || body["authenticated"] != true {
					t.Fatal("healthy session denied")
				}
			default:
				if response.Code != 401 || len(body) != 1 || body["authenticated"] != false {
					t.Fatal("invalid session must remain unauthenticated")
				}
			}
			if response.Header().Get("Cache-Control") != "no-store" || len(response.Result().Cookies()) != 0 {
				t.Fatal("session discovery must not cache or discard retry cookies")
			}
		})
	}
}
