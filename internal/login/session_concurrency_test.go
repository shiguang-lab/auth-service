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

type revokeBeforeTouchStore struct{ session.Store }

func (s revokeBeforeTouchStore) Update(ctx context.Context, id, subject string, changes session.Changes) (session.Session, error) {
	if err := s.Store.Revoke(ctx, id, time.Now().UTC()); err != nil {
		return session.Session{}, err
	}
	return s.Store.Update(ctx, id, subject, changes)
}

func TestIdleTouchRejectsConcurrentLogout(t *testing.T) {
	service, _, _, store := newDirectLoginTestService()
	now := time.Now().UTC()
	if err := store.Put(context.Background(), "idle-race", session.Session{Subject: "actor", CreatedAt: now.Add(-time.Hour), LastSeenAt: now.Add(-10 * time.Minute)}); err != nil {
		t.Fatal(err)
	}
	service.sessions = revokeBeforeTouchStore{store}
	request := httptest.NewRequest(http.MethodGet, "/api/auth/session", nil)
	request.AddCookie(&http.Cookie{Name: service.cfg.SessionCookieName, Value: "idle-race"})
	value, id, err := service.currentSession(request)
	if !errors.Is(err, session.ErrNotFound) || id != "" || value.Subject != "" {
		t.Fatalf("revoked session accepted during idle touch: id=%q err=%v", id, err)
	}
	stored, err := store.Get(context.Background(), "idle-race")
	if err != nil || stored.RevokedAt.IsZero() || !stored.LastSeenAt.Equal(now.Add(-10*time.Minute)) {
		t.Fatal("idle touch modified revoked session")
	}
}
