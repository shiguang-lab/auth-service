package orgs

import (
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/shiguanglab/auth-service/internal/session"
)

type revokeBeforeContextStore struct{ session.Store }

func (s revokeBeforeContextStore) Update(ctx context.Context, id, subject string, changes session.Changes) (session.Session, error) {
	if err := s.Store.Revoke(ctx, id, time.Now().UTC()); err != nil {
		return session.Session{}, err
	}
	return s.Store.Update(ctx, id, subject, changes)
}

func TestContextSwitchRejectsConcurrentLogout(t *testing.T) {
	service, _, store := newTestService(t)
	id := seedSession(t, store, "actor")
	if _, err := store.Update(context.Background(), id, "actor", session.Changes{Organization: &session.OrganizationContext{ID: "prior-org", Roles: []string{RoleAdmin}}}); err != nil {
		t.Fatal(err)
	}
	service.sessions = revokeBeforeContextStore{store}
	response := doJSON(t, routerFor(service), http.MethodPost, "/api/auth/context", id, `{"organizationId":""}`, nil)
	if response.Code != http.StatusUnauthorized {
		t.Fatalf("revoked context switch: status=%d body=%s", response.Code, response.Body.String())
	}
	stored, err := store.Get(context.Background(), id)
	if err != nil || stored.RevokedAt.IsZero() || stored.OrganizationID != "prior-org" {
		t.Fatal("context switch modified revoked session")
	}
}
