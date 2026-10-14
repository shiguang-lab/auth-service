package session

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"
)

func TestLegacySessionWithoutPlatformRoleRefreshTimestampDecodes(t *testing.T) {
	var value Session
	if err := json.Unmarshal([]byte(`{"assertion_session_id":"assert-1","subject":"user-1","platform_roles":["platform:points-admin"]}`), &value); err != nil {
		t.Fatal(err)
	}
	if value.Subject != "user-1" || !value.PlatformRolesRefreshedAt.IsZero() {
		t.Fatalf("legacy session decoded incorrectly: %+v", value)
	}
}

func TestUpdatePlatformRolesPreservesConcurrentSessionState(t *testing.T) {
	store := NewMemoryStore()
	now := time.Now().UTC()
	value := Session{
		Subject:        "user-1",
		OrganizationID: "org-new",
		Roles:          []string{"org:admin"},
		PlatformRoles:  []string{"platform:points-admin"},
		Entitlements:   []string{"platform:access"},
		CreatedAt:      now.Add(-time.Hour),
		LastSeenAt:     now,
	}
	if err := store.Put(context.Background(), "session-1", value); err != nil {
		t.Fatal(err)
	}
	if err := store.Revoke(context.Background(), "session-1", now.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	updated, err := store.UpdatePlatformRoles(context.Background(), "session-1", "user-1", []string{"platform:points-auditor"}, now.Add(2*time.Second))
	if !errors.Is(err, ErrNotFound) {
		t.Fatalf("revoked session accepted role update: %v", err)
	}
	updated, err = store.Get(context.Background(), "session-1")
	if err != nil {
		t.Fatal(err)
	}
	if updated.RevokedAt.IsZero() || updated.OrganizationID != "org-new" || len(updated.Roles) != 1 || updated.Roles[0] != "org:admin" {
		t.Fatalf("concurrent session state was overwritten: %+v", updated)
	}
	if len(updated.PlatformRoles) != 1 || updated.PlatformRoles[0] != "platform:points-admin" {
		t.Fatalf("platform roles = %#v", updated.PlatformRoles)
	}
}

func TestMemoryStalePutCannotClearRevocation(t *testing.T) {
	store := NewMemoryStore()
	ctx := context.Background()
	now := time.Now().UTC()
	original := Session{Subject: "fixture-user", CreatedAt: now, LastSeenAt: now}
	if err := store.Put(ctx, "stale-write", original); err != nil {
		t.Fatal(err)
	}
	if err := store.Revoke(ctx, "stale-write", now); err != nil {
		t.Fatal(err)
	}
	original.LastSeenAt = now.Add(time.Minute)
	if err := store.Put(ctx, "stale-write", original); err == nil {
		t.Fatal("stale full-session write was accepted after revocation")
	}
	current, err := store.Get(ctx, "stale-write")
	if err != nil || current.RevokedAt.IsZero() {
		t.Fatal("revoked session was restored")
	}
}
