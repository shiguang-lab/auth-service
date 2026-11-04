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
	updated, err := store.UpdatePlatformRoles(context.Background(), "session-1", "user-1", []string{"platform:points-auditor"}, time.Time{}, now.Add(2*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if updated.RevokedAt.IsZero() || updated.OrganizationID != "org-new" || len(updated.Roles) != 1 || updated.Roles[0] != "org:admin" {
		t.Fatalf("concurrent session state was overwritten: %+v", updated)
	}
	if len(updated.PlatformRoles) != 1 || updated.PlatformRoles[0] != "platform:points-auditor" {
		t.Fatalf("platform roles = %#v", updated.PlatformRoles)
	}
}

func TestDeviceTouchPreservesStateAndCannotReviveRevokedOrExpiredGrants(t *testing.T) {
	ctx := context.Background()
	store := NewMemoryStore()
	now := time.Now().UTC()
	value := Session{CredentialKind: CredentialKindDeviceGrant, DeviceClientID: "native-reader", Subject: "user", OrganizationID: "org", PlatformRoles: []string{"admin"}, LastSeenAt: now, CredentialExpiresAt: now.Add(30 * 24 * time.Hour)}
	if err := store.Put(ctx, "grant", value); err != nil {
		t.Fatal(err)
	}
	touched, err := store.TouchDeviceGrant(ctx, "grant", "native-reader", now.Add(29*24*time.Hour), 30*24*time.Hour)
	if err != nil || touched.OrganizationID != "org" || len(touched.PlatformRoles) != 1 || !touched.CredentialExpiresAt.Equal(now.Add(59*24*time.Hour)) {
		t.Fatalf("invalid touch: %#v %v", touched, err)
	}
	if _, err := store.TouchDeviceGrant(ctx, "grant", "other-client", now.Add(29*24*time.Hour), 30*24*time.Hour); !errors.Is(err, ErrNotFound) {
		t.Fatal("cross-client touch accepted")
	}
	if err := store.Revoke(ctx, "grant", now.Add(29*24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if _, err := store.TouchDeviceGrant(ctx, "grant", "native-reader", now.Add(29*24*time.Hour), 30*24*time.Hour); !errors.Is(err, ErrNotFound) {
		t.Fatal("revoked grant revived")
	}
	if err := store.Put(ctx, "expired", value); err != nil {
		t.Fatal(err)
	}
	if _, err := store.TouchDeviceGrant(ctx, "expired", "native-reader", value.CredentialExpiresAt, 30*24*time.Hour); !errors.Is(err, ErrNotFound) {
		t.Fatal("expired grant revived")
	}
	value.CredentialKind = ""
	if err := store.Put(ctx, "browser", value); err != nil {
		t.Fatal(err)
	}
	if _, err := store.TouchDeviceGrant(ctx, "browser", "native-reader", now, 30*24*time.Hour); !errors.Is(err, ErrNotFound) {
		t.Fatal("browser upgraded through touch")
	}
}

func TestStalePlatformRoleRefreshReturnsLatestSession(t *testing.T) {
	store := NewMemoryStore()
	ctx := context.Background()
	now := time.Now().UTC()
	latest := Session{Subject: "user", OrganizationID: "org-new", PlatformRoles: []string{"auditor"}, PlatformRolesRefreshedAt: now, RevokedAt: now}
	if err := store.Put(ctx, "session", latest); err != nil {
		t.Fatal(err)
	}
	value, err := store.UpdatePlatformRoles(ctx, "session", "user", []string{"admin"}, time.Time{}, now.Add(time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if value.PlatformRoles[0] != "auditor" || !value.PlatformRolesRefreshedAt.Equal(now) || value.RevokedAt.IsZero() || value.OrganizationID != "org-new" {
		t.Fatalf("stale refresh overwrote latest session: %+v", value)
	}
	value, err = store.UpdatePlatformRoles(ctx, "session", "user", []string{"reader"}, now, now.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if value.PlatformRoles[0] != "reader" {
		t.Fatalf("fresh snapshot did not update: %+v", value)
	}
}
