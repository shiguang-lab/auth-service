package session

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/redis/go-redis/v9"
)

func TestRedisUpdatePlatformRolesPreservesLatestSessionState(t *testing.T) {
	rawURL := strings.TrimSpace(os.Getenv("AUTH_TEST_REDIS_URL"))
	if rawURL == "" {
		t.Skip("AUTH_TEST_REDIS_URL is not set")
	}
	options, err := redis.ParseURL(rawURL)
	if err != nil {
		t.Fatal(err)
	}
	store, err := NewRedisStore(options, fmt.Sprintf("auth:test:%d:", time.Now().UnixNano()), time.Hour, []byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	ctx := context.Background()
	now := time.Now().UTC()
	if err := store.Put(ctx, "session-1", Session{
		Subject:        "user-1",
		OrganizationID: "org-new",
		Roles:          []string{"org:admin"},
		PlatformRoles:  []string{"platform:points-admin"},
		Entitlements:   []string{"platform:access"},
		CreatedAt:      now.Add(-time.Hour),
		LastSeenAt:     now,
	}); err != nil {
		t.Fatal(err)
	}
	if err := store.Revoke(ctx, "session-1", now.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	updated, err := store.UpdatePlatformRoles(ctx, "session-1", "user-1", []string{"platform:points-auditor"}, now.Add(2*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if updated.RevokedAt.IsZero() || updated.OrganizationID != "org-new" || len(updated.Roles) != 1 || updated.Roles[0] != "org:admin" {
		t.Fatalf("latest session state was overwritten: %+v", updated)
	}
}

func TestRedisDeviceGrantLifetimeIsIndependentAndTouchPreservesRevocation(t *testing.T) {
	raw := os.Getenv("AUTH_TEST_REDIS_URL")
	if raw == "" {
		t.Skip("AUTH_TEST_REDIS_URL is not set")
	}
	options, err := redis.ParseURL(raw)
	if err != nil {
		t.Fatal(err)
	}
	store, err := NewRedisStore(options, fmt.Sprintf("auth:test:device:%d:", time.Now().UnixNano()), 7*24*time.Hour, []byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	ctx := context.Background()
	now := time.Now().UTC()
	grant := Session{Subject: "user", CredentialKind: CredentialKindDeviceGrant, DeviceClientID: "native-reader", LastSeenAt: now, CredentialExpiresAt: now.Add(30 * 24 * time.Hour), PlatformRoles: []string{"admin"}}
	if err := store.Put(ctx, "grant", grant); err != nil {
		t.Fatal(err)
	}
	ttl, err := store.client.TTL(ctx, store.key("grant")).Result()
	if err != nil || ttl < 29*24*time.Hour {
		t.Fatalf("device grant inherited browser TTL: %v %v", ttl, err)
	}
	if err := store.Put(ctx, "browser", Session{Subject: "user"}); err != nil {
		t.Fatal(err)
	}
	browserTTL, err := store.client.TTL(ctx, store.key("browser")).Result()
	if err != nil || browserTTL > 7*24*time.Hour || browserTTL < 6*24*time.Hour {
		t.Fatalf("browser TTL changed: %v %v", browserTTL, err)
	}
	if _, err := store.UpdatePlatformRoles(ctx, "grant", "user", []string{"auditor"}, now); err != nil {
		t.Fatal(err)
	}
	updated, err := store.TouchDeviceGrant(ctx, "grant", "native-reader", now.Add(time.Hour), 30*24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if len(updated.PlatformRoles) != 1 || updated.PlatformRoles[0] != "auditor" {
		t.Fatal("touch lost updated roles")
	}
	if err := store.Revoke(ctx, "grant", now); err != nil {
		t.Fatal(err)
	}
	if _, err := store.TouchDeviceGrant(ctx, "grant", "native-reader", now.Add(2*time.Hour), 30*24*time.Hour); !errors.Is(err, ErrNotFound) {
		t.Fatalf("revoked grant revived: %v", err)
	}
	rawValue, err := store.client.Get(ctx, store.key("grant")).Bytes()
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(rawValue), "native-reader") {
		t.Fatal("device grant was not encrypted")
	}
}
