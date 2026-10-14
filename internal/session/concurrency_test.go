package session

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/redis/go-redis/v9"
)

func redisFixture(t *testing.T) *RedisStore {
	t.Helper()
	raw := strings.TrimSpace(os.Getenv("AUTH_TEST_REDIS_URL"))
	if raw == "" {
		t.Skip("AUTH_TEST_REDIS_URL is not set")
	}
	options, err := redis.ParseURL(raw)
	if err != nil {
		t.Fatal(err)
	}
	store, err := NewRedisStore(options, fmt.Sprintf("auth:concurrency:%d:", time.Now().UnixNano()), time.Hour, []byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		keys, _ := store.client.Keys(context.Background(), store.keyPrefix+"*").Result()
		if len(keys) > 0 {
			store.client.Del(context.Background(), keys...)
		}
		store.Close()
	})
	return store
}

func TestMemorySessionMutationContract(t *testing.T) { sessionMutationContract(t, NewMemoryStore()) }
func TestRedisSessionMutationContract(t *testing.T)  { sessionMutationContract(t, redisFixture(t)) }
func sessionMutationContract(t *testing.T, store Store) {
	t.Helper()
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Millisecond)
	initial := Session{Subject: "actor", CreatedAt: now, LastSeenAt: now, PlatformRoles: []string{"old-platform"}, Entitlements: []string{"product:access"}}
	if err := store.Put(ctx, "contract", initial); err != nil {
		t.Fatal(err)
	}
	if err := store.Put(ctx, "contract", Session{Subject: "impostor"}); !errors.Is(err, ErrAlreadyExists) {
		t.Fatalf("creation overwrote existing session: %v", err)
	}
	if _, err := store.UpdatePlatformRoles(ctx, "contract", "actor", []string{"new-platform"}, now.Add(2*time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := store.UpdatePlatformRoles(ctx, "contract", "actor", []string{"stale-platform"}, now); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Update(ctx, "contract", "actor", Changes{Organization: &OrganizationContext{ID: "org-new", Name: "New org", Roles: []string{"org:admin"}}}); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Update(ctx, "contract", "actor", Changes{Profile: &ProfileSummary{Email: "fixture@example.invalid", DisplayName: "Current profile", PreferredUsername: "fixture"}, LastSeenAt: now.Add(time.Minute)}); err != nil {
		t.Fatal(err)
	}
	latest, err := store.Update(ctx, "contract", "actor", Changes{LastSeenAt: now})
	if err != nil {
		t.Fatal(err)
	}
	if latest.OrganizationID != "org-new" || latest.Roles[0] != "org:admin" || latest.PlatformRoles[0] != "new-platform" || latest.DisplayName != "Current profile" || !latest.LastSeenAt.Equal(now.Add(time.Minute)) || !latest.CreatedAt.Equal(now) || latest.Entitlements[0] != "product:access" {
		t.Fatalf("partial updates lost unrelated fields: %+v", latest)
	}
	if _, err := store.Update(ctx, "contract", "another-actor", Changes{Profile: &ProfileSummary{DisplayName: "wrong"}}); !errors.Is(err, ErrNotFound) {
		t.Fatal("wrong-subject mutation accepted")
	}
	if _, err := store.Update(ctx, "missing", "actor", Changes{LastSeenAt: now}); !errors.Is(err, ErrNotFound) {
		t.Fatal("missing session was created by update")
	}
	if err := store.Revoke(ctx, "contract", now); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Update(ctx, "contract", "actor", Changes{Profile: &ProfileSummary{DisplayName: "stale"}}); !errors.Is(err, ErrNotFound) {
		t.Fatal("revoked profile update accepted")
	}
	if _, err := store.UpdatePlatformRoles(ctx, "contract", "actor", []string{"stale"}, now.Add(time.Hour)); !errors.Is(err, ErrNotFound) {
		t.Fatal("revoked role refresh accepted")
	}
	if err := store.Put(ctx, "contract", initial); !errors.Is(err, ErrAlreadyExists) {
		t.Fatal("revoked credential replaced")
	}
	if err := store.Revoke(ctx, "contract", now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	latest, err = store.Get(ctx, "contract")
	if err != nil || !latest.RevokedAt.Equal(now) || latest.DisplayName != "Current profile" {
		t.Fatalf("terminal revocation changed: %+v %v", latest, err)
	}
}

func TestMemoryConcurrentRevocationWins(t *testing.T) { concurrentRevocation(t, NewMemoryStore()) }
func TestRedisConcurrentRevocationWins(t *testing.T)  { concurrentRevocation(t, redisFixture(t)) }
func concurrentRevocation(t *testing.T, store Store) {
	t.Helper()
	ctx := context.Background()
	now := time.Now().UTC()
	for iteration := 0; iteration < 25; iteration++ {
		id := fmt.Sprintf("racing-%d", iteration)
		if err := store.Put(ctx, id, Session{Subject: "actor", CreatedAt: now, LastSeenAt: now}); err != nil {
			t.Fatal(err)
		}
		start := make(chan struct{})
		results := make(chan error, 4)
		var wg sync.WaitGroup
		actions := []func() error{
			func() error { return store.Revoke(ctx, id, now) },
			func() error {
				_, err := store.Update(ctx, id, "actor", Changes{LastSeenAt: now.Add(time.Minute)})
				return err
			},
			func() error {
				_, err := store.Update(ctx, id, "actor", Changes{Organization: &OrganizationContext{ID: "org", Roles: []string{"org:admin"}}})
				return err
			},
			func() error {
				_, err := store.UpdatePlatformRoles(ctx, id, "actor", []string{"platform:new"}, now)
				return err
			},
		}
		for _, action := range actions {
			wg.Add(1)
			go func(run func() error) { defer wg.Done(); <-start; results <- run() }(action)
		}
		close(start)
		wg.Wait()
		close(results)
		for err := range results {
			if err != nil && !errors.Is(err, ErrNotFound) {
				t.Fatal(err)
			}
		}
		latest, err := store.Get(ctx, id)
		if err != nil || latest.RevokedAt.IsZero() {
			t.Fatalf("revocation lost in iteration %d", iteration)
		}
	}
}

func TestRedisUpdatesPreserveTTLAndCannotRecreateExpiredSession(t *testing.T) {
	store := redisFixture(t)
	ctx := context.Background()
	now := time.Now().UTC()
	id := "ttl"
	if err := store.Put(ctx, id, Session{Subject: "actor", CreatedAt: now, LastSeenAt: now}); err != nil {
		t.Fatal(err)
	}
	if err := store.client.PExpire(ctx, store.key(id), 2*time.Second).Err(); err != nil {
		t.Fatal(err)
	}
	before := store.client.PTTL(ctx, store.key(id)).Val()
	if _, err := store.Update(ctx, id, "actor", Changes{Profile: &ProfileSummary{DisplayName: "updated"}}); err != nil {
		t.Fatal(err)
	}
	if err := store.Revoke(ctx, id, now); err != nil {
		t.Fatal(err)
	}
	after := store.client.PTTL(ctx, store.key(id)).Val()
	if after <= 0 || after > before {
		t.Fatalf("TTL extended: %v -> %v", before, after)
	}
	if err := store.client.PExpire(ctx, store.key(id), time.Millisecond).Err(); err != nil {
		t.Fatal(err)
	}
	time.Sleep(15 * time.Millisecond)
	if _, err := store.Update(ctx, id, "actor", Changes{LastSeenAt: now}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expired update=%v", err)
	}
	if err := store.Revoke(ctx, id, now); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expired revoke=%v", err)
	}
	if store.client.Exists(ctx, store.key(id)).Val() != 0 {
		t.Fatal("expired key recreated")
	}
}

func TestRedisWatchRetriesAgainstConcurrentRevocation(t *testing.T) {
	store := redisFixture(t)
	ctx := context.Background()
	now := time.Now().UTC()
	id := "watch"
	if err := store.Put(ctx, id, Session{Subject: "actor", CreatedAt: now, LastSeenAt: now}); err != nil {
		t.Fatal(err)
	}
	entered, release, done := make(chan struct{}), make(chan struct{}), make(chan error, 1)
	var once sync.Once
	go func() {
		_, err := store.mutate(ctx, id, func(value Session) (Session, error) {
			once.Do(func() { close(entered); <-release })
			if !value.RevokedAt.IsZero() {
				return Session{}, ErrNotFound
			}
			return applyChanges(value, Changes{Profile: &ProfileSummary{DisplayName: "late"}}), nil
		})
		done <- err
	}()
	<-entered
	revokeErr := store.Revoke(ctx, id, now)
	close(release)
	if revokeErr != nil {
		t.Fatal(revokeErr)
	}
	if err := <-done; !errors.Is(err, ErrNotFound) {
		t.Fatalf("late update=%v", err)
	}
	latest, err := store.Get(ctx, id)
	if err != nil || latest.RevokedAt.IsZero() || latest.DisplayName == "late" {
		t.Fatal("watch conflict overwrote revocation")
	}
}

func TestRedisExpiryDuringUpdateCannotRecreateSession(t *testing.T) {
	store := redisFixture(t)
	ctx := context.Background()
	id := "expire-during-update"
	if err := store.Put(ctx, id, Session{Subject: "actor"}); err != nil {
		t.Fatal(err)
	}
	_, err := store.mutate(ctx, id, func(value Session) (Session, error) {
		// Force expiry after WATCH/GET and before EXEC, without a timing race.
		if err := store.client.PExpireAt(ctx, store.key(id), time.Now().Add(-time.Second)).Err(); err != nil {
			return Session{}, err
		}
		return applyChanges(value, Changes{LastSeenAt: time.Now()}), nil
	})
	if !errors.Is(err, ErrNotFound) {
		t.Fatalf("expired in-flight update=%v", err)
	}
	if store.client.Exists(ctx, store.key(id)).Val() != 0 {
		t.Fatal("in-flight update recreated expired session")
	}
}
