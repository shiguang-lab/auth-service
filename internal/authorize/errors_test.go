package authorize

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/shiguanglab/auth-service/internal/session"
)

type unavailableStore struct {
	session.Store
}

func (s unavailableStore) Get(context.Context, string) (session.Session, error) {
	return session.Session{}, errors.New("get session from redis: connection refused")
}

type unavailableRoleRefresher struct{}

func (unavailableRoleRefresher) Refresh(context.Context, string, session.Session) (session.Session, error) {
	return session.Session{}, errors.New("update platform roles conflicted repeatedly")
}

func TestSessionFailuresLogOperationAndRequestWithoutCredentials(t *testing.T) {
	for _, operation := range []string{"read_session", "refresh_platform_roles"} {
		t.Run(operation, func(t *testing.T) {
			var logs bytes.Buffer
			logger := slog.New(slog.NewJSONHandler(&logs, nil))
			memory := session.NewMemoryStore()
			now := time.Now()
			if err := memory.Put(context.Background(), "private-cookie", session.Session{
				Subject: "user", AssertionSessionID: "assertion",
				CreatedAt: now, LastSeenAt: now, AuthenticationTime: now,
			}); err != nil {
				t.Fatal(err)
			}
			var store session.Store = memory
			if operation == "read_session" {
				store = unavailableStore{memory}
			}
			service := NewService(store, nil, "session", time.Hour, time.Hour).
				WithLogger(logger).WithPlatformRoleRefresher(unavailableRoleRefresher{})
			decision := service.Decide(context.Background(), Request{
				RequestID: "correlation-id", ProductID: "plasmic", Audience: "plasmic-api",
				Cookie: "session=private-cookie", Authorization: "Bearer private-token",
			})
			if decision.Allow || decision.Status != 503 || decision.Reason != "session_store_unavailable" || decision.IdentityToken != "" {
				t.Fatalf("decision = %+v", decision)
			}
			var record map[string]any
			if err := json.Unmarshal(logs.Bytes(), &record); err != nil {
				t.Fatal(err)
			}
			if record["level"] != "ERROR" || record["operation"] != operation || record["request_id"] != "correlation-id" || record["error"] == nil {
				t.Fatalf("missing failure diagnostics: %v", record)
			}
			if strings.Contains(logs.String(), "private-cookie") || strings.Contains(logs.String(), "private-token") {
				t.Fatal("authorization credentials appeared in logs")
			}
		})
	}
}
