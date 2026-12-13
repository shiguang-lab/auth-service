package zitadel

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
)

func TestPasswordPolicyUsesRegistrationOrganization(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		if request.Method != http.MethodGet || request.URL.Path != "/management/v1/policies/password/complexity" || request.Header.Get("x-zitadel-orgid") != "registration-org" || request.Header.Get("Authorization") != "Bearer registration-pat" {
			t.Errorf("unexpected policy request: %s %s", request.Method, request.URL)
		}
		_, _ = response.Write([]byte(`{"policy":{"minLength":"12","hasUppercase":true,"hasLowercase":true,"hasNumber":true,"hasSymbol":true}}`))
	}))
	defer server.Close()
	client := &Client{baseURL: server.URL, http: server.Client(), registrationPAT: "registration-pat", organizationID: "registration-org"}
	policy, err := client.GetPasswordPolicy(context.Background())
	if err != nil || policy.MinLength != 12 || !policy.HasSymbol || !policy.HasLowercase || !policy.HasUppercase || !policy.HasNumber {
		t.Fatalf("policy=%#v err=%v", policy, err)
	}
}

func TestCreateUserPreservesValidationMessage(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		if request.Header.Get("Accept-Language") != "zh-CN" {
			t.Errorf("validation errors should use the Website language")
		}
		response.WriteHeader(http.StatusBadRequest)
		_, _ = response.Write([]byte(`{"code":3,"message":"密码必须包含符号 (COMMA-ZDLwA)"}`))
	}))
	defer server.Close()
	client := &Client{baseURL: server.URL, http: server.Client()}
	_, err := client.CreateHumanUser(context.Background(), "alice", "alice@example.com", "Password123")
	var apiError *APIError
	if !errors.As(err, &apiError) || apiError.StatusCode != http.StatusBadRequest || apiError.Message != "密码必须包含符号 (COMMA-ZDLwA)" {
		t.Fatalf("validation error=%v", err)
	}
}

func TestUserCreationEmailVerificationMode(t *testing.T) {
	for _, mode := range []string{"ordinary", "linked", "verified-linked"} {
		t.Run(mode, func(t *testing.T) {
			var received struct {
				Human struct {
					Email map[string]any `json:"email"`
				} `json:"human"`
			}
			server := httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
				if err := json.NewDecoder(request.Body).Decode(&received); err != nil {
					t.Error(err)
				}
				_, _ = response.Write([]byte(`{"id":"created-user"}`))
			}))
			defer server.Close()
			client := &Client{baseURL: server.URL, http: server.Client()}
			var err error
			if mode == "ordinary" {
				_, err = client.CreateHumanUser(context.Background(), "alice", "alice@sina.com", "Password123!")
			} else {
				_, err = client.CreateHumanUserWithIDPLink(context.Background(), "alice", "alice@sina.com", "Password123!", IDPLink{IDPID: "idp", UserID: "external"}, mode == "verified-linked")
			}
			if err != nil {
				t.Fatal(err)
			}
			_, sendsCode := received.Human.Email["sendCode"]
			if mode == "verified-linked" {
				if received.Human.Email["isVerified"] != true || sendsCode {
					t.Fatalf("email=%#v", received.Human.Email)
				}
			} else if !sendsCode || received.Human.Email["isVerified"] != nil {
				t.Fatalf("email=%#v", received.Human.Email)
			}
		})
	}
}

func TestIdentityProviderEmailUsesTrustedIntentInformation(t *testing.T) {
	for _, payload := range []string{
		`{"idpInformation":{"idpId":"google-idp","userId":"subject"},"addHumanUser":{"email":{"email":"alice@sina.com"}}}`,
		`{"idpInformation":{"idpId":"google-idp","userId":"subject"},"createUser":{"human":{"email":{"email":"alice@sina.com"}}}}`,
		`{"idpInformation":{"idpId":"google-idp","userId":"subject","rawInformation":{"email":"alice@sina.com"}}}`,
	} {
		server := httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
			_, _ = response.Write([]byte(payload))
		}))
		client := &Client{baseURL: server.URL, http: server.Client()}
		info, err := client.RetrieveIdentityProviderIntent(context.Background(), "intent", "token")
		server.Close()
		if err != nil || info.Email != "alice@sina.com" || info.IDPID != "google-idp" {
			t.Fatalf("info=%#v err=%v", info, err)
		}
	}
}

func TestSearchUsersUsesSchemaSpecificQueryBodies(t *testing.T) {
	var bodies []map[string]any
	server := httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		var body map[string]any
		if err := json.NewDecoder(request.Body).Decode(&body); err != nil {
			t.Errorf("decode request: %v", err)
			response.WriteHeader(http.StatusBadRequest)
			return
		}
		bodies = append(bodies, body)
		response.Header().Set("Content-Type", "application/json")
		_, _ = response.Write([]byte(`{"result":[]}`))
	}))
	defer server.Close()
	parsed, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	client := &Client{baseURL: server.URL, host: parsed.Host, pat: "test-pat", http: server.Client()}

	if _, err := client.SearchUsers(context.Background(), "alice", 5); err != nil {
		t.Fatal(err)
	}
	if len(bodies) != 2 {
		t.Fatalf("request count = %d, want 2", len(bodies))
	}
	assertTextQuery(t, bodies[0], "loginNameQuery", "loginName", "displayName")
	assertTextQuery(t, bodies[1], "displayNameQuery", "displayName", "loginName")
}

func assertTextQuery(t *testing.T, body map[string]any, queryName, valueName, forbiddenName string) {
	t.Helper()
	queries, ok := body["queries"].([]any)
	if !ok || len(queries) != 1 {
		t.Fatalf("queries = %#v", body["queries"])
	}
	query, ok := queries[0].(map[string]any)
	if !ok || len(query) != 1 {
		t.Fatalf("query = %#v", queries[0])
	}
	value, ok := query[queryName].(map[string]any)
	if !ok {
		t.Fatalf("%s = %#v", queryName, query[queryName])
	}
	if value[valueName] != "alice" || value["method"] != "TEXT_QUERY_METHOD_CONTAINS_IGNORE_CASE" {
		t.Fatalf("query value = %#v", value)
	}
	if _, exists := value[forbiddenName]; exists {
		t.Fatalf("query contains forbidden field %q: %#v", forbiddenName, value)
	}
}

func TestSetUserMetadataBase64EncodesValue(t *testing.T) {
	const wantURL = "https://static.shiguanglab.com/avatars/abc.png"
	server := httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		if request.Method != http.MethodPost || request.URL.Path != "/v2/users/user-1/metadata" {
			t.Fatalf("unexpected request: %s %s", request.Method, request.URL.Path)
		}
		var payload struct {
			Metadata []struct {
				Key   string `json:"key"`
				Value string `json:"value"`
			} `json:"metadata"`
		}
		if err := json.NewDecoder(request.Body).Decode(&payload); err != nil {
			t.Fatalf("decode body: %v", err)
		}
		if len(payload.Metadata) != 1 || payload.Metadata[0].Key != "avatar_url" {
			t.Fatalf("unexpected metadata: %#v", payload.Metadata)
		}
		decoded, err := base64.StdEncoding.DecodeString(payload.Metadata[0].Value)
		if err != nil {
			t.Fatalf("expected base64 value, got %q: %v", payload.Metadata[0].Value, err)
		}
		if string(decoded) != wantURL {
			t.Fatalf("decoded value = %q, want %q", string(decoded), wantURL)
		}
		response.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	client := &Client{baseURL: server.URL, http: server.Client(), pat: "pat"}
	if err := client.SetUserMetadata(context.Background(), "user-1", "avatar_url", wantURL); err != nil {
		t.Fatalf("SetUserMetadata failed: %v", err)
	}
}

func TestGetUserMetadataUsesManagementSearchAndDecodesBase64(t *testing.T) {
	const wantURL = "https://static.shiguanglab.com/avatars/abc.png"
	server := httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		if request.Method != http.MethodPost || request.URL.Path != "/management/v1/users/user-1/metadata/_search" {
			t.Fatalf("unexpected request: %s %s", request.Method, request.URL.Path)
		}
		_ = json.NewEncoder(response).Encode(map[string]any{
			"result": []map[string]string{{
				"key":   "avatar_url",
				"value": base64.StdEncoding.EncodeToString([]byte(wantURL)),
			}},
		})
	}))
	defer server.Close()

	client := &Client{baseURL: server.URL, http: server.Client(), pat: "pat"}
	got, err := client.GetUserMetadata(context.Background(), "user-1", "avatar_url")
	if err != nil {
		t.Fatalf("GetUserMetadata failed: %v", err)
	}
	if got != wantURL {
		t.Fatalf("GetUserMetadata = %q, want %q", got, wantURL)
	}
}
