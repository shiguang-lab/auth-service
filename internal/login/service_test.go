package login

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/textproto"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/shiguanglab/auth-service/internal/config"
	"github.com/shiguanglab/auth-service/internal/session"
	"github.com/shiguanglab/auth-service/internal/zitadel"
	"golang.org/x/oauth2"
)

func TestContextCreatesServerSideDirectLoginTransaction(t *testing.T) {
	service, transactions, _, _ := newDirectLoginTestService()
	request := httptest.NewRequest(http.MethodPost, "/api/auth/login/context", strings.NewReader(`{"returnTo":"/app/sichen?tab=recent"}`))
	request.Header.Set("Origin", "https://shiguanglab.com")
	response := httptest.NewRecorder()

	service.Context(response, request)

	if response.Code != http.StatusOK {
		t.Fatalf("status = %d body=%s", response.Code, response.Body.String())
	}
	var body struct {
		TransactionID string `json:"transactionId"`
		CSRFToken     string `json:"csrfToken"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body.TransactionID == "" || body.CSRFToken == "" {
		t.Fatalf("context = %#v", body)
	}
	attempt, ok := transactions.attempts[body.TransactionID]
	if !ok || attempt.ReturnTo != "/app/sichen?tab=recent" || attempt.CSRFToken != body.CSRFToken {
		t.Fatalf("stored attempt = %#v", attempt)
	}
	cookies := response.Result().Cookies()
	if len(cookies) != 1 || cookies[0].Name != csrfCookieName || !cookies[0].HttpOnly || !cookies[0].Secure {
		t.Fatalf("cookies = %#v", cookies)
	}
}

func TestStartRejectsUnsupportedProviderBeforeOIDCDiscovery(t *testing.T) {
	service, transactions, _, _ := newDirectLoginTestService()
	request := httptest.NewRequest(http.MethodGet, "/api/auth/federated/start?provider=google&return_to=%2F", nil)
	response := httptest.NewRecorder()

	service.Start(response, request)

	if response.Code != http.StatusBadRequest || !strings.Contains(response.Body.String(), "unsupported_provider") {
		t.Fatalf("status = %d body = %s", response.Code, response.Body.String())
	}
	if len(transactions.transactions) != 0 {
		t.Fatalf("transactions = %#v", transactions.transactions)
	}
}

func TestStartUsesZITADELIdentityProviderIntent(t *testing.T) {
	service, transactions, upstream, _ := newDirectLoginTestService()
	service.cfg.OIDCProviderIDs = map[string]string{"github": "github-idp"}
	upstream.intentURL = "https://sso.example.com/idp/authorize"
	request := httptest.NewRequest(http.MethodGet, "/api/auth/federated/start?provider=github&return_to=%2Fworkspace", nil)
	response := httptest.NewRecorder()

	service.Start(response, request)

	if response.Code != http.StatusFound || response.Header().Get("Location") != upstream.intentURL {
		t.Fatalf("status=%d location=%q", response.Code, response.Header().Get("Location"))
	}
	if len(transactions.transactions) != 1 {
		t.Fatalf("transactions=%#v", transactions.transactions)
	}
	for _, value := range transactions.transactions {
		if !value.Federated || value.Provider != "github" || value.ReturnTo != "/workspace" {
			t.Fatalf("transaction=%#v", value)
		}
	}
}

func TestFeishuAuthorizeForwardsSupportedOAuthParameters(t *testing.T) {
	service, _, _, _ := newDirectLoginTestService()
	service.cfg.FeishuAppID = "client"
	service.feishuURLs.Authorize = "https://accounts.example.test/authorize"
	request := httptest.NewRequest(
		http.MethodGet,
		"/api/auth/providers/feishu/authorize?client_id=client&redirect_uri=https%3A%2F%2Fsso.example.test%2Fidps%2Fcallback&response_type=code&state=state-1&prompt=select_account&code_challenge=challenge&code_challenge_method=S256",
		nil,
	)
	response := httptest.NewRecorder()

	service.FeishuAuthorize(response, request)

	if response.Code != http.StatusFound {
		t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
	}
	location, err := url.Parse(response.Header().Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	if location.Host != "accounts.example.test" || location.Query().Get("state") != "state-1" ||
		location.Query().Get("code_challenge") != "challenge" || location.Query().Has("prompt") {
		t.Fatalf("location=%q", location.String())
	}
}

func TestFeishuAuthorizeRejectsAnotherAppID(t *testing.T) {
	service, _, _, _ := newDirectLoginTestService()
	service.cfg.FeishuAppID = "expected-client"
	request := httptest.NewRequest(
		http.MethodGet,
		"/api/auth/providers/feishu/authorize?client_id=other-client&redirect_uri=https%3A%2F%2Fsso.example.test%2Fidps%2Fcallback&response_type=code&state=state-1",
		nil,
	)
	response := httptest.NewRecorder()

	service.FeishuAuthorize(response, request)

	if response.Code != http.StatusBadRequest || !strings.Contains(response.Body.String(), "invalid_client") {
		t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
	}
}

func TestFeishuTokenConvertsFormAndBasicAuthToJSON(t *testing.T) {
	var received map[string]string
	client := &http.Client{Transport: roundTripFunc(func(request *http.Request) (*http.Response, error) {
		if request.Header.Get("Content-Type") != "application/json; charset=utf-8" {
			t.Fatalf("content type=%q", request.Header.Get("Content-Type"))
		}
		if err := json.NewDecoder(request.Body).Decode(&received); err != nil {
			t.Fatal(err)
		}
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     http.Header{"Content-Type": []string{"application/json"}},
			Body:       io.NopCloser(strings.NewReader(`{"access_token":"token","token_type":"Bearer","expires_in":7200}`)),
		}, nil
	})}

	service, _, _, _ := newDirectLoginTestService()
	service.cfg.FeishuAppID = "app-id"
	service.providerHTTP = client
	service.feishuURLs.Token = "https://feishu.example.test/token"
	request := httptest.NewRequest(
		http.MethodPost,
		"/api/auth/providers/feishu/token",
		strings.NewReader("grant_type=authorization_code&code=code-1&redirect_uri=https%3A%2F%2Fsso.example.test%2Fidps%2Fcallback"),
	)
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.SetBasicAuth("app-id", "app-secret")
	response := httptest.NewRecorder()

	service.FeishuToken(response, request)

	if response.Code != http.StatusOK || received["client_id"] != "app-id" ||
		received["client_secret"] != "app-secret" || received["code"] != "code-1" {
		t.Fatalf("status=%d received=%#v body=%s", response.Code, received, response.Body.String())
	}
}

func TestFeishuTokenRejectsAnotherAppIDWithoutCallingProvider(t *testing.T) {
	called := false
	service, _, _, _ := newDirectLoginTestService()
	service.cfg.FeishuAppID = "expected-app"
	service.providerHTTP = &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		called = true
		return nil, errors.New("unexpected provider call")
	})}
	request := httptest.NewRequest(
		http.MethodPost,
		"/api/auth/providers/feishu/token",
		strings.NewReader("grant_type=authorization_code&code=code-1&client_id=other-app&client_secret=secret"),
	)
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response := httptest.NewRecorder()

	service.FeishuToken(response, request)

	if response.Code != http.StatusUnauthorized || called || !strings.Contains(response.Body.String(), "invalid_client") {
		t.Fatalf("status=%d called=%v body=%s", response.Code, called, response.Body.String())
	}
}

func TestFeishuUserInfoFlattensProviderResponse(t *testing.T) {
	client := &http.Client{Transport: roundTripFunc(func(request *http.Request) (*http.Response, error) {
		if request.Header.Get("Authorization") != "Bearer user-token" {
			t.Fatalf("authorization=%q", request.Header.Get("Authorization"))
		}
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     http.Header{"Content-Type": []string{"application/json"}},
			Body: io.NopCloser(strings.NewReader(
				`{"code":0,"msg":"success","data":{"name":"Alice","en_name":"alice","avatar_url":"https://example.test/avatar.png","open_id":"ou_123","union_id":"on_123","email":"alice@example.com","tenant_key":"tenant"}}`,
			)),
		}, nil
	})}

	service, _, _, _ := newDirectLoginTestService()
	service.providerHTTP = client
	service.feishuURLs.UserInfo = "https://feishu.example.test/userinfo"
	request := httptest.NewRequest(http.MethodGet, "/api/auth/providers/feishu/userinfo", nil)
	request.Header.Set("Authorization", "Bearer user-token")
	response := httptest.NewRecorder()

	service.FeishuUserInfo(response, request)

	var body map[string]any
	if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if response.Code != http.StatusOK || body["sub"] != "ou_123" || body["email"] != "alice@example.com" ||
		body["preferred_username"] != "alice" {
		t.Fatalf("status=%d body=%#v", response.Code, body)
	}
}

func TestFederatedCallbackRedirectsNewIdentityToWebsiteRegistration(t *testing.T) {
	service, transactions, upstream, _ := newDirectLoginTestService()
	service.cfg.OIDCProviderIDs = map[string]string{"github": "github-idp"}
	transactions.transactions["state"] = transaction{State: "state", Federated: true, Provider: "github", ReturnTo: "/workspace"}
	upstream.intentInfo = zitadel.IDPInformation{IDPID: "github-idp", UserID: "external-user", UserName: "octocat", Email: "octo@example.com", DisplayName: "Octo Cat"}
	request := httptest.NewRequest(http.MethodGet, "/api/auth/oidc/callback?state=state&id=intent&token=token", nil)
	response := httptest.NewRecorder()

	service.Callback(response, request)

	if response.Code != http.StatusFound {
		t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
	}
	location, err := url.Parse(response.Header().Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	if location.Path != "/register" || location.Query().Get("mode") != "federated" || location.Query().Get("transaction_id") == "" {
		t.Fatalf("location=%q", location.String())
	}
	pending, ok := transactions.federated[location.Query().Get("transaction_id")]
	if !ok || pending.ExternalUserID != "external-user" || pending.SuggestedEmail != "octo@example.com" {
		t.Fatalf("pending=%#v", pending)
	}
}

func TestFederatedRegistrationCreatesLinkedUserAndSession(t *testing.T) {
	service, transactions, upstream, sessions := newDirectLoginTestService()
	service.cfg.OIDCProviderIDs = map[string]string{"github": "github-idp"}
	transactions.federated["registration"] = federatedRegistration{
		TransactionID: "registration", CSRFToken: "csrf-token", Provider: "github", IDPID: "github-idp",
		ExternalUserID: "external-user", ExternalUserName: "octocat", SuggestedName: "Octo Cat", ReturnTo: "/workspace",
	}
	request := httptest.NewRequest(http.MethodPost, "/api/auth/register/federated", strings.NewReader(`{"transactionId":"registration","csrfToken":"csrf-token","username":"octo_01","email":"octo@example.com","password":"Password123"}`))
	request.Header.Set("Origin", "https://shiguanglab.com")
	request.AddCookie(&http.Cookie{Name: csrfCookieName, Value: "csrf-token"})
	response := httptest.NewRecorder()

	service.RegisterFederated(response, request)

	if response.Code != http.StatusCreated || upstream.createdLink.UserID != "external-user" || upstream.createdLink.IDPID != "github-idp" {
		t.Fatalf("status=%d body=%s link=%#v", response.Code, response.Body.String(), upstream.createdLink)
	}
	if upstream.createdEmailVerified {
		t.Fatal("non-Google registration must still verify the email")
	}
	var body map[string]string
	if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body["redirect"] != "/workspace" {
		t.Fatalf("body=%#v", body)
	}
	if _, ok := transactions.federated["registration"]; ok {
		t.Fatal("federated registration was not consumed")
	}
	cookies := response.Result().Cookies()
	if len(cookies) != 2 {
		t.Fatalf("cookies=%#v", cookies)
	}
	platformCookie := cookies[0]
	if platformCookie.Name != "__Secure-sg_session" {
		platformCookie = cookies[1]
	}
	if platformCookie.Value == "" {
		t.Fatal("session cookie is empty")
	}
	if value, err := sessions.Get(context.Background(), platformCookie.Value); err != nil || value.Subject != "created-user" {
		t.Fatalf("session=%#v err=%v", value, err)
	}
}

func TestFederatedSessionUsesCanonicalProfileWhenProviderOmitsAttributes(t *testing.T) {
	service, _, upstream, sessions := newDirectLoginTestService()
	upstream.profileUser = zitadel.User{
		ID: "linked-user", LoginName: "alice", DisplayName: "Alice", Email: "alice@example.com",
	}
	response := httptest.NewRecorder()

	if err := service.createFederatedSession(context.Background(), response, "linked-user", zitadel.IDPInformation{}); err != nil {
		t.Fatal(err)
	}
	cookies := response.Result().Cookies()
	if len(cookies) != 1 {
		t.Fatalf("cookies=%#v", cookies)
	}
	value, err := sessions.Get(context.Background(), cookies[0].Value)
	if err != nil {
		t.Fatal(err)
	}
	if value.Email != "alice@example.com" || value.DisplayName != "Alice" || value.PreferredUsername != "alice" {
		t.Fatalf("session=%#v", value)
	}
}

func TestStartFeishuIDPLinkBindsCurrentSessionAndProvider(t *testing.T) {
	service, transactions, upstream, sessions := newDirectLoginTestService()
	service.cfg.OIDCProviderIDs["feishu"] = "feishu-idp"
	upstream.intentURL = "https://sso.example.test/idp/authorize"
	now := time.Now().UTC()
	if err := sessions.Put(context.Background(), "session-id", session.Session{
		Subject: "current-user", CreatedAt: now, LastSeenAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(
		http.MethodGet,
		"/api/auth/idp-links/start?provider=feishu&return_to=%2Faccount%2Fsecurity",
		nil,
	)
	request.AddCookie(&http.Cookie{Name: "__Secure-sg_session", Value: "session-id"})
	response := httptest.NewRecorder()

	service.StartIDPLink(response, request)

	if response.Code != http.StatusFound || response.Header().Get("Location") != upstream.intentURL {
		t.Fatalf("status=%d location=%q", response.Code, response.Header().Get("Location"))
	}
	if upstream.intentIDPID != "feishu-idp" {
		t.Fatalf("provider id=%q", upstream.intentIDPID)
	}
	if len(transactions.links) != 1 {
		t.Fatalf("link transactions=%#v", transactions.links)
	}
	for _, tx := range transactions.links {
		if tx.Subject != "current-user" || tx.Provider != "feishu" || tx.ReturnTo != "/account/security" {
			t.Fatalf("link transaction=%#v", tx)
		}
		if !strings.Contains(upstream.intentSuccessURL, "/api/auth/idp-links/callback?state="+url.QueryEscape(tx.State)) ||
			!strings.Contains(upstream.intentFailureURL, "provider=feishu") {
			t.Fatalf("success=%q failure=%q", upstream.intentSuccessURL, upstream.intentFailureURL)
		}
	}
}

func TestFeishuIDPLinkCallbackAddsOpenIDToCurrentAccount(t *testing.T) {
	service, transactions, upstream, _ := newDirectLoginTestService()
	service.cfg.OIDCProviderIDs["feishu"] = "feishu-idp"
	transactions.links["link-state"] = linkTransaction{
		State: "link-state", Subject: "current-user", Provider: "feishu",
		ReturnTo: "/account/security", CreatedAt: time.Now().UTC(),
	}
	upstream.intentInfo = zitadel.IDPInformation{IDPID: "feishu-idp", UserID: "ou_123"}
	request := httptest.NewRequest(
		http.MethodGet,
		"/api/auth/idp-links/callback?state=link-state&id=intent&token=token",
		nil,
	)
	response := httptest.NewRecorder()

	service.IDPLinkCallback(response, request)

	if response.Code != http.StatusFound ||
		response.Header().Get("Location") != "/account/security?link_status=success&provider=feishu" {
		t.Fatalf("status=%d location=%q", response.Code, response.Header().Get("Location"))
	}
	if upstream.addedUserID != "current-user" || upstream.addedLink.IDPID != "feishu-idp" ||
		upstream.addedLink.UserID != "ou_123" || upstream.addedLink.UserName != "ou_123" {
		t.Fatalf("user=%q link=%#v", upstream.addedUserID, upstream.addedLink)
	}
	if _, ok := transactions.links["link-state"]; ok {
		t.Fatal("link transaction was not consumed")
	}
}

func TestIdentityProviderIntentCredentialsSupportsZitadelCallbackNames(t *testing.T) {
	tests := []struct {
		name  string
		query string
	}{
		{name: "current", query: "id=intent&token=secret"},
		{name: "legacy snake case", query: "idp_intent_id=intent&idp_intent_token=secret"},
		{name: "legacy camel case", query: "idpIntentId=intent&idpIntentToken=secret"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			values, err := url.ParseQuery(test.query)
			if err != nil {
				t.Fatal(err)
			}
			intentID, intentToken := identityProviderIntentCredentials(values)
			if intentID != "intent" || intentToken != "secret" {
				t.Fatalf("intentID=%q intentToken=%q", intentID, intentToken)
			}
		})
	}
}

func TestOAuthConfigForProviderAddsZitadelSelectionScope(t *testing.T) {
	service, _, _, _ := newDirectLoginTestService()
	configured := oauth2.Config{Scopes: []string{"openid", "profile"}}
	selected, err := service.oauthConfigForProvider(configured, "github")
	if err != nil {
		t.Fatal(err)
	}
	values, err := url.ParseQuery(selected.AuthCodeURL("state"))
	if err != nil {
		t.Fatal(err)
	}
	if got := values.Get("scope"); got != "openid profile "+zitadelSelectIDPScope+"383564589272399875" {
		t.Fatalf("scope = %q", got)
	}
	if len(configured.Scopes) != 2 {
		t.Fatalf("original scopes mutated: %#v", configured.Scopes)
	}
}

func TestContextRejectsCrossOriginRequest(t *testing.T) {
	service, transactions, _, _ := newDirectLoginTestService()
	request := httptest.NewRequest(http.MethodPost, "/api/auth/login/context", strings.NewReader(`{"returnTo":"/app/sichen"}`))
	request.Header.Set("Origin", "https://attacker.example")
	response := httptest.NewRecorder()

	service.Context(response, request)

	if response.Code != http.StatusForbidden || len(transactions.attempts) != 0 {
		t.Fatalf("status = %d attempts=%d", response.Code, len(transactions.attempts))
	}
}

func TestContextNormalizesExternalReturnTarget(t *testing.T) {
	service, transactions, _, _ := newDirectLoginTestService()
	request := httptest.NewRequest(http.MethodPost, "/api/auth/login/context", strings.NewReader(`{"returnTo":"https://attacker.example/callback"}`))
	request.Header.Set("Origin", "https://shiguanglab.com")
	response := httptest.NewRecorder()

	service.Context(response, request)

	var body struct {
		TransactionID string `json:"transactionId"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if got := transactions.attempts[body.TransactionID].ReturnTo; got != "/" {
		t.Fatalf("returnTo = %q", got)
	}
}

func TestContextAcceptsAllowlistedFirstPartyReturnOrigin(t *testing.T) {
	service, transactions, _, _ := newDirectLoginTestService()
	request := httptest.NewRequest(http.MethodPost, "/api/auth/login/context", strings.NewReader(`{"returnTo":"https://opc.shiguanglab.com/workspaces?view=mine"}`))
	request.Header.Set("Origin", "https://shiguanglab.com")
	response := httptest.NewRecorder()

	service.Context(response, request)

	var body struct {
		TransactionID string `json:"transactionId"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if got := transactions.attempts[body.TransactionID].ReturnTo; got != "https://opc.shiguanglab.com/workspaces?view=mine" {
		t.Fatalf("returnTo = %q", got)
	}
}

func TestLoginLocationReturnsToOriginalAllowlistedProduct(t *testing.T) {
	service, _, _, _ := newDirectLoginTestService()
	location := service.LoginLocation("https", "opc.shiguanglab.com", "/workspaces")
	if location != "https://shiguanglab.com/login?return_to=https%3A%2F%2Fopc.shiguanglab.com%2Fworkspaces" {
		t.Fatalf("location = %q", location)
	}
}

func TestPasswordCreatesOpaquePlatformSessionWithoutOIDCCallback(t *testing.T) {
	service, transactions, upstream, sessions := newDirectLoginTestService()
	transactions.attempts["transaction"] = loginAttempt{
		CSRFToken: "csrf-token",
		ReturnTo:  "/app/sichen",
		CreatedAt: time.Now().UTC(),
	}
	upstream.passwordSession = zitadel.Session{
		ID:          "zitadel-session",
		Token:       "zitadel-session-token",
		Subject:     "zitadel-user",
		LoginName:   "alice@example.com",
		DisplayName: "Alice",
	}
	upstream.profileUser = zitadel.User{
		ID: "zitadel-user", LoginName: "alice@example.com", DisplayName: "Alice", Email: "alice@example.com",
	}
	request := httptest.NewRequest(
		http.MethodPost,
		"/api/auth/login/password",
		strings.NewReader(`{"transactionId":"transaction","loginName":"alice@example.com","password":"correct horse","csrfToken":"csrf-token"}`),
	)
	request.Header.Set("Origin", "https://shiguanglab.com")
	request.AddCookie(&http.Cookie{Name: csrfCookieName, Value: "csrf-token"})
	response := httptest.NewRecorder()

	service.Password(response, request)

	if response.Code != http.StatusOK {
		t.Fatalf("status = %d body=%s", response.Code, response.Body.String())
	}
	var body map[string]string
	if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body["redirect"] != "/app/sichen" {
		t.Fatalf("redirect = %q", body["redirect"])
	}
	if upstream.loginName != "alice@example.com" || upstream.password != "correct horse" {
		t.Fatalf("upstream credentials = %q / %q", upstream.loginName, upstream.password)
	}
	if _, ok := transactions.attempts["transaction"]; ok {
		t.Fatal("login transaction was not consumed")
	}

	var platformCookie *http.Cookie
	for _, cookie := range response.Result().Cookies() {
		if cookie.Name == "__Secure-sg_session" {
			platformCookie = cookie
		}
	}
	if platformCookie == nil || platformCookie.Value == "" || !platformCookie.HttpOnly || !platformCookie.Secure {
		t.Fatalf("platform cookie = %#v", platformCookie)
	}
	value, err := sessions.Get(context.Background(), platformCookie.Value)
	if err != nil {
		t.Fatal(err)
	}
	if value.Subject != "zitadel-user" ||
		value.Email != "alice@example.com" ||
		value.PreferredUsername != "alice@example.com" ||
		value.UpstreamSessionID != "zitadel-session" ||
		value.UpstreamSessionToken != "zitadel-session-token" ||
		len(value.AuthenticationMethods) != 1 ||
		value.AuthenticationMethods[0] != "pwd" {
		t.Fatalf("platform session = %#v", value)
	}
}

func TestCreateLocalBrokerStoresBrokerOnlyCredential(t *testing.T) {
	service, _, upstream, sessions := newDirectLoginTestService()
	upstream.passwordSession = zitadel.Session{
		ID:          "zitadel-broker-session",
		Token:       "zitadel-broker-token",
		Subject:     "zitadel-user",
		LoginName:   "alice@example.com",
		DisplayName: "Alice",
	}
	upstream.profileUser = zitadel.User{
		ID: "zitadel-user", LoginName: "alice@example.com", DisplayName: "Alice", Email: "alice@example.com",
	}

	brokerToken, value, err := service.CreateLocalBroker(
		context.Background(),
		"127.0.0.1",
		"alice@example.com",
		"correct horse",
		"product",
		12*time.Hour,
	)
	if err != nil {
		t.Fatal(err)
	}
	if brokerToken == "" || value.CredentialKind != session.CredentialKindLocalBroker ||
		value.Subject != "zitadel-user" || value.CredentialExpiresAt.IsZero() {
		t.Fatalf("broker token=%q session=%#v", brokerToken, value)
	}
	stored, err := sessions.Get(context.Background(), brokerToken)
	if err != nil {
		t.Fatal(err)
	}
	if stored.UpstreamSessionToken != "zitadel-broker-token" || stored.Email != "alice@example.com" {
		t.Fatalf("stored broker=%#v", stored)
	}
	resolved, err := service.ResolveLocalBroker(context.Background(), brokerToken)
	if err != nil || resolved.Subject != "zitadel-user" {
		t.Fatalf("resolved=%#v err=%v", resolved, err)
	}
	request := httptest.NewRequest(http.MethodGet, "/api/auth/session", nil)
	request.AddCookie(&http.Cookie{Name: "__Secure-sg_session", Value: brokerToken})
	response := httptest.NewRecorder()
	service.Session(response, request)
	if response.Code != http.StatusUnauthorized {
		t.Fatalf("broker accepted as browser session: status=%d body=%s", response.Code, response.Body.String())
	}
}

func TestCreateLocalBrokerRejectsInvalidCredentialsWithoutPersisting(t *testing.T) {
	service, _, upstream, sessions := newDirectLoginTestService()
	upstream.err = &zitadel.APIError{StatusCode: http.StatusUnauthorized}

	brokerToken, _, err := service.CreateLocalBroker(
		context.Background(), "127.0.0.1", "alice@example.com", "wrong", "product", time.Hour,
	)
	if !errors.Is(err, ErrBrokerInvalidCredentials) || brokerToken != "" {
		t.Fatalf("token=%q err=%v", brokerToken, err)
	}
	if _, err := sessions.Get(context.Background(), ""); !errors.Is(err, session.ErrNotFound) {
		t.Fatalf("unexpected stored broker: %v", err)
	}
}

func TestSendEmailCodeStartsZITADELOTPChallenge(t *testing.T) {
	service, transactions, upstream, _ := newDirectLoginTestService()
	transactions.attempts["transaction"] = loginAttempt{
		CSRFToken: "csrf-token",
		ReturnTo:  "/app/sichen",
		CreatedAt: time.Now().UTC(),
	}
	upstream.emailOTPChallenge = zitadel.EmailOTPChallenge{
		SessionID: "otp-session", SessionToken: "otp-session-token",
	}
	request := httptest.NewRequest(
		http.MethodPost,
		"/api/auth/login/email/code",
		strings.NewReader(`{"transactionId":"transaction","email":"ALICE@example.com","csrfToken":"csrf-token"}`),
	)
	request.Header.Set("Origin", "https://shiguanglab.com")
	request.AddCookie(&http.Cookie{Name: csrfCookieName, Value: "csrf-token"})
	response := httptest.NewRecorder()

	service.SendEmailCode(response, request)

	if response.Code != http.StatusAccepted {
		t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
	}
	attempt := transactions.attempts["transaction"]
	if upstream.otpEmail != "alice@example.com" || attempt.Email != "alice@example.com" ||
		attempt.OTPSessionID != "otp-session" || attempt.OTPSessionToken != "otp-session-token" ||
		!attempt.OTPChallengeRequested ||
		upstream.otpURLTemplate != "https://shiguanglab.com/api/auth/login/email/callback?transaction_id=transaction&code={{.Code}}" {
		t.Fatalf("email=%q template=%q attempt=%#v", upstream.otpEmail, upstream.otpURLTemplate, attempt)
	}
}

func TestVerifyEmailCodeCreatesOpaquePlatformSession(t *testing.T) {
	service, transactions, upstream, sessions := newDirectLoginTestService()
	transactions.attempts["transaction"] = loginAttempt{
		CSRFToken: "csrf-token", ReturnTo: "/app/sichen", Email: "alice@example.com",
		OTPSessionID: "otp-session", OTPSessionToken: "otp-session-token", OTPChallengeRequested: true,
		CreatedAt: time.Now().UTC(),
	}
	upstream.emailOTPSession = zitadel.Session{
		ID: "otp-session", Token: "rotated-session-token", Subject: "zitadel-user",
		LoginName: "alice", DisplayName: "Alice",
	}
	upstream.profileUser = zitadel.User{
		ID: "zitadel-user", LoginName: "alice", DisplayName: "Alice", Email: "alice@example.com",
	}
	request := httptest.NewRequest(
		http.MethodPost,
		"/api/auth/login/email/verify",
		strings.NewReader(`{"transactionId":"transaction","code":"12345678","csrfToken":"csrf-token"}`),
	)
	request.Header.Set("Origin", "https://shiguanglab.com")
	request.AddCookie(&http.Cookie{Name: csrfCookieName, Value: "csrf-token"})
	response := httptest.NewRecorder()

	service.VerifyEmailCode(response, request)

	if response.Code != http.StatusOK || upstream.otpSessionID != "otp-session" || upstream.otpCode != "12345678" {
		t.Fatalf("status=%d body=%s session=%q code=%q", response.Code, response.Body.String(), upstream.otpSessionID, upstream.otpCode)
	}
	if _, ok := transactions.attempts["transaction"]; ok {
		t.Fatal("email OTP login transaction was not consumed")
	}
	var platformCookie *http.Cookie
	for _, cookie := range response.Result().Cookies() {
		if cookie.Name == "__Secure-sg_session" {
			platformCookie = cookie
		}
	}
	if platformCookie == nil || platformCookie.Value == "" {
		t.Fatalf("platform cookie=%#v", platformCookie)
	}
	value, err := sessions.Get(context.Background(), platformCookie.Value)
	if err != nil {
		t.Fatal(err)
	}
	if value.Subject != "zitadel-user" || value.Email != "alice@example.com" ||
		value.UpstreamSessionToken != "rotated-session-token" || len(value.AuthenticationMethods) != 1 ||
		value.AuthenticationMethods[0] != "otp" {
		t.Fatalf("platform session=%#v", value)
	}
}

func TestEmailCodeCallbackCreatesSessionAndRedirects(t *testing.T) {
	service, transactions, upstream, sessions := newDirectLoginTestService()
	transactions.attempts["transaction"] = loginAttempt{
		CSRFToken: "csrf-token", ReturnTo: "/app/sichen", Email: "alice@example.com",
		OTPSessionID: "otp-session", OTPSessionToken: "otp-session-token", OTPChallengeRequested: true,
		CreatedAt: time.Now().UTC(),
	}
	upstream.emailOTPSession = zitadel.Session{
		ID: "otp-session", Token: "rotated-session-token", Subject: "zitadel-user",
		LoginName: "alice", DisplayName: "Alice",
	}
	upstream.profileUser = zitadel.User{
		ID: "zitadel-user", LoginName: "alice", DisplayName: "Alice", Email: "alice@example.com",
	}
	request := httptest.NewRequest(
		http.MethodGet,
		"/api/auth/login/email/callback?transaction_id=transaction&code=12345678",
		nil,
	)
	request.AddCookie(&http.Cookie{Name: csrfCookieName, Value: "csrf-token"})
	response := httptest.NewRecorder()

	service.EmailCodeCallback(response, request)

	if response.Code != http.StatusSeeOther || response.Header().Get("Location") != "/app/sichen" ||
		upstream.otpSessionID != "otp-session" || upstream.otpCode != "12345678" {
		t.Fatalf("status=%d location=%q session=%q code=%q", response.Code, response.Header().Get("Location"), upstream.otpSessionID, upstream.otpCode)
	}
	if _, ok := transactions.attempts["transaction"]; ok {
		t.Fatal("email OTP login transaction was not consumed")
	}
	var platformCookie *http.Cookie
	for _, cookie := range response.Result().Cookies() {
		if cookie.Name == "__Secure-sg_session" {
			platformCookie = cookie
		}
	}
	if platformCookie == nil || platformCookie.Value == "" {
		t.Fatalf("platform cookie=%#v", platformCookie)
	}
	if _, err := sessions.Get(context.Background(), platformCookie.Value); err != nil {
		t.Fatal(err)
	}
}

func TestEmailCodeCallbackRequiresOriginalBrowser(t *testing.T) {
	service, transactions, upstream, _ := newDirectLoginTestService()
	transactions.attempts["transaction"] = loginAttempt{
		CSRFToken: "csrf-token", Email: "alice@example.com", OTPSessionID: "otp-session",
		OTPChallengeRequested: true, CreatedAt: time.Now().UTC(),
	}
	request := httptest.NewRequest(
		http.MethodGet,
		"/api/auth/login/email/callback?transaction_id=transaction&code=12345678",
		nil,
	)
	response := httptest.NewRecorder()

	service.EmailCodeCallback(response, request)

	if response.Code != http.StatusSeeOther ||
		response.Header().Get("Location") != "https://shiguanglab.com/login?mode=email&email_status=browser" {
		t.Fatalf("status=%d location=%q", response.Code, response.Header().Get("Location"))
	}
	if upstream.otpCode != "" {
		t.Fatalf("unexpected verification code=%q", upstream.otpCode)
	}
	if _, ok := transactions.attempts["transaction"]; !ok {
		t.Fatal("browser mismatch consumed the login transaction")
	}
}

func TestVerifyEmailCodeKeepsAttemptAfterInvalidCode(t *testing.T) {
	service, transactions, upstream, _ := newDirectLoginTestService()
	transactions.attempts["transaction"] = loginAttempt{
		CSRFToken: "csrf-token", Email: "alice@example.com", OTPSessionID: "otp-session",
		OTPChallengeRequested: true, CreatedAt: time.Now().UTC(),
	}
	upstream.emailOTPErr = &zitadel.APIError{StatusCode: http.StatusBadRequest}
	request := httptest.NewRequest(
		http.MethodPost,
		"/api/auth/login/email/verify",
		strings.NewReader(`{"transactionId":"transaction","code":"000000","csrfToken":"csrf-token"}`),
	)
	request.Header.Set("Origin", "https://shiguanglab.com")
	request.AddCookie(&http.Cookie{Name: csrfCookieName, Value: "csrf-token"})
	response := httptest.NewRecorder()

	service.VerifyEmailCode(response, request)

	if response.Code != http.StatusUnauthorized {
		t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
	}
	if _, ok := transactions.attempts["transaction"]; !ok {
		t.Fatal("invalid code consumed the login transaction")
	}
}

func TestProfileReturnsCanonicalZITADELUser(t *testing.T) {
	service, _, upstream, sessions := newDirectLoginTestService()
	now := time.Now().UTC()
	if err := sessions.Put(context.Background(), "profile-session", session.Session{
		Subject: "zitadel-user", CreatedAt: now, LastSeenAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	upstream.profileUser = zitadel.User{
		ID: "zitadel-user", LoginName: "alice@example.com", DisplayName: "Alice Zhang",
		GivenName: "Alice", FamilyName: "Zhang", NickName: "Ali", PreferredLanguage: "zh-CN",
		Gender: "GENDER_FEMALE", Email: "alice@example.com", EmailVerified: true,
		Phone: "+8613800000000", PhoneVerified: true, State: "USER_STATE_ACTIVE",
	}
	request := httptest.NewRequest(http.MethodGet, "/api/account/profile", nil)
	request.AddCookie(&http.Cookie{Name: "__Secure-sg_session", Value: "profile-session"})
	response := httptest.NewRecorder()

	service.Profile(response, request)

	if response.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
	}
	var body struct {
		ID            string `json:"id"`
		Email         string `json:"email"`
		EmailVerified bool   `json:"emailVerified"`
		Phone         string `json:"phone"`
		PhoneVerified bool   `json:"phoneVerified"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body.ID != "zitadel-user" || body.Email != "alice@example.com" || !body.EmailVerified ||
		body.Phone != "+8613800000000" || !body.PhoneVerified || upstream.profileUserID != "zitadel-user" {
		t.Fatalf("profile=%#v requestedUser=%q", body, upstream.profileUserID)
	}
	refreshed, err := sessions.Get(context.Background(), "profile-session")
	if err != nil {
		t.Fatal(err)
	}
	if refreshed.Email != "alice@example.com" || refreshed.DisplayName != "Alice Zhang" ||
		refreshed.PreferredUsername != "alice@example.com" {
		t.Fatalf("session summary=%#v", refreshed)
	}
}

func TestProfileRequiresSession(t *testing.T) {
	service, _, _, _ := newDirectLoginTestService()
	response := httptest.NewRecorder()

	service.Profile(response, httptest.NewRequest(http.MethodGet, "/api/account/profile", nil))

	if response.Code != http.StatusUnauthorized {
		t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
	}
}

func TestPasswordRejectsCSRFBeforeCallingZITADEL(t *testing.T) {
	service, transactions, upstream, _ := newDirectLoginTestService()
	transactions.attempts["transaction"] = loginAttempt{
		CSRFToken: "expected",
		ReturnTo:  "/",
		CreatedAt: time.Now().UTC(),
	}
	request := httptest.NewRequest(
		http.MethodPost,
		"/api/auth/login/password",
		strings.NewReader(`{"transactionId":"transaction","loginName":"alice","password":"secret","csrfToken":"tampered"}`),
	)
	request.Header.Set("Origin", "https://shiguanglab.com")
	request.AddCookie(&http.Cookie{Name: csrfCookieName, Value: "tampered"})
	response := httptest.NewRecorder()

	service.Password(response, request)

	if response.Code != http.StatusForbidden || upstream.calls != 0 {
		t.Fatalf("status = %d upstream calls=%d", response.Code, upstream.calls)
	}
}

func TestRegisterCreatesUnverifiedZITADELUser(t *testing.T) {
	service, transactions, upstream, _ := newDirectLoginTestService()
	transactions.attempts["registration"] = loginAttempt{
		CSRFToken: "csrf-token",
		ReturnTo:  "/login",
		CreatedAt: time.Now().UTC(),
	}
	request := httptest.NewRequest(
		http.MethodPost,
		"/api/auth/register",
		strings.NewReader(`{"transactionId":"registration","csrfToken":"csrf-token","username":"alice_01","email":"ALICE@example.com","password":"Password123"}`),
	)
	request.Header.Set("Origin", "https://shiguanglab.com")
	request.AddCookie(&http.Cookie{Name: csrfCookieName, Value: "csrf-token"})
	response := httptest.NewRecorder()

	service.Register(response, request)

	if response.Code != http.StatusCreated {
		t.Fatalf("status = %d body=%s", response.Code, response.Body.String())
	}
	if upstream.createdUsername != "alice_01" || upstream.createdEmail != "alice@example.com" ||
		upstream.createdPassword != "Password123" {
		t.Fatalf("created user = %q / %q", upstream.createdUsername, upstream.createdEmail)
	}
	if _, ok := transactions.attempts["registration"]; ok {
		t.Fatal("registration transaction was not consumed")
	}
}

func TestRegisterMapsDuplicateUserToConflict(t *testing.T) {
	service, transactions, upstream, _ := newDirectLoginTestService()
	transactions.attempts["registration"] = loginAttempt{
		CSRFToken: "csrf-token",
		CreatedAt: time.Now().UTC(),
	}
	upstream.err = &zitadel.APIError{StatusCode: http.StatusConflict}
	request := httptest.NewRequest(
		http.MethodPost,
		"/api/auth/register",
		strings.NewReader(`{"transactionId":"registration","csrfToken":"csrf-token","username":"alice_01","email":"alice@example.com","password":"Password123"}`),
	)
	request.Header.Set("Origin", "https://shiguanglab.com")
	request.AddCookie(&http.Cookie{Name: csrfCookieName, Value: "csrf-token"})
	response := httptest.NewRecorder()

	service.Register(response, request)

	if response.Code != http.StatusConflict {
		t.Fatalf("status = %d body=%s", response.Code, response.Body.String())
	}
}

func newDirectLoginTestService() (*Service, *fakeTransactionRepository, *fakeZitadelSessionClient, *session.MemoryStore) {
	transactions := &fakeTransactionRepository{
		attempts:     make(map[string]loginAttempt),
		transactions: make(map[string]transaction),
		links:        make(map[string]linkTransaction),
		federated:    make(map[string]federatedRegistration),
	}
	upstream := &fakeZitadelSessionClient{}
	sessions := session.NewMemoryStore()
	return &Service{
		cfg: config.Config{
			PublicOrigin:        "https://shiguanglab.com",
			SessionCookieName:   "__Secure-sg_session",
			SessionCookieDomain: ".shiguanglab.com",
			AbsoluteTTL:         7 * 24 * time.Hour,
			IdleTTL:             12 * time.Hour,
			AllowedReturnOrigins: []string{
				"https://shiguanglab.com",
				"https://opc.shiguanglab.com",
			},
			DefaultEntitlements: []string{"superagents:access"},
			OIDCProviderIDs:     map[string]string{"github": "383564589272399875"},
		},
		sessions:     sessions,
		transactions: transactions,
		zitadel:      upstream,
		logger:       slog.New(slog.NewTextHandler(io.Discard, nil)),
	}, transactions, upstream, sessions
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(request *http.Request) (*http.Response, error) {
	return f(request)
}

type fakeTransactionRepository struct {
	mu           sync.Mutex
	attempts     map[string]loginAttempt
	transactions map[string]transaction
	links        map[string]linkTransaction
	federated    map[string]federatedRegistration
}

func (f *fakeTransactionRepository) putTransaction(_ context.Context, value transaction) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.transactions == nil {
		f.transactions = make(map[string]transaction)
	}
	f.transactions[value.State] = value
	return nil
}

func (f *fakeTransactionRepository) getTransaction(_ context.Context, id string) (transaction, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	value, ok := f.transactions[id]
	if !ok {
		return transaction{}, errTransactionNotFound
	}
	return value, nil
}

func (f *fakeTransactionRepository) deleteTransaction(_ context.Context, id string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.transactions, id)
	return nil
}

func (f *fakeTransactionRepository) putLinkTransaction(_ context.Context, value linkTransaction) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.links == nil {
		f.links = make(map[string]linkTransaction)
	}
	f.links[value.State] = value
	return nil
}

func (f *fakeTransactionRepository) getLinkTransaction(_ context.Context, id string) (linkTransaction, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	value, ok := f.links[id]
	if !ok {
		return linkTransaction{}, errTransactionNotFound
	}
	return value, nil
}

func (f *fakeTransactionRepository) deleteLinkTransaction(_ context.Context, id string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.links, id)
	return nil
}

func (f *fakeTransactionRepository) putAttempt(_ context.Context, id string, value loginAttempt) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.attempts[id] = value
	return nil
}

func (f *fakeTransactionRepository) getAttempt(_ context.Context, id string) (loginAttempt, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	value, ok := f.attempts[id]
	if !ok {
		return loginAttempt{}, errTransactionNotFound
	}
	return value, nil
}

func (f *fakeTransactionRepository) takeAttempt(_ context.Context, id string) (loginAttempt, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	value, ok := f.attempts[id]
	if !ok {
		return loginAttempt{}, errTransactionNotFound
	}
	delete(f.attempts, id)
	return value, nil
}

func (f *fakeTransactionRepository) deleteAttempt(_ context.Context, id string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.attempts, id)
	return nil
}

func (f *fakeTransactionRepository) putFederatedRegistration(_ context.Context, value federatedRegistration) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.federated == nil {
		f.federated = make(map[string]federatedRegistration)
	}
	f.federated[value.TransactionID] = value
	return nil
}

func (f *fakeTransactionRepository) getFederatedRegistration(_ context.Context, id string) (federatedRegistration, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	value, ok := f.federated[id]
	if !ok {
		return federatedRegistration{}, errTransactionNotFound
	}
	return value, nil
}

func (f *fakeTransactionRepository) takeFederatedRegistration(_ context.Context, id string) (federatedRegistration, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	value, ok := f.federated[id]
	if !ok {
		return federatedRegistration{}, errTransactionNotFound
	}
	delete(f.federated, id)
	return value, nil
}

func (f *fakeTransactionRepository) allowAttempt(context.Context, string) (bool, error) {
	return true, nil
}

func (f *fakeTransactionRepository) ping(context.Context) error {
	return nil
}

func (f *fakeTransactionRepository) close() error {
	return nil
}

type fakeZitadelSessionClient struct {
	createdEmailVerified bool

	passwordPolicyErr error
	passwordSession   zitadel.Session
	emailOTPChallenge zitadel.EmailOTPChallenge
	emailOTPSession   zitadel.Session
	emailOTPErr       error
	err               error
	calls             int
	loginName         string
	password          string
	otpEmail          string
	otpURLTemplate    string
	otpSessionID      string
	otpCode           string
	profileUser       zitadel.User
	profileUserID     string
	profileErr        error
	metadata          map[string]string
	metadataErr       error
	createdUsername   string
	createdEmail      string
	createdPassword   string
	createdLink       zitadel.IDPLink
	intentURL         string
	intentIDPID       string
	intentSuccessURL  string
	intentFailureURL  string
	intentInfo        zitadel.IDPInformation
	links             []zitadel.IDPLink
	addedUserID       string
	addedLink         zitadel.IDPLink
}

func (f *fakeZitadelSessionClient) GetPasswordPolicy(context.Context) (zitadel.PasswordPolicy, error) {
	return zitadel.PasswordPolicy{MinLength: 8, HasLowercase: true, HasUppercase: true, HasNumber: true, HasSymbol: true}, f.passwordPolicyErr
}

func (f *fakeZitadelSessionClient) GetUserByID(_ context.Context, userID string) (zitadel.User, error) {
	f.profileUserID = userID
	if f.profileErr != nil {
		return zitadel.User{}, f.profileErr
	}
	return f.profileUser, nil
}

func (f *fakeZitadelSessionClient) ListAuthorizations(
	_ context.Context,
	_ zitadel.AuthorizationFilter,
) ([]zitadel.Authorization, error) {
	return nil, nil
}

func (f *fakeZitadelSessionClient) PasswordSession(_ context.Context, loginName, password string) (zitadel.Session, error) {
	f.calls++
	f.loginName = loginName
	f.password = password
	if f.err != nil {
		return zitadel.Session{}, f.err
	}
	return f.passwordSession, nil
}

func (f *fakeZitadelSessionClient) StartEmailOTP(_ context.Context, email, urlTemplate string) (zitadel.EmailOTPChallenge, error) {
	f.calls++
	f.otpEmail = email
	f.otpURLTemplate = urlTemplate
	if f.emailOTPErr != nil {
		return zitadel.EmailOTPChallenge{}, f.emailOTPErr
	}
	return f.emailOTPChallenge, nil
}

func (f *fakeZitadelSessionClient) VerifyEmailOTP(_ context.Context, sessionID, code string) (zitadel.Session, error) {
	f.calls++
	f.otpSessionID = sessionID
	f.otpCode = code
	if f.emailOTPErr != nil {
		return zitadel.Session{}, f.emailOTPErr
	}
	return f.emailOTPSession, nil
}

func (f *fakeZitadelSessionClient) DeleteSession(context.Context, string, string) error {
	return nil
}

func (f *fakeZitadelSessionClient) CreateHumanUser(_ context.Context, username, email, password string) (zitadel.CreatedUser, error) {
	f.calls++
	f.createdUsername = username
	f.createdEmail = email
	f.createdPassword = password
	if f.err != nil {
		return zitadel.CreatedUser{}, f.err
	}
	return zitadel.CreatedUser{ID: "created-user"}, nil
}

func (f *fakeZitadelSessionClient) CreateHumanUserWithIDPLink(_ context.Context, username, email, password string, link zitadel.IDPLink, emailVerified bool) (zitadel.CreatedUser, error) {
	f.calls++
	f.createdUsername = username
	f.createdEmail = email
	f.createdPassword = password
	f.createdLink = link
	f.createdEmailVerified = emailVerified
	if f.err != nil {
		return zitadel.CreatedUser{}, f.err
	}
	return zitadel.CreatedUser{ID: "created-user"}, nil
}

func (f *fakeZitadelSessionClient) StartIdentityProviderIntent(_ context.Context, idpID, successURL, failureURL string) (string, error) {
	f.intentIDPID = idpID
	f.intentSuccessURL = successURL
	f.intentFailureURL = failureURL
	if f.err != nil {
		return "", f.err
	}
	return f.intentURL, nil
}

func (f *fakeZitadelSessionClient) RetrieveIdentityProviderIntent(context.Context, string, string) (zitadel.IDPInformation, error) {
	if f.err != nil {
		return zitadel.IDPInformation{}, f.err
	}
	return f.intentInfo, nil
}

func (f *fakeZitadelSessionClient) AddIDPLink(_ context.Context, userID string, link zitadel.IDPLink) error {
	f.addedUserID = userID
	f.addedLink = link
	if f.err != nil {
		return f.err
	}
	f.links = append(f.links, link)
	return nil
}

func (f *fakeZitadelSessionClient) ListIDPLinks(context.Context, string) ([]zitadel.IDPLink, error) {
	if f.err != nil {
		return nil, f.err
	}
	return append([]zitadel.IDPLink(nil), f.links...), nil
}

func (f *fakeZitadelSessionClient) UpdateHumanUser(_ context.Context, _ string, _ map[string]any) error {
	if f.err != nil {
		return f.err
	}
	return nil
}

func (f *fakeZitadelSessionClient) SetUserMetadata(_ context.Context, _ string, key, value string) error {
	if f.metadataErr != nil {
		return f.metadataErr
	}
	if f.metadata == nil {
		f.metadata = map[string]string{}
	}
	f.metadata[key] = value
	return nil
}

func (f *fakeZitadelSessionClient) GetUserMetadata(_ context.Context, _ string, key string) (string, error) {
	return f.metadata[key], nil
}

func TestUploadAvatarStoresInS3AndPersistsStaticURL(t *testing.T) {
	var uploadedPath string
	var uploadedAuth string
	var uploadedBody []byte
	s3Server := httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		if request.Method != http.MethodPut {
			t.Fatalf("unexpected S3 method %s", request.Method)
		}
		uploadedPath = request.URL.Path
		uploadedAuth = request.Header.Get("Authorization")
		uploadedBody, _ = io.ReadAll(request.Body)
		response.WriteHeader(http.StatusOK)
	}))
	defer s3Server.Close()

	service, _, zitadelClient, sessions := newDirectLoginTestService()
	service.cfg.S3Endpoint = strings.TrimPrefix(s3Server.URL, "http://")
	service.cfg.S3AccessKey = "test-key"
	service.cfg.S3SecretKey = "test-secret"
	service.cfg.S3Bucket = "public-media"
	service.cfg.StaticBaseURL = "https://static.shiguanglab.com"
	service.providerHTTP = s3Server.Client()
	zitadelClient.profileUser = zitadel.User{
		ID:          "user-1",
		LoginName:   "alice",
		DisplayName: "Alice",
		Email:       "alice@example.com",
	}

	sessionID := "session-avatar-1"
	now := time.Now().UTC()
	if err := sessions.Put(context.Background(), sessionID, session.Session{
		Subject:           "user-1",
		PreferredUsername: "alice",
		DisplayName:       "Alice",
		Email:             "alice@example.com",
		CreatedAt:         now,
		LastSeenAt:        now,
	}); err != nil {
		t.Fatalf("put session: %v", err)
	}

	var body bytes.Buffer
	writer := multipart.NewWriter(&body)
	partHeader := make(textproto.MIMEHeader)
	partHeader.Set("Content-Disposition", `form-data; name="file"; filename="avatar.PNG"`)
	partHeader.Set("Content-Type", "application/octet-stream")
	part, err := writer.CreatePart(partHeader)
	if err != nil {
		t.Fatalf("create multipart: %v", err)
	}
	pngBytes := []byte("\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR")
	if _, err := part.Write(pngBytes); err != nil {
		t.Fatalf("write part: %v", err)
	}
	if err := writer.Close(); err != nil {
		t.Fatalf("close writer: %v", err)
	}

	request := httptest.NewRequest(http.MethodPost, "/api/account/avatar", &body)
	request.Header.Set("Content-Type", writer.FormDataContentType())
	request.AddCookie(&http.Cookie{Name: service.cfg.SessionCookieName, Value: sessionID})
	response := httptest.NewRecorder()

	service.UploadAvatar(response, request)

	if response.Code != http.StatusOK {
		t.Fatalf("status = %d body=%s", response.Code, response.Body.String())
	}
	if !strings.HasPrefix(uploadedPath, "/public-media/avatars/") || !strings.HasSuffix(uploadedPath, ".png") {
		t.Fatalf("uploadedPath = %q", uploadedPath)
	}
	if !strings.HasPrefix(uploadedAuth, "AWS4-HMAC-SHA256 Credential=test-key/") {
		t.Fatalf("uploadedAuth = %q", uploadedAuth)
	}
	if !bytes.Equal(uploadedBody, pngBytes) {
		t.Fatalf("uploaded body mismatch")
	}

	var result struct {
		AvatarURL string `json:"avatarURL"`
		Hash      string `json:"hash"`
	}
	if err := json.NewDecoder(response.Body).Decode(&result); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	wantURL := "https://static.shiguanglab.com/avatars/" + result.Hash + ".png"
	if result.AvatarURL != wantURL {
		t.Fatalf("avatarURL = %q, want %q", result.AvatarURL, wantURL)
	}
	if zitadelClient.metadata["avatar_url"] != wantURL {
		t.Fatalf("persisted metadata = %q, want %q", zitadelClient.metadata["avatar_url"], wantURL)
	}
}

var _ transactionRepository = (*fakeTransactionRepository)(nil)
var _ zitadelSessionClient = (*fakeZitadelSessionClient)(nil)
