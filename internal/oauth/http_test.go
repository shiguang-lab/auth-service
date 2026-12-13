package oauth

import (
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func newTestHandler(t *testing.T) (*Handler, *harness) {
	t.Helper()
	h := newHarness(t)
	return NewHandler(h.service, slog.New(slog.NewTextHandler(io.Discard, nil))), h
}

func TestMetadataDocumentAdvertisesOnlySupportedCapabilities(t *testing.T) {
	handler, _ := newTestHandler(t)
	response := httptest.NewRecorder()
	handler.Metadata(response, httptest.NewRequest(http.MethodGet, "/.well-known/oauth-authorization-server", nil))

	if response.Code != http.StatusOK {
		t.Fatalf("status = %d", response.Code)
	}
	var body map[string]any
	if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body["issuer"] != "https://shiguanglab.com" {
		t.Fatalf("issuer = %v", body["issuer"])
	}
	if body["authorization_endpoint"] != "https://shiguanglab.com/oauth/authorize" {
		t.Fatalf("authorization_endpoint = %v", body["authorization_endpoint"])
	}
	if body["token_endpoint"] != "https://shiguanglab.com/oauth/token" {
		t.Fatalf("token_endpoint = %v", body["token_endpoint"])
	}
	methods, _ := body["code_challenge_methods_supported"].([]any)
	if len(methods) != 1 || methods[0] != "S256" {
		t.Fatalf("only S256 may be advertised, got %v", body["code_challenge_methods_supported"])
	}
	auth, _ := body["token_endpoint_auth_methods_supported"].([]any)
	if len(auth) != 1 || auth[0] != "none" {
		t.Fatalf("public clients must advertise the none auth method, got %v", body["token_endpoint_auth_methods_supported"])
	}
}

// An invalid redirect_uri must never be echoed back as a redirect, otherwise the
// authorization endpoint becomes an open redirector.
func TestAuthorizeRendersErrorInsteadOfRedirecting(t *testing.T) {
	handler, h := newTestHandler(t)
	h.seedSession(t, "sess-1", testSubject, []string{testEntitle})
	_, challenge := pkcePair(t)

	query := url.Values{
		"response_type":         {"code"},
		"client_id":             {testClientID},
		"redirect_uri":          {"http://evil.com:8080/callback"},
		"scope":                 {"documents:read"},
		"state":                 {testState},
		"code_challenge":        {challenge},
		"code_challenge_method": {"S256"},
	}
	request := httptest.NewRequest(http.MethodGet, "/oauth/authorize?"+query.Encode(), nil)
	request.Header.Set("Cookie", cookieFor("sess-1"))
	response := httptest.NewRecorder()
	handler.Authorize(response, request)

	if response.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", response.Code)
	}
	if location := response.Header().Get("Location"); location != "" {
		t.Fatalf("must not redirect, got Location %q", location)
	}
	if !strings.Contains(response.Body.String(), "授权请求参数不合法") {
		t.Fatalf("unexpected body %q", response.Body.String())
	}
}

func TestAuthorizeRedirectsToLoginWhenUnauthenticated(t *testing.T) {
	handler, _ := newTestHandler(t)
	_, challenge := pkcePair(t)

	query := url.Values{
		"response_type":         {"code"},
		"client_id":             {testClientID},
		"redirect_uri":          {testRedirect},
		"scope":                 {"documents:read"},
		"state":                 {testState},
		"code_challenge":        {challenge},
		"code_challenge_method": {"S256"},
	}
	request := httptest.NewRequest(http.MethodGet, "/oauth/authorize?"+query.Encode(), nil)
	response := httptest.NewRecorder()
	handler.Authorize(response, request)

	if response.Code != http.StatusFound {
		t.Fatalf("status = %d, want 302", response.Code)
	}
	if !strings.HasPrefix(response.Header().Get("Location"), "https://shiguanglab.com/login?") {
		t.Fatalf("location = %q", response.Header().Get("Location"))
	}
}

func TestAuthorizePermissionErrorNamesTheRequestedClient(t *testing.T) {
	handler, h := newTestHandler(t)
	h.seedSession(t, "sess-1", testSubject, []string{testEntitle})
	_, challenge := pkcePair(t)
	query := url.Values{
		"response_type": {"code"}, "client_id": {"other-client"},
		"redirect_uri": {testRedirect}, "scope": {ScopeDocumentsRead},
		"state": {testState}, "code_challenge": {challenge}, "code_challenge_method": {"S256"},
	}
	request := httptest.NewRequest(http.MethodGet, "/oauth/authorize?"+query.Encode(), nil)
	request.Header.Set("Cookie", cookieFor("sess-1"))
	response := httptest.NewRecorder()
	handler.Authorize(response, request)
	if response.Code != http.StatusForbidden || !strings.Contains(response.Body.String(), "没有访问另一个客户端的权限") {
		t.Fatalf("wrong permission error: status=%d body=%s", response.Code, response.Body.String())
	}
	if strings.Contains(response.Body.String(), "知序资产中心") || response.Header().Get("Location") != "" {
		t.Fatal("permission failure must name the requested app and remain forbidden")
	}
}

func TestAuthorizeRedirectsToWebsiteAndContextIsSessionBound(t *testing.T) {
	handler, h := newTestHandler(t)
	h.seedSession(t, "sess-1", testSubject, []string{testEntitle})
	_, challenge := pkcePair(t)
	query := url.Values{"response_type": {"code"}, "client_id": {testClientID}, "redirect_uri": {testRedirect}, "scope": {"documents:read offline_access"}, "state": {testState}, "code_challenge": {challenge}, "code_challenge_method": {"S256"}}
	request := httptest.NewRequest(http.MethodGet, "/oauth/authorize?"+query.Encode(), nil)
	request.Header.Set("Cookie", cookieFor("sess-1"))
	response := httptest.NewRecorder()
	handler.Authorize(response, request)
	if response.Code != http.StatusFound {
		t.Fatalf("status=%d", response.Code)
	}
	location, err := url.Parse(response.Header().Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	if location.Host != "shiguanglab.com" || location.Path != "/auth/apps/"+testClientID+"/authorize" {
		t.Fatal("consent must render in Website")
	}
	id := location.Query().Get("request")
	if id == "" {
		t.Fatal("missing pending request")
	}
	contextURL := "/oauth/app/context?request=" + url.QueryEscape(id)
	for _, tc := range []struct {
		cookie string
		status int
	}{{"", 401}, {cookieFor("sess-1"), 200}} {
		request = httptest.NewRequest(http.MethodGet, contextURL, nil)
		request.Header.Set("Cookie", tc.cookie)
		response = httptest.NewRecorder()
		handler.AppContext(response, request)
		if response.Code != tc.status {
			t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
		}
		if response.Header().Get("Cache-Control") != "no-store" {
			t.Fatal("context must not be cached")
		}
		if tc.status == 200 {
			for _, expected := range []string{"知序资产中心 for Obsidian", "测试用户", "读取你的文档中心内容"} {
				if !strings.Contains(response.Body.String(), expected) {
					t.Fatalf("context missing %q", expected)
				}
			}
		}
	}
	h.seedSession(t, "sess-2", "other-user", []string{testEntitle})
	request = httptest.NewRequest(http.MethodGet, contextURL, nil)
	request.Header.Set("Cookie", cookieFor("sess-2"))
	response = httptest.NewRecorder()
	handler.AppContext(response, request)
	if response.Code != 403 {
		t.Fatal("another account must not read consent context")
	}
	if _, err := h.service.Consent(request.Context(), id, true, cookieFor("sess-1")); err != nil {
		t.Fatal("context reads must not consume authorization")
	}
}

func TestTokenEndpointCollapsesFailures(t *testing.T) {
	handler, _ := newTestHandler(t)
	form := url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {"never-issued"},
		"client_id":     {testClientID},
		"redirect_uri":  {testRedirect},
		"code_verifier": {strings.Repeat("x", 50)},
	}
	request := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response := httptest.NewRecorder()
	handler.Token(response, request)

	if response.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", response.Code)
	}
	var body map[string]string
	if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body["error"] != "invalid_grant" {
		t.Fatalf("error = %q", body["error"])
	}
	if len(body) != 1 {
		t.Fatalf("the response must not disclose which check failed: %v", body)
	}
	if response.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("token responses must not be cached")
	}
}

func TestTokenEndpointRejectsUnknownGrantType(t *testing.T) {
	handler, _ := newTestHandler(t)
	form := url.Values{"grant_type": {"password"}}
	request := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response := httptest.NewRecorder()
	handler.Token(response, request)

	if response.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", response.Code)
	}
	var body map[string]string
	if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body["error"] != "unsupported_grant_type" {
		t.Fatalf("error = %q", body["error"])
	}
}

func TestWebsiteDeviceContextAndDecisionContract(t *testing.T) {
	handler, h := newTestHandler(t)
	h.seedSession(t, "sess-website", testSubject, []string{testEntitle})
	started, err := h.service.StartDeviceAuthorization(t.Context(), testClientID, "documents:read offline_access")
	if err != nil {
		t.Fatal(err)
	}

	contextRequest := httptest.NewRequest(http.MethodGet, "/oauth/device/context?"+url.Values{"user_code": {started.UserCode}}.Encode(), nil)
	contextRequest.Header.Set("Cookie", cookieFor("sess-website"))
	contextResponse := httptest.NewRecorder()
	handler.DeviceContext(contextResponse, contextRequest)
	if contextResponse.Code != http.StatusOK {
		t.Fatalf("context status = %d body=%s", contextResponse.Code, contextResponse.Body.String())
	}
	var contextBody struct {
		UserCode   string        `json:"user_code"`
		ClientName string        `json:"client_name"`
		Scopes     []ScopePrompt `json:"scopes"`
	}
	if err := json.Unmarshal(contextResponse.Body.Bytes(), &contextBody); err != nil {
		t.Fatal(err)
	}
	if contextBody.UserCode != started.UserCode || contextBody.ClientName != "知序资产中心 for Obsidian" || len(contextBody.Scopes) != 2 {
		t.Fatalf("context body = %#v", contextBody)
	}

	form := url.Values{"user_code": {started.UserCode}, "decision": {"allow"}}
	decisionRequest := httptest.NewRequest(http.MethodPost, "/oauth/device/decision", strings.NewReader(form.Encode()))
	decisionRequest.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	decisionRequest.Header.Set("Cookie", cookieFor("sess-website"))
	decisionRequest.Header.Set("Origin", "https://shiguanglab.com")
	decisionResponse := httptest.NewRecorder()
	handler.DeviceDecision(decisionResponse, decisionRequest)
	if decisionResponse.Code != http.StatusOK || !strings.Contains(decisionResponse.Body.String(), `"status":"approved"`) {
		t.Fatalf("decision status = %d body=%s", decisionResponse.Code, decisionResponse.Body.String())
	}
	if _, err := h.service.ExchangeDevice(t.Context(), started.DeviceCode, testClientID); err != nil {
		t.Fatalf("approved device grant cannot be exchanged: %v", err)
	}
}

func TestWebsiteDeviceDecisionRejectsCrossSiteRequest(t *testing.T) {
	handler, _ := newTestHandler(t)
	request := httptest.NewRequest(http.MethodPost, "/oauth/device/decision", strings.NewReader("user_code=ABCD-EFGH&decision=allow"))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("Origin", "https://example.com")
	response := httptest.NewRecorder()
	handler.DeviceDecision(response, request)
	if response.Code != http.StatusForbidden || !strings.Contains(response.Body.String(), `"error":"invalid_origin"`) {
		t.Fatalf("status = %d body=%s", response.Code, response.Body.String())
	}
}

// RFC 7009: an unknown token still returns 200 so the endpoint cannot be used
// to probe for valid tokens.
func TestRevokeIsIdempotentForUnknownTokens(t *testing.T) {
	handler, _ := newTestHandler(t)
	form := url.Values{"token": {"nope"}}
	request := httptest.NewRequest(http.MethodPost, "/oauth/revoke", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response := httptest.NewRecorder()
	handler.Revoke(response, request)

	if response.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", response.Code)
	}
}

func TestConsentSubmitRejectsStaleForm(t *testing.T) {
	handler, _ := newTestHandler(t)
	form := url.Values{"consent_id": {"stale"}, "decision": {"allow"}}
	request := httptest.NewRequest(http.MethodPost, "/oauth/authorize", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response := httptest.NewRecorder()
	handler.ConsentSubmit(response, request)

	if response.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", response.Code)
	}
}

func TestWebsiteAuthorizeReturnsJSONWithoutNavigating(t *testing.T) {
	for _, authenticated := range []bool{false, true} {
		handler, h := newTestHandler(t)
		h.seedSession(t, "sess-1", testSubject, []string{testEntitle})
		_, challenge := pkcePair(t)
		query := url.Values{"response_type": {"code"}, "client_id": {testClientID}, "redirect_uri": {testRedirect}, "scope": {ScopeDocumentsRead}, "state": {testState}, "code_challenge": {challenge}, "code_challenge_method": {"S256"}}
		request := httptest.NewRequest(http.MethodGet, "/oauth/authorize?"+query.Encode(), nil)
		request.Header.Set("Accept", "application/json")
		if authenticated {
			request.Header.Set("Cookie", cookieFor("sess-1"))
		}
		response := httptest.NewRecorder()
		handler.Authorize(response, request)
		if response.Code != http.StatusOK || response.Header().Get("Location") != "" || response.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("unexpected website response: status=%d headers=%v body=%s", response.Code, response.Header(), response.Body.String())
		}
		var body struct{ Redirect string }
		if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
			t.Fatal(err)
		}
		location, err := url.Parse(body.Redirect)
		if err != nil {
			t.Fatal(err)
		}
		if authenticated {
			if location.Path != "/auth/apps/"+testClientID+"/authorize" || location.Query().Get("request") == "" {
				t.Fatalf("missing consent route: %s", body.Redirect)
			}
		} else if location.Path != "/login" || location.Query().Get("return_to") != "/oauth/authorize?"+query.Encode() {
			t.Fatalf("login must preserve the authorization request: %s", body.Redirect)
		}
	}

	handler, _ := newTestHandler(t)
	request := httptest.NewRequest(http.MethodGet, "/oauth/authorize?client_id="+testClientID+"&redirect_uri=https://evil.example", nil)
	request.Header.Set("Accept", "application/json")
	response := httptest.NewRecorder()
	handler.Authorize(response, request)
	if response.Code != http.StatusBadRequest || !strings.Contains(response.Header().Get("Content-Type"), "application/json") || strings.Contains(response.Body.String(), "evil.example") {
		t.Fatalf("invalid request must fail as JSON without echoing an untrusted URL: %s", response.Body.String())
	}
}

func TestWebsiteConsentPreservesSessionBindingPKCEAndSingleUse(t *testing.T) {
	for _, decision := range []string{"allow", "deny"} {
		t.Run(decision, func(t *testing.T) {
			handler, h := newTestHandler(t)
			h.seedSession(t, "sess-1", testSubject, []string{testEntitle})
			verifier, challenge := pkcePair(t)
			outcome, err := h.service.Authorize(t.Context(), defaultAuthorizeRequest(challenge))
			if err != nil {
				t.Fatal(err)
			}
			form := url.Values{"consent_id": {outcome.Consent.PendingID}, "decision": {decision}}
			submit := func(origin, cookie string) *httptest.ResponseRecorder {
				request := httptest.NewRequest(http.MethodPost, "/oauth/authorize", strings.NewReader(form.Encode()))
				request.Header.Set("Accept", "application/json")
				request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				request.Header.Set("Origin", origin)
				request.Header.Set("Cookie", cookie)
				response := httptest.NewRecorder()
				handler.ConsentSubmit(response, request)
				return response
			}
			if response := submit("https://evil.example", cookieFor("sess-1")); response.Code != http.StatusForbidden {
				t.Fatalf("cross-site submission status=%d", response.Code)
			}
			if response := submit(h.service.Issuer(), ""); response.Code != http.StatusBadRequest {
				t.Fatalf("anonymous submission status=%d", response.Code)
			}
			h.seedSession(t, "sess-other", "other-subject", []string{testEntitle})
			if response := submit(h.service.Issuer(), cookieFor("sess-other")); response.Code != http.StatusBadRequest {
				t.Fatalf("another user's submission status=%d", response.Code)
			}
			response := submit(h.service.Issuer(), cookieFor("sess-1"))
			if response.Code != http.StatusOK || response.Header().Get("Location") != "" || response.Header().Get("Cache-Control") != "no-store" {
				t.Fatalf("valid consent failed: status=%d body=%s", response.Code, response.Body.String())
			}
			var body struct{ Redirect string }
			if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
				t.Fatal(err)
			}
			location, err := url.Parse(body.Redirect)
			if err != nil || location.Query().Get("state") != testState {
				t.Fatalf("callback lost state: %s", body.Redirect)
			}
			if response := submit(h.service.Issuer(), cookieFor("sess-1")); response.Code != http.StatusBadRequest || !strings.Contains(response.Header().Get("Content-Type"), "application/json") {
				t.Fatal("consent must be single-use and report expiration as JSON")
			}
			if decision == "deny" {
				if location.Query().Get("code") != "" || location.Query().Get("error") != "access_denied" {
					t.Fatalf("denial must not issue a code: %s", body.Redirect)
				}
				return
			}
			code := location.Query().Get("code")
			if _, err := h.service.ExchangeCode(t.Context(), code, testClientID, testRedirect, verifier); err != nil {
				t.Fatalf("valid PKCE exchange failed: %v", err)
			}
			if _, err := h.service.ExchangeCode(t.Context(), code, testClientID, testRedirect, verifier); err == nil {
				t.Fatal("code must be single-use")
			}
			wrongPKCE, err := h.service.Authorize(t.Context(), defaultAuthorizeRequest(challenge))
			if err != nil {
				t.Fatal(err)
			}
			wrongCallback, err := h.service.Consent(t.Context(), wrongPKCE.Consent.PendingID, true, cookieFor("sess-1"))
			if err != nil {
				t.Fatal(err)
			}
			if _, err := h.service.ExchangeCode(t.Context(), queryParam(t, wrongCallback, "code"), testClientID, testRedirect, strings.Repeat("wrong-verifier", 4)); err == nil {
				t.Fatal("a wrong PKCE verifier must fail")
			}
		})
	}
}

func TestAppMetadataExposesOnlyRegisteredPublicFields(t *testing.T) {
	handler, _ := newTestHandler(t)
	for _, tc := range []struct {
		id     string
		status int
	}{{testClientID, 200}, {"unknown", 404}} {
		request := httptest.NewRequest(http.MethodGet, "/oauth/app?client_id="+tc.id, nil)
		response := httptest.NewRecorder()
		handler.AppMetadata(response, request)
		if response.Code != tc.status {
			t.Fatalf("status=%d", response.Code)
		}
		body := response.Body.String()
		for _, private := range []string{"entitlements", "audience", "redirect_uris", "session_credential"} {
			if strings.Contains(body, private) {
				t.Fatalf("metadata exposes %s", private)
			}
		}
	}
}

func TestUserInfoRequiresValidAccessToken(t *testing.T) {
	handler, h := newTestHandler(t)

	missing := httptest.NewRequest(http.MethodGet, "/oauth/userinfo", nil)
	missingRec := httptest.NewRecorder()
	handler.UserInfo(missingRec, missing)
	if missingRec.Code != http.StatusUnauthorized {
		t.Fatalf("missing token status = %d, want 401", missingRec.Code)
	}

	h.seedSession(t, "sess-1", testSubject, []string{testEntitle})
	tokens := h.issueTokens(t)
	req := httptest.NewRequest(http.MethodGet, "/oauth/userinfo", nil)
	req.Header.Set("Authorization", "Bearer "+tokens.AccessToken)
	rec := httptest.NewRecorder()
	handler.UserInfo(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("valid token status = %d, want 200 (%s)", rec.Code, rec.Body.String())
	}
	var payload map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
		t.Fatalf("decode userinfo: %v", err)
	}
	if payload["sub"] != testSubject {
		t.Fatalf("sub = %v, want %s", payload["sub"], testSubject)
	}
	if payload["name"] == "" {
		t.Fatalf("expected non-empty name, got %v", payload["name"])
	}
}
