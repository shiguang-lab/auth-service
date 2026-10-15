package login

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestGoogleRegistrationLocksEmailAndSkipsVerificationForEveryDomain(t *testing.T) {
	for _, email := range []string{"alice@gmail.com", "alice@sina.com", "alice@company.example"} {
		t.Run(email, func(t *testing.T) {
			service, transactions, upstream, _ := newDirectLoginTestService()
			service.cfg.OIDCProviderIDs = map[string]string{"google": "google-idp"}
			transactions.federated["registration"] = federatedRegistration{
				TransactionID: "registration", CSRFToken: "csrf-token", Provider: "google", IDPID: "google-idp",
				ExternalUserID: "google-subject", SuggestedEmail: email, ReturnTo: "/portal",
			}
			contextRequest := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(`{"transactionId":"registration"}`))
			contextRequest.Header.Set("Origin", "https://shiguanglab.com")
			contextResponse := httptest.NewRecorder()
			service.FederatedRegistrationContext(contextResponse, contextRequest)
			var contextBody struct {
				Email    string `json:"email"`
				ReadOnly bool   `json:"emailReadOnly"`
			}
			if err := json.Unmarshal(contextResponse.Body.Bytes(), &contextBody); err != nil {
				t.Fatal(err)
			}
			if contextResponse.Code != 200 || !contextBody.ReadOnly || contextBody.Email != email {
				t.Fatalf("context status=%d body=%s", contextResponse.Code, contextResponse.Body.String())
			}
			body, _ := json.Marshal(map[string]string{
				"transactionId": "registration", "csrfToken": "csrf-token", "username": "alice", "email": email, "password": "Password123!",
			})
			request := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(string(body)))
			request.Header.Set("Origin", "https://shiguanglab.com")
			request.AddCookie(&http.Cookie{Name: csrfCookieName, Value: "csrf-token"})
			response := httptest.NewRecorder()
			service.RegisterFederated(response, request)
			if response.Code != http.StatusCreated || upstream.createdEmail != email || !upstream.createdEmailVerified || upstream.createdLink.IDPID != "google-idp" {
				t.Fatalf("status=%d body=%s email=%q verified=%v", response.Code, response.Body.String(), upstream.createdEmail, upstream.createdEmailVerified)
			}
			if !strings.Contains(response.Body.String(), `"redirect":"/portal"`) || len(response.Result().Cookies()) == 0 {
				t.Fatal("Google registration did not sign in immediately")
			}
		})
	}
}

func TestGoogleRegistrationRejectsChangedOrMissingProviderEmail(t *testing.T) {
	for _, providerEmail := range []string{"alice@sina.com", ""} {
		service, transactions, upstream, _ := newDirectLoginTestService()
		service.cfg.OIDCProviderIDs = map[string]string{"google": "google-idp"}
		transactions.federated["registration"] = federatedRegistration{
			TransactionID: "registration", CSRFToken: "csrf-token", Provider: "google", IDPID: "google-idp", ExternalUserID: "google-subject", SuggestedEmail: providerEmail,
		}
		request := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(`{"transactionId":"registration","csrfToken":"csrf-token","username":"alice","email":"replacement@example.com","password":"Password123!"}`))
		request.Header.Set("Origin", "https://shiguanglab.com")
		request.AddCookie(&http.Cookie{Name: csrfCookieName, Value: "csrf-token"})
		response := httptest.NewRecorder()
		service.RegisterFederated(response, request)
		expected := "provider_email_mismatch"
		if providerEmail == "" {
			expected = "provider_email_missing"
		}
		if response.Code != 400 || !strings.Contains(response.Body.String(), expected) || upstream.calls != 0 {
			t.Fatalf("providerEmail=%q status=%d body=%s calls=%d", providerEmail, response.Code, response.Body.String(), upstream.calls)
		}
		if _, ok := transactions.federated["registration"]; !ok {
			t.Fatal("rejected registration cannot be retried")
		}
	}
}

func TestGoogleRegistrationContextRequiresProviderEmail(t *testing.T) {
	service, transactions, _, _ := newDirectLoginTestService()
	transactions.federated["registration"] = federatedRegistration{Provider: "google", CSRFToken: "csrf-token"}
	request := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(`{"transactionId":"registration"}`))
	request.Header.Set("Origin", "https://shiguanglab.com")
	response := httptest.NewRecorder()
	service.FederatedRegistrationContext(response, request)
	if response.Code != 400 || !strings.Contains(response.Body.String(), "provider_email_missing") {
		t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
	}
}
