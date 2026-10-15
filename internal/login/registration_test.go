package login

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/shiguanglab/auth-service/internal/zitadel"
)

func TestRegistrationContextsExposeEffectivePasswordPolicy(t *testing.T) {
	for _, federated := range []bool{false, true} {
		service, transactions, _, _ := newDirectLoginTestService()
		transactions.federated["registration"] = federatedRegistration{TransactionID: "registration", CSRFToken: "csrf-token"}
		request := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(`{"transactionId":"registration"}`))
		request.Header.Set("Origin", "https://shiguanglab.com")
		response := httptest.NewRecorder()
		if federated {
			service.FederatedRegistrationContext(response, request)
		} else {
			service.RegistrationContext(response, request)
		}
		var body struct {
			Policy zitadel.PasswordPolicy `json:"passwordPolicy"`
		}
		if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
			t.Fatal(err)
		}
		if response.Code != http.StatusOK || body.Policy.MinLength != 8 || !body.Policy.HasSymbol || !body.Policy.HasLowercase || !body.Policy.HasUppercase || !body.Policy.HasNumber {
			t.Fatalf("federated=%v status=%d body=%s", federated, response.Code, response.Body.String())
		}
	}
}

func TestRegistrationContextFailsWhenPolicyUnavailable(t *testing.T) {
	service, transactions, upstream, _ := newDirectLoginTestService()
	upstream.passwordPolicyErr = errors.New("policy unavailable")
	request := httptest.NewRequest(http.MethodPost, "/", nil)
	request.Header.Set("Origin", "https://shiguanglab.com")
	response := httptest.NewRecorder()
	service.RegistrationContext(response, request)
	if response.Code != http.StatusInternalServerError || len(transactions.attempts) != 0 || len(response.Result().Cookies()) != 0 {
		t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
	}
}

func TestRegistrationReturnsUpstreamValidationReason(t *testing.T) {
	for _, federated := range []bool{false, true} {
		for _, status := range []int{http.StatusBadRequest, http.StatusInternalServerError} {
			service, transactions, upstream, _ := newDirectLoginTestService()
			service.cfg.OIDCProviderIDs = map[string]string{"github": "github-idp"}
			transactions.attempts["registration"] = loginAttempt{CSRFToken: "csrf-token"}
			transactions.federated["registration"] = federatedRegistration{
				TransactionID: "registration", CSRFToken: "csrf-token", Provider: "github", IDPID: "github-idp", ExternalUserID: "external-user",
			}
			upstream.err = &zitadel.APIError{StatusCode: status, Message: "密码必须包含符号 (COMMA-ZDLwA)"}
			request := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(`{"transactionId":"registration","csrfToken":"csrf-token","username":"alice_01","email":"alice@example.com","password":"Password123"}`))
			request.Header.Set("Origin", "https://shiguanglab.com")
			request.AddCookie(&http.Cookie{Name: csrfCookieName, Value: "csrf-token"})
			response := httptest.NewRecorder()
			if federated {
				service.RegisterFederated(response, request)
			} else {
				service.Register(response, request)
			}
			if response.Code != status {
				t.Fatalf("federated=%v status=%d body=%s", federated, response.Code, response.Body.String())
			}
			var body map[string]string
			if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
				t.Fatal(err)
			}
			if status == http.StatusBadRequest && (body["error"] != "registration_rejected" || body["message"] != upstream.err.(*zitadel.APIError).Message) {
				t.Fatalf("validation reason was lost: %s", response.Body.String())
			}
			if status == http.StatusInternalServerError && body["message"] != "" {
				t.Fatalf("internal error exposed: %s", response.Body.String())
			}
			if federated {
				if _, ok := transactions.federated["registration"]; !ok {
					t.Fatal("failed federated registration cannot be retried")
				}
			}
		}
	}
}
