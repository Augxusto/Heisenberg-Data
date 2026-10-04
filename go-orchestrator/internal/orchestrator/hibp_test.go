package orchestrator

import (
	"context"
	"crypto/sha1"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/ovrride/osint-orchestrator/internal/models"
)

func TestHIBPCollectorUsesRangeLookupAndReturnsMetadata(t *testing.T) {
	email := "victim@example.com"
	digest := sha1.Sum([]byte(email))
	hash := strings.ToUpper(hex.EncodeToString(digest[:]))

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("User-Agent") != "Heisenberg-Data-Test/1.0" {
			t.Fatalf("user-agent ausente: %q", r.Header.Get("User-Agent"))
		}
		switch r.URL.Path {
		case "/breachedaccount/range/" + hash[:6]:
			if r.Header.Get("hibp-api-key") != "test-key" {
				t.Fatal("chave HIBP não enviada na consulta autenticada")
			}
			fmt.Fprintf(w, `[{"hashSuffix":%q,"websites":["ExampleBreach"]}]`, hash[6:])
		case "/breaches":
			fmt.Fprint(w, `[{"Name":"ExampleBreach","Title":"Example Breach","Domain":"example.com","BreachDate":"2024-02-03","AddedDate":"2024-03-01T00:00:00Z","DataClasses":["Email addresses","Passwords"],"IsVerified":true,"IsSensitive":false}]`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	collector := NewHIBPCollector("test-key", "Heisenberg-Data-Test/1.0")
	collector.baseURL = server.URL
	collector.client = server.Client()
	result := collector.Collect(context.Background(), models.Target{Type: models.TargetEmail, Value: email})
	if result.Error != "" {
		t.Fatal(result.Error)
	}
	report, ok := result.Data.(models.EmailBreachReport)
	if !ok {
		t.Fatalf("tipo de resultado inesperado: %T", result.Data)
	}
	if report.Status != models.BreachStatusFound || report.Count != 1 {
		t.Fatalf("relatório inesperado: %#v", report)
	}
	if !report.Breaches[0].PasswordsExposed || !report.Breaches[0].Verified {
		t.Fatalf("metadados não preservados: %#v", report.Breaches[0])
	}
}

func TestHIBPCollectorWithoutKeyReportsNotConfigured(t *testing.T) {
	result := NewHIBPCollector("", "").Collect(context.Background(), models.Target{
		Type: models.TargetEmail, Value: "victim@example.com",
	})
	report := result.Data.(models.EmailBreachReport)
	if report.Status != models.BreachStatusNotConfigured || result.Error != "" {
		t.Fatalf("estado inesperado: %#v / %q", report, result.Error)
	}
}
