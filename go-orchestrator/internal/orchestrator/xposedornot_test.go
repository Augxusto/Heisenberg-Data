package orchestrator

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/ovrride404/osint-orchestrator/internal/models"
)

func TestXposedOrNotCollectorReturnsPublicBreachMetadata(t *testing.T) {
	catalogueRequests := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/check-email/victim@example.com":
			fmt.Fprint(w, `{"breaches":[["ExampleBreach"]],"email":"victim@example.com","status":"success"}`)
		case "/v1/breaches":
			catalogueRequests++
			fmt.Fprint(w, `{"exposedBreaches":[{"breachID":"ExampleBreach","breachedDate":"2024-02-03T00:00:00+00:00","addedDate":"2024-03-01T00:00:00+00:00","domain":"example.com","exposedData":["Email addresses","Passwords"],"sensitive":false,"verified":true}]}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	collector := NewXposedOrNotCollector()
	collector.baseURL = server.URL
	collector.client = server.Client()
	for range 2 {
		result := collector.Collect(context.Background(), models.Target{Type: models.TargetEmail, Value: "victim@example.com"})
		if result.Error != "" {
			t.Fatal(result.Error)
		}
		report := result.Data.(models.EmailBreachReport)
		if report.Status != models.BreachStatusFound || report.Count != 1 {
			t.Fatalf("relatório inesperado: %#v", report)
		}
		if !report.Breaches[0].PasswordsExposed || !report.Breaches[0].Verified {
			t.Fatalf("metadados não preservados: %#v", report.Breaches[0])
		}
	}
	if catalogueRequests != 1 {
		t.Fatalf("catálogo deveria ser reutilizado do cache; recebeu %d chamadas", catalogueRequests)
	}
}

func TestXposedOrNotCollectorTreats404AsNotFound(t *testing.T) {
	server := httptest.NewServer(http.NotFoundHandler())
	defer server.Close()
	collector := NewXposedOrNotCollector()
	collector.baseURL = server.URL
	collector.client = server.Client()

	result := collector.Collect(context.Background(), models.Target{Type: models.TargetEmail, Value: "clear@example.com"})
	report := result.Data.(models.EmailBreachReport)
	if report.Status != models.BreachStatusNotFound || result.Error != "" {
		t.Fatalf("estado inesperado: %#v / %q", report, result.Error)
	}
}

func TestXposedOrNotCollectorReportsFreeTierLimit(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusTooManyRequests)
	}))
	defer server.Close()
	collector := NewXposedOrNotCollector()
	collector.baseURL = server.URL
	collector.client = server.Client()

	result := collector.Collect(context.Background(), models.Target{Type: models.TargetEmail, Value: "victim@example.com"})
	report := result.Data.(models.EmailBreachReport)
	if report.Status != models.BreachStatusError || report.Message == "" || result.Error == "" {
		t.Fatalf("erro de limite não foi preservado: %#v / %q", report, result.Error)
	}
}
