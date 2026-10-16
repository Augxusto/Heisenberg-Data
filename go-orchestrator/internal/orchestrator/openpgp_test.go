package orchestrator

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/ovrride404/osint-orchestrator/internal/models"
)

func TestOpenPGPCollectorParsesOnlyExactVerifiedIdentity(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/pks/lookup" || r.URL.Query().Get("op") != "index" || r.URL.Query().Get("options") != "mr" {
			t.Fatalf("requisição inesperada: %s", r.URL.String())
		}
		if r.URL.Query().Get("search") != "person@example.com" {
			t.Fatalf("search = %q", r.URL.Query().Get("search"))
		}
		io.WriteString(w, "info:1:1\npub:ABC123:1:2048:0::\nfpr:0123456789ABCDEF0123456789ABCDEF01234567\nuid:Person%20Example%20%3Cperson%40example.com%3E:0::\nuid:Other%20%3Cother%40example.com%3E:0::\n")
	}))
	defer server.Close()

	collector := NewOpenPGPCollector()
	collector.baseURL = server.URL
	collector.client = server.Client()
	result := collector.Collect(context.Background(), models.Target{Type: models.TargetEmail, Value: "person@example.com"})
	if result.Error != "" {
		t.Fatal(result.Error)
	}
	profiles, ok := result.Data.([]models.EmailProfile)
	if !ok || len(profiles) != 1 {
		t.Fatalf("resultado = %#v", result.Data)
	}
	if profiles[0].DisplayName != "Person Example" || profiles[0].Identifier != "0123456789ABCDEF0123456789ABCDEF01234567" {
		t.Fatalf("identidade inesperada: %+v", profiles[0])
	}
	if profiles[0].EmailAccountScore != 0.95 || profiles[0].AccountPersonScore != 0.7 {
		t.Fatalf("scores inesperados: %+v", profiles[0])
	}
}

func TestParseHKPIndexRejectsDifferentEmail(t *testing.T) {
	profiles, err := parseHKPIndex(strings.NewReader("pub:ABC123\nuid:Other%20%3Cother%40example.com%3E\n"), "person@example.com", "https://keys.openpgp.org/search")
	if err != nil || len(profiles) != 0 {
		t.Fatalf("resultado inesperado: %+v, %v", profiles, err)
	}
}

func TestOpenPGPCollectorTreatsNotFoundAsEmpty(t *testing.T) {
	server := httptest.NewServer(http.NotFoundHandler())
	defer server.Close()
	collector := NewOpenPGPCollector()
	collector.baseURL = server.URL
	collector.client = server.Client()
	result := collector.Collect(context.Background(), models.Target{Type: models.TargetEmail, Value: "person@example.com"})
	profiles, ok := result.Data.([]models.EmailProfile)
	if result.Error != "" || !ok || len(profiles) != 0 {
		t.Fatalf("resultado inesperado: %#v", result)
	}
}
