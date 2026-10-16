package orchestrator

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/ovrride404/osint-orchestrator/internal/models"
)

func TestGitHubEmailCollectorConfirmsPublicEmailAndCommitMatches(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.Header.Get("Authorization"); got != "Bearer token" {
			t.Fatalf("authorization = %q", got)
		}
		switch r.URL.Path {
		case "/search/users":
			if !strings.Contains(r.URL.Query().Get("q"), "person@example.com") {
				t.Fatalf("query = %q", r.URL.Query().Get("q"))
			}
			fmt.Fprint(w, `{"items":[{"login":"person","html_url":"https://github.com/person"}]}`)
		case "/users/person":
			fmt.Fprint(w, `{"login":"person","name":"Person Example","email":"person@example.com","html_url":"https://github.com/person","avatar_url":"https://avatars.githubusercontent.com/u/1","company":"Acme"}`)
		case "/search/commits":
			if r.URL.Query().Get("q") != "author-email:person@example.com" {
				t.Fatalf("commit query = %q", r.URL.Query().Get("q"))
			}
			fmt.Fprint(w, `{"items":[
				{"html_url":"https://github.com/acme/repo/commit/1","commit":{"author":{"name":"Person Example","email":"person@example.com"}},"author":{"login":"person","html_url":"https://github.com/person"}},
				{"html_url":"https://github.com/acme/repo/commit/2","commit":{"author":{"name":"Other","email":"other@example.com"}},"author":null},
				{"html_url":"https://github.com/acme/repo/commit/3","commit":{"author":{"name":"Unlinked Person","email":"person@example.com"}},"author":null}
			]}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	collector := NewGitHubEmailCollector("token")
	collector.baseURL = server.URL
	collector.client = server.Client()
	result := collector.Collect(context.Background(), models.Target{Type: models.TargetEmail, Value: "person@example.com"})
	if result.Error != "" {
		t.Fatal(result.Error)
	}
	profiles, ok := result.Data.([]models.EmailProfile)
	if !ok || len(profiles) != 2 {
		t.Fatalf("resultados = %#v", result.Data)
	}
	if profiles[0].Kind != "profile" || profiles[0].EmailAccountScore != 1 || profiles[0].AccountPersonScore != 0.8 || profiles[1].Kind != "commit" {
		t.Fatalf("resultados inesperados: %+v", profiles)
	}
	if profiles[1].EmailAccountScore != 0.75 || profiles[1].AccountPersonScore != 0.45 {
		t.Fatalf("scores do commit inesperados: %+v", profiles[1])
	}
}

func TestGitHubEmailCollectorRejectsSearchResultWithoutExactPublicEmail(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/search/users":
			fmt.Fprint(w, `{"items":[{"login":"person"}]}`)
		case "/users/person":
			fmt.Fprint(w, `{"login":"person","email":"different@example.com","html_url":"https://github.com/person"}`)
		case "/search/commits":
			fmt.Fprint(w, `{"items":[]}`)
		}
	}))
	defer server.Close()
	collector := NewGitHubEmailCollector("")
	collector.baseURL = server.URL
	collector.client = server.Client()

	result := collector.Collect(context.Background(), models.Target{Type: models.TargetEmail, Value: "person@example.com"})
	profiles, ok := result.Data.([]models.EmailProfile)
	if result.Error != "" || !ok || len(profiles) != 0 {
		t.Fatalf("resultado inesperado: %#v", result)
	}
}
