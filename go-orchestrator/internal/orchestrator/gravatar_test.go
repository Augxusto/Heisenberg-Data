package orchestrator

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/ovrride404/osint-orchestrator/internal/models"
)

func TestGravatarCollectorUsesSHA256AndMapsPublicProfile(t *testing.T) {
	expectedHash := "b4c9a289323b21a01c3e940f150eb9b8c542587f1abfd8f0e1cc1ffc5e475514"
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/profiles/"+expectedHash {
			t.Fatalf("path = %q", r.URL.Path)
		}
		if got := r.Header.Get("Authorization"); got != "Bearer secret" {
			t.Fatalf("authorization = %q", got)
		}
		fmt.Fprint(w, `{
			"display_name":"Example Person","profile_url":"https://gravatar.com/example",
			"avatar_url":"https://gravatar.com/avatar/image","description":"Bio",
			"location":"São Paulo","company":"Acme",
			"verified_accounts":[
				{"service_type":"github","service_label":"GitHub","url":"https://github.com/example","is_hidden":false},
				{"service_type":"hidden","url":"https://example.com/hidden","is_hidden":true},
				{"service_type":"unsafe","url":"javascript:alert(1)","is_hidden":false}
			]
		}`)
	}))
	defer server.Close()

	collector := NewGravatarCollector("secret")
	collector.baseURL = server.URL
	collector.client = server.Client()
	result := collector.Collect(context.Background(), models.Target{Type: models.TargetEmail, Value: " User@Example.com "})
	if result.Error != "" {
		t.Fatal(result.Error)
	}
	profiles, ok := result.Data.([]models.EmailProfile)
	if !ok || len(profiles) != 1 {
		t.Fatalf("resultado inesperado: %#v", result.Data)
	}
	profile := profiles[0]
	if profile.DisplayName != "Example Person" || profile.ProfileURL != "https://gravatar.com/example" || len(profile.Accounts) != 1 {
		t.Fatalf("perfil inesperado: %+v", profile)
	}
	if profile.EmailAccountScore != 0.95 || profile.AccountPersonScore != 0.75 {
		t.Fatalf("scores inesperados: %+v", profile)
	}
}

func TestGravatarCollectorTreatsNotFoundAsEmpty(t *testing.T) {
	server := httptest.NewServer(http.NotFoundHandler())
	defer server.Close()
	collector := NewGravatarCollector("")
	collector.baseURL = server.URL
	collector.client = server.Client()

	result := collector.Collect(context.Background(), models.Target{Type: models.TargetEmail, Value: "user@example.com"})
	profiles, ok := result.Data.([]models.EmailProfile)
	if result.Error != "" || !ok || len(profiles) != 0 {
		t.Fatalf("resultado inesperado: %#v", result)
	}
}
