package orchestrator

import (
	"fmt"
	"net/url"
	"strings"
	"testing"

	"github.com/ovrride404/osint-orchestrator/internal/models"
)

func TestExtractUsername(t *testing.T) {
	tests := map[string]string{
		"@Nome.Sobrenome":  "nome.sobrenome",
		"  @user_name  ":   "user_name",
		"simple-user":      "simple-user",
		"mail@example.com": "",
		"example.com":      "",
		"nome completo":    "",
		"@inválido":        "",
	}

	for input, want := range tests {
		if got := extractUsername(input); got != want {
			t.Errorf("extractUsername(%q) = %q; want %q", input, got, want)
		}
	}
}

func TestRecordUsernameProgressPublishesConfirmedFindings(t *testing.T) {
	o := New()
	o.jobs["job-1"] = &models.Job{ID: "job-1"}

	o.recordUsernameProgress("job-1", "username_recon", models.UsernameProfile{
		Platform: "Instagram",
		URL:      "https://www.instagram.com/test-user/",
		Status:   "found",
	}, len(usernamePlatforms))
	o.recordUsernameProgress("job-1", "username_recon", models.UsernameProfile{
		Platform: "GitHub",
		URL:      "https://github.com/test-user",
		Status:   "not_found",
	}, len(usernamePlatforms))

	job, ok := o.GetJob("job-1")
	if !ok {
		t.Fatal("job não encontrado")
	}
	if job.Progress.Checked != 2 || job.Progress.Total != len(usernamePlatforms) || job.Progress.Found != 1 || job.Progress.NotFound != 1 {
		t.Fatalf("progresso inesperado: %+v", job.Progress)
	}
	if len(job.Findings) != 1 || job.Findings[0].Value != "https://www.instagram.com/test-user/" {
		t.Fatalf("achados progressivos inesperados: %+v", job.Findings)
	}
}

func TestClassifyUsernameResponse(t *testing.T) {
	tests := []struct {
		name   string
		status int
		body   string
		want   string
	}{
		{"found", 200, "public profile", "found"},
		{"marker", 200, "No Such User", "not_found"},
		{"missing", 404, "", "not_found"},
		{"gone", 410, "", "not_found"},
		{"forbidden", 403, "", "blocked"},
		{"limited", 429, "", "blocked"},
		{"linkedin anti-bot", 999, "", "blocked"},
		{"server error", 503, "", "error"},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got := classifyUsernameResponse(
				test.status,
				"<title>test-user - profile</title>"+test.body,
				[]string{"no such user"},
				"test-user",
				"https://example.com/test-user",
				"https://example.com/test-user",
			)
			if got != test.want {
				t.Fatalf("got %q; want %q", got, test.want)
			}
		})
	}
}

func TestClassifyUsernameResponseRejectsSoft404(t *testing.T) {
	tests := []struct {
		name        string
		body        string
		resolvedURL string
		want        string
	}{
		{"title 404", "<title>Page not found (404)</title>", "https://example.com/missing-user", "not_found"},
		{"generic page", "<title>Example - Home</title>", "https://example.com/missing-user", "unconfirmed"},
		{"redirect home", "<title>Example</title>", "https://example.com/", "not_found"},
		{"redirect login", "<title>Sign in</title>", "https://example.com/login", "blocked"},
		{"confirmed", "<meta property=\"og:title\" content=\"Missing User (@missing-user)\">", "https://example.com/missing-user", "found"},
		{"canonical profile URL", "<title>Nome Real | LinkedIn</title><link rel=\"canonical\" href=\"https://www.linkedin.com/in/missing-user\">", "https://example.com/missing-user", "found"},
		{"Open Graph profile URL", "<title>Nome Real | LinkedIn</title><meta property=\"og:url\" content=\"https://www.linkedin.com/in/missing-user\">", "https://example.com/missing-user", "found"},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got := classifyUsernameResponse(
				200,
				test.body,
				nil,
				"missing-user",
				"https://example.com/missing-user",
				test.resolvedURL,
			)
			if got != test.want {
				t.Fatalf("got %q; want %q", got, test.want)
			}
		})
	}
}

func TestUsernamePlatformsAreValidAndUnique(t *testing.T) {
	seen := make(map[string]bool)
	for _, platform := range usernamePlatforms {
		if platform.name == "" || platform.category == "" {
			t.Errorf("plataforma sem nome ou categoria: %#v", platform)
		}
		if seen[platform.name] {
			t.Errorf("plataforma duplicada: %s", platform.name)
		}
		seen[platform.name] = true

		if strings.Count(platform.urlTemplate, "%s") != 1 {
			t.Errorf("template de %s deve conter exatamente um %%s", platform.name)
			continue
		}
		parsed, err := url.Parse(fmt.Sprintf(platform.urlTemplate, "test-user"))
		if err != nil || parsed.Scheme != "https" || parsed.Host == "" {
			t.Errorf("URL inválida para %s: %q", platform.name, platform.urlTemplate)
		}
	}
}
