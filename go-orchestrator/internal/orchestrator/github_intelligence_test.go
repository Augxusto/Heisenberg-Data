package orchestrator

import (
	"context"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/ovrride404/osint-orchestrator/internal/models"
)

func TestGitHubIntelligenceCollectorBuildsPublicDossier(t *testing.T) {
	var commitRequests int
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.URL.Path == "/users/octocat":
			_, _ = w.Write([]byte(`{"login":"octocat","name":"The Octocat","html_url":"https://github.com/octocat","avatar_url":"https://avatars.githubusercontent.com/u/1","bio":"mascot","company":"GitHub","location":"Internet","blog":"github.blog","followers":10,"following":2,"public_repos":4,"created_at":"2008-01-14T04:33:35Z","updated_at":"2026-01-01T00:00:00Z"}`))
		case r.URL.Path == "/users/octocat/orgs":
			_, _ = w.Write([]byte(`[{"login":"github","html_url":"https://github.com/github","avatar_url":"https://avatars.githubusercontent.com/u/9919","description":"org"}]`))
		case r.URL.Path == "/users/octocat/repos":
			_, _ = w.Write([]byte(`[
				{"name":"one","full_name":"octocat/one","html_url":"https://github.com/octocat/one","language":"Go","stargazers_count":8,"forks_count":1,"created_at":"2020-01-01T00:00:00Z","updated_at":"2026-01-01T00:00:00Z"},
				{"name":"two","full_name":"octocat/two","html_url":"https://github.com/octocat/two","language":"Go","stargazers_count":3,"created_at":"2021-01-01T00:00:00Z","updated_at":"2025-01-01T00:00:00Z"},
				{"name":"three","full_name":"octocat/three","html_url":"https://github.com/octocat/three","language":"JavaScript","created_at":"2022-01-01T00:00:00Z","updated_at":"2024-01-01T00:00:00Z"},
				{"name":"four","full_name":"octocat/four","html_url":"https://github.com/octocat/four","language":"Rust","created_at":"2023-01-01T00:00:00Z","updated_at":"2023-01-01T00:00:00Z"}
			]`))
		case r.URL.Path == "/users/octocat/keys":
			blob := base64.StdEncoding.EncodeToString([]byte("public-key-blob"))
			_, _ = w.Write([]byte(`[{"id":7,"key":"ssh-ed25519 ` + blob + `"}]`))
		case r.URL.Path == "/users/octocat/ssh_signing_keys":
			_, _ = w.Write([]byte(`[]`))
		case r.URL.Path == "/users/octocat/gpg_keys":
			_, _ = w.Write([]byte(`[{"id":9,"key_id":"3262eff25ba0d270","created_at":"2020-01-01T00:00:00Z"}]`))
		case strings.HasPrefix(r.URL.Path, "/repos/octocat/") && strings.HasSuffix(r.URL.Path, "/commits"):
			commitRequests++
			_, _ = w.Write([]byte(`[{"sha":"7638417db6d59f3c431d3e1f261cc637155684cd","html_url":"https://github.com/octocat/one/commit/7638417db6d5","commit":{"committer":{"date":"2025-12-01T00:00:00Z"},"verification":{"verified":true,"reason":"valid"}}}]`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	collector := NewGitHubIntelligenceCollector("")
	collector.baseURL = server.URL
	result := collector.Collect(context.Background(), models.Target{Type: models.TargetUsername, Value: "@octocat"})
	if result.Error != "" {
		t.Fatalf("erro inesperado: %s", result.Error)
	}
	report, ok := result.Data.(models.GitHubIntelligenceReport)
	if !ok || !report.Found || report.Username != "octocat" {
		t.Fatalf("relatório inválido: %+v", result.Data)
	}
	if len(report.Organizations) != 1 || len(report.Repositories) != 4 || report.Languages["Go"] != 2 {
		t.Fatalf("enriquecimento incompleto: %+v", report)
	}
	if len(report.Keys) != 2 || !strings.HasPrefix(report.Keys[0].Fingerprint, "SHA256:") || report.Keys[1].Fingerprint != "3262EFF25BA0D270" {
		t.Fatalf("chaves inválidas: %+v", report.Keys)
	}
	if commitRequests != 3 || report.VerifiedCommits != 3 || len(report.CommitSignatures) != 3 {
		t.Fatalf("amostra de commits inválida: requests=%d report=%+v", commitRequests, report)
	}
}

func TestGitHubIntelligenceCollectorHandlesMissingProfile(t *testing.T) {
	server := httptest.NewServer(http.NotFoundHandler())
	defer server.Close()
	collector := NewGitHubIntelligenceCollector("")
	collector.baseURL = server.URL
	result := collector.Collect(context.Background(), models.Target{Type: models.TargetUsername, Value: "missing-user"})
	if result.Error != "" {
		t.Fatalf("perfil ausente não deveria ser erro: %s", result.Error)
	}
	report := result.Data.(models.GitHubIntelligenceReport)
	if report.Found {
		t.Fatal("perfil deveria estar ausente")
	}
}

func TestSSHNamespaceFingerprint(t *testing.T) {
	blob := base64.StdEncoding.EncodeToString([]byte("key-material"))
	first := sshFingerprint("ssh-ed25519 " + blob + " first")
	second := sshFingerprint("ssh-ed25519 " + blob + " second")
	if first == "" || first != second {
		t.Fatalf("fingerprint deve depender do material, não do comentário: %q %q", first, second)
	}
}
