package orchestrator

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/ovrride404/osint-orchestrator/internal/models"
)

func TestPackageIntelligenceCollectsExactNPMAndPyPIMaintainer(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/-/v1/search":
			if got := r.URL.Query().Get("text"); got != "maintainer:alice" {
				t.Fatalf("unexpected npm query: %q", got)
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"objects":[
				{"package":{"name":"alice-cli","version":"2.0.0","description":"CLI","date":"2026-01-02T03:04:05Z","publisher":{"username":"alice"},"maintainers":[{"username":"alice"}],"links":{"npm":"https://www.npmjs.com/package/alice-cli","repository":"git+https://github.com/alice/cli.git"}}},
				{"package":{"name":"homonym","version":"1.0.0","publisher":{"username":"other"},"maintainers":[{"username":"other"}],"links":{"npm":"https://www.npmjs.com/package/homonym"}}}
			]}`))
		case "/user/alice/":
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte(`<a class="package-snippet" href="/project/alice-lib/"><h3>alice-lib</h3></a>`))
		case "/pypi/alice-lib/json":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{
				"info":{"name":"alice-lib","version":"1.4.0","summary":"Library","package_url":"https://pypi.org/project/alice-lib/","project_urls":{"Source":"https://github.com/alice/lib"}},
				"roles":[{"role":"Owner","user":"alice"}],
				"releases":{"1.0.0":[{"upload_time_iso_8601":"2022-01-01T00:00:00Z"}],"1.4.0":[{"upload_time_iso_8601":"2025-04-03T00:00:00Z"}]}
			}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	collector := NewPackageIntelligenceCollector()
	collector.npmBaseURL = server.URL
	collector.pypiBaseURL = server.URL
	collector.cratesBaseURL = server.URL
	collector.client = server.Client()
	result := collector.Collect(context.Background(), models.Target{Type: models.TargetUsername, Value: "@alice"})
	if result.Error != "" {
		t.Fatalf("unexpected error: %s", result.Error)
	}
	report := result.Data.(models.PackageIntelligenceReport)
	if len(report.Packages) != 2 {
		t.Fatalf("expected 2 packages, got %#v", report.Packages)
	}
	if report.Packages[0].Name != "alice-cli" || report.Packages[0].RepositoryURL != "https://github.com/alice/cli" {
		t.Fatalf("unexpected npm package: %#v", report.Packages[0])
	}
	if report.Packages[1].Name != "alice-lib" || report.Packages[1].FirstPublishedAt != "2022-01-01T00:00:00Z" {
		t.Fatalf("unexpected PyPI package: %#v", report.Packages[1])
	}
}

func TestPackageIntelligenceKeepsPartialRegistryFailure(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/-/v1/search":
			http.Error(w, "busy", http.StatusTooManyRequests)
		case "/user/bob/":
			_, _ = w.Write([]byte(`<a href='/project/bob-lib/' class='package-snippet'>bob-lib</a>`))
		case "/pypi/bob-lib/json":
			_, _ = w.Write([]byte(`{"info":{"name":"bob-lib","version":"1.0.0","package_url":"https://pypi.org/project/bob-lib/"},"roles":[{"role":"Maintainer","user":"bob"}],"releases":{}}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	collector := NewPackageIntelligenceCollector()
	collector.npmBaseURL = server.URL
	collector.pypiBaseURL = server.URL
	collector.cratesBaseURL = server.URL
	collector.client = &http.Client{Timeout: time.Second}

	result := collector.Collect(context.Background(), models.Target{Type: models.TargetUsername, Value: "bob"})
	report := result.Data.(models.PackageIntelligenceReport)
	if result.Error != "" {
		t.Fatalf("partial success should not fail module: %s", result.Error)
	}
	if len(report.Packages) != 1 || len(report.ObservedErrors) != 1 || !strings.Contains(report.ObservedErrors[0], "npm") {
		t.Fatalf("unexpected partial report: %#v", report)
	}
}

func TestPackageIntelligenceRejectsInvalidUsername(t *testing.T) {
	collector := NewPackageIntelligenceCollector()
	result := collector.Collect(context.Background(), models.Target{Type: models.TargetUsername, Value: "nome com espaço"})
	if result.Error == "" {
		t.Fatal("expected invalid username error")
	}
	if report := result.Data.(models.PackageIntelligenceReport); len(report.Packages) != 0 {
		t.Fatalf("unexpected packages: %#v", report.Packages)
	}
}

func TestParsePyPIProjectNamesDeduplicatesAndRejectsOtherPaths(t *testing.T) {
	names := parsePyPIProjectNames([]byte(`
		<a class="package-snippet" href="/project/One/">One</a>
		<a class="package-snippet extra" href="/project/one/">duplicate</a>
		<a class="package-snippet" href="https://evil.example/project/two/">ignore external</a>
		<a class="package-snippet" href="/account/login/">ignore</a>`))
	if len(names) != 1 || names[0] != "One" {
		t.Fatalf("unexpected names: %#v", names)
	}
}

func TestPackageTimelineIncludesFirstAndLatestPublication(t *testing.T) {
	events := buildTimeline(&models.Job{Packages: &models.PackageIntelligenceReport{Packages: []models.PublicPackage{{
		Registry: "PyPI", Name: "alice-lib", URL: "https://pypi.org/project/alice-lib/",
		FirstPublishedAt: "2022-01-01T00:00:00Z", PublishedAt: "2025-04-03T00:00:00Z",
	}}}})
	if len(events) != 2 {
		t.Fatalf("expected 2 package events, got %#v", events)
	}
	if events[0].Kind != "package_first_published" || events[1].Kind != "package_updated" {
		t.Fatalf("unexpected package timeline: %#v", events)
	}
	if events[0].EntityType != "package" || events[0].Source != "PyPI" {
		t.Fatalf("unexpected event provenance: %#v", events[0])
	}
}

func TestPackageIntelligenceCollectsCratesByExactOwner(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/-/v1/search", "/user/rustacean/":
			http.NotFound(w, r)
		case "/api/v1/users/rustacean":
			_, _ = w.Write([]byte(`{"user":{"id":42,"login":"rustacean"}}`))
		case "/api/v1/crates":
			if r.URL.Query().Get("user_id") != "42" || r.URL.Query().Get("per_page") != "100" {
				t.Fatalf("unexpected crates query: %s", r.URL.RawQuery)
			}
			_, _ = w.Write([]byte(`{"crates":[{"name":"rust-tool","max_version":"0.8.0","description":"tooling","repository":"https://github.com/rustacean/tool","created_at":"2021-01-02T00:00:00Z","updated_at":"2026-02-03T00:00:00Z","downloads":3210}]}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	collector := NewPackageIntelligenceCollector()
	collector.npmBaseURL = server.URL
	collector.pypiBaseURL = server.URL
	collector.cratesBaseURL = server.URL
	collector.client = server.Client()
	result := collector.Collect(context.Background(), models.Target{Type: models.TargetUsername, Value: "rustacean"})
	report := result.Data.(models.PackageIntelligenceReport)
	if result.Error != "" || len(report.Packages) != 1 {
		t.Fatalf("unexpected crates report: %#v / %s", report, result.Error)
	}
	pkg := report.Packages[0]
	if pkg.Registry != "crates.io" || pkg.Name != "rust-tool" || pkg.Downloads != 3210 || pkg.MatchType != "owner" {
		t.Fatalf("unexpected crate: %#v", pkg)
	}
}
