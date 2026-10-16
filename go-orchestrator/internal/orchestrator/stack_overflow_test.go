package orchestrator

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/ovrride404/osint-orchestrator/internal/models"
)

func TestStackOverflowCollectorKeepsOnlyEvidenceBackedCandidates(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/2.3/users" || r.URL.Query().Get("inname") != "alice" || r.URL.Query().Get("site") != "stackoverflow" {
			t.Fatalf("unexpected request: %s?%s", r.URL.Path, r.URL.RawQuery)
		}
		_, _ = w.Write([]byte(`{"quota_remaining":299,"items":[
			{"user_id":1,"display_name":"Alice Dev","website_url":"https://github.com/alice","link":"https://stackoverflow.com/users/1/alice","profile_image":"https://i.stack.imgur.com/a.png","reputation":1200,"creation_date":1609459200,"last_access_date":1760000000,"badge_counts":{"gold":1,"silver":2,"bronze":3}},
			{"user_id":2,"display_name":"alice","website_url":"https://example.com","link":"https://stackoverflow.com/users/2/alice","reputation":20,"creation_date":1609459200,"badge_counts":{}},
			{"user_id":3,"display_name":"Alice Cooper","website_url":"https://example.com","link":"https://stackoverflow.com/users/3/alice-cooper","reputation":5000,"badge_counts":{}}
		]}`))
	}))
	defer server.Close()

	collector := NewStackOverflowCollector("")
	collector.baseURL = server.URL
	collector.client = server.Client()
	result := collector.Collect(context.Background(), models.Target{Type: models.TargetUsername, Value: "@alice"})
	if result.Error != "" {
		t.Fatalf("unexpected error: %s", result.Error)
	}
	report := result.Data.(models.StackOverflowReport)
	if report.Status != "found" || report.QuotaRemaining != 299 || len(report.Profiles) != 2 {
		t.Fatalf("unexpected report: %#v", report)
	}
	if report.Profiles[0].MatchType != "linked_profile" || report.Profiles[0].Confidence != 0.9 {
		t.Fatalf("strong match should rank first: %#v", report.Profiles)
	}
	if report.Profiles[1].MatchType != "exact_display_name" || report.Profiles[1].Confidence != 0.55 {
		t.Fatalf("exact display candidate missing: %#v", report.Profiles)
	}
}

func TestStackOverflowCollectorTreatsNoExactMatchAsNotFound(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"quota_remaining":298,"items":[{"user_id":3,"display_name":"Alice Cooper","link":"https://stackoverflow.com/users/3/alice-cooper"}]}`))
	}))
	defer server.Close()
	collector := NewStackOverflowCollector("")
	collector.baseURL = server.URL
	collector.client = server.Client()
	report := collector.Collect(context.Background(), models.Target{Type: models.TargetUsername, Value: "alice"}).Data.(models.StackOverflowReport)
	if report.Status != "not_found" || len(report.Profiles) != 0 {
		t.Fatalf("unexpected report: %#v", report)
	}
}

func TestExternalProfileMatchesUsernameRequiresKnownHTTPSHost(t *testing.T) {
	for _, candidate := range []string{"https://github.com/alice", "https://gitlab.com/Alice/", "https://codeberg.org/alice"} {
		if !externalProfileMatchesUsername(candidate, "alice") {
			t.Fatalf("expected match for %q", candidate)
		}
	}
	for _, candidate := range []string{"http://github.com/alice", "https://evil.example/alice", "https://github.com/alice/project"} {
		if externalProfileMatchesUsername(candidate, "alice") {
			t.Fatalf("unexpected match for %q", candidate)
		}
	}
}

func TestStackOverflowTimelineIncludesDeclaredAccountCreation(t *testing.T) {
	events := buildTimeline(&models.Job{StackOverflow: &models.StackOverflowReport{Profiles: []models.StackOverflowProfile{{
		DisplayName: "Alice", ProfileURL: "https://stackoverflow.com/users/1/alice", CreatedAt: "2021-01-01T00:00:00Z", Reputation: 1200,
	}}}})
	if len(events) != 1 || events[0].Kind != "account_created" || events[0].Source != "Stack Overflow" {
		t.Fatalf("unexpected timeline: %#v", events)
	}
}
