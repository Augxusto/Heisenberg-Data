package orchestrator

import (
	"testing"
	"time"

	"github.com/ovrride404/osint-orchestrator/internal/models"
)

func TestBuildTimelineSeparatesDeclaredObservedAndValidityDates(t *testing.T) {
	job := &models.Job{
		Target: "example.com", TargetType: models.TargetDomain,
		DomainRDAP: &models.DomainRegistrationReport{
			Domain: "example.com", RegisteredDomain: "example.com", Registrar: "Example Registrar",
			SourceURL: "https://rdap.example/domain/example.com",
			Events: []models.DomainRegistrationEvent{
				{Action: "registration", Date: time.Date(2000, 1, 2, 0, 0, 0, 0, time.UTC)},
				{Action: "expiration", Date: time.Date(2030, 1, 2, 0, 0, 0, 0, time.UTC)},
			},
		},
		DomainHistory: &models.DomainHistoryReport{
			Domain: "example.com", FirstSeen: time.Date(2005, 3, 4, 0, 0, 0, 0, time.UTC),
			LastSeen: time.Date(2025, 3, 4, 0, 0, 0, 0, time.UTC),
			URLs:     []models.DomainHistoricalURL{{URL: "https://example.com/"}},
		},
		DomainWeb: &models.DomainWebReport{
			Domain: "example.com", FinalURL: "https://example.com/", TLS: models.DomainTLSReport{
				Observed: true, Issuer: "Example CA",
				ValidFrom: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
				ValidTo:   time.Date(2026, 4, 1, 0, 0, 0, 0, time.UTC),
			},
		},
	}

	events := buildTimeline(job)
	if len(events) != 6 {
		t.Fatalf("eventos = %+v", events)
	}
	if events[0].Kind != "domain_registered" || events[0].Meaning != "declared" {
		t.Fatalf("registro = %+v", events[0])
	}
	if events[1].Kind != "archive_first_seen" || events[1].Meaning != "observed" {
		t.Fatalf("arquivo = %+v", events[1])
	}
	if events[len(events)-1].Kind != "domain_expiration" || events[len(events)-1].Meaning != "validity" {
		t.Fatalf("expiração = %+v", events[len(events)-1])
	}
}

func TestBuildTimelineAddsGitHubRepositoriesAndDeduplicatesBreaches(t *testing.T) {
	job := &models.Job{
		Target: "octocat", TargetType: models.TargetUsername,
		GitHub: &models.GitHubIntelligenceReport{
			Found: true, Username: "octocat", Name: "The Octocat", ProfileURL: "https://github.com/octocat",
			CreatedAt: "2008-01-14T04:33:35Z", UpdatedAt: "2026-01-01T00:00:00Z",
			Repositories: []models.GitHubRepository{
				{FullName: "octocat/hello", URL: "https://github.com/octocat/hello", Language: "Go", CreatedAt: "2010-01-01T00:00:00Z"},
			},
		},
		BreachReport: &models.EmailBreachReport{
			Source: "public-source", Breaches: []models.EmailBreach{
				{Name: "Example", BreachDate: "2020-05-10"},
				{Name: "Example", BreachDate: "2020-05-10"},
			},
		},
	}

	events := buildTimeline(job)
	if len(events) != 4 {
		t.Fatalf("eventos = %+v", events)
	}
	if events[0].Kind != "account_created" || events[1].Kind != "repository_created" || events[2].Kind != "breach" {
		t.Fatalf("ordem inesperada = %+v", events)
	}
}

func TestParseTimelineDateRejectsUnknownText(t *testing.T) {
	if !parseTimelineDate("sem data").IsZero() {
		t.Fatal("texto sem data não deve virar evento")
	}
	if got := parseTimelineDate("31/12/2024"); got.Year() != 2024 || got.Month() != time.December {
		t.Fatalf("data brasileira = %v", got)
	}
}
