package orchestrator

import (
	"strings"
	"testing"
	"time"

	"github.com/ovrride404/osint-orchestrator/internal/models"
)

func TestFindingPassportIsStableAndContainsNoRawPayload(t *testing.T) {
	observedAt := time.Date(2026, 10, 16, 20, 0, 0, 0, time.UTC)
	findings := []models.Finding{{
		Type: "profile_url", Value: "https://github.com/example", Sources: []string{"username_recon:github"},
		State: models.EvidenceVerified, FetchedAt: observedAt,
	}}
	first := attachFindingPassports(findings, nil)
	second := attachFindingPassports(findings, nil)
	if len(first[0].Passports) != 1 {
		t.Fatalf("expected one passport: %+v", first[0])
	}
	passport := first[0].Passports[0]
	if passport.ID != second[0].Passports[0].ID || len(passport.ContentSHA256) != 64 {
		t.Fatalf("passport is not stable: %+v", passport)
	}
	if passport.SourceURL != findings[0].Value || !passport.FreshUntil.After(observedAt) {
		t.Fatalf("passport provenance is incomplete: %+v", passport)
	}
	if strings.Contains(passport.ContentSHA256, findings[0].Value) {
		t.Fatal("hash unexpectedly contains the normalized value")
	}
}

func TestEvidencePassportKeepsTheSameIdentityWhenObservedAgain(t *testing.T) {
	firstObservedAt := time.Date(2026, 10, 16, 20, 0, 0, 0, time.UTC)
	first := newEvidencePassport("github", "https://github.com/example", "username", "example", models.EvidenceVerified, firstObservedAt)
	second := newEvidencePassport("github", "https://github.com/example", "username", "example", models.EvidenceVerified, firstObservedAt.Add(2*time.Hour))
	if first.ID != second.ID || first.ContentSHA256 != second.ContentSHA256 {
		t.Fatalf("the same normalized fact received a different identity: %+v / %+v", first, second)
	}
	if first.ObservedAt == second.ObservedAt {
		t.Fatal("the observation instant was not preserved")
	}
}

func TestCoverageDistinguishesNoResultFromUnavailable(t *testing.T) {
	checkedAt := time.Now().UTC()
	coverage := buildSourceCoverage([]models.ModuleResult{
		{Source: "github_people", Data: []models.Evidence{}, FetchedAt: checkedAt, DurationMS: 12},
		{Source: "wikidata_people", Error: "timeout", FetchedAt: checkedAt, DurationMS: 80},
	})
	if len(coverage) != 2 {
		t.Fatalf("expected two sources, got %+v", coverage)
	}
	states := map[string]models.SourceState{}
	for _, item := range coverage {
		states[item.ID] = item.State
	}
	if states["github_people"] != models.SourceNoResult {
		t.Fatalf("empty successful source should be no_result: %+v", coverage)
	}
	if states["wikidata_people"] != models.SourceUnavailable {
		t.Fatalf("failed source should be unavailable: %+v", coverage)
	}
}

func TestUsernameCoverageKeepsEachPlatformSeparate(t *testing.T) {
	coverage := buildSourceCoverage([]models.ModuleResult{{
		Source: "username_recon", FetchedAt: time.Now(), Data: []models.UsernameProfile{
			{Platform: "GitHub", Category: "desenvolvimento", Status: "found"},
			{Platform: "LinkedIn", Category: "profissional", Status: "blocked"},
		},
	}})
	if len(coverage) != 2 || coverage[0].ID == coverage[1].ID {
		t.Fatalf("platform coverage was not separated: %+v", coverage)
	}
}
