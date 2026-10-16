package reports

import (
	"strings"
	"testing"
	"time"

	"github.com/ovrride404/osint-orchestrator/internal/models"
)

func TestBuildReportIncludesPackageEvidenceAndSources(t *testing.T) {
	now := time.Date(2026, 10, 15, 12, 0, 0, 0, time.UTC)
	job := &models.Job{
		ID: "job-packages", Status: models.StatusDone, CreatedAt: now.Add(-time.Minute), UpdatedAt: now,
		Packages: &models.PackageIntelligenceReport{Username: "alice", Packages: []models.PublicPackage{{
			Registry: "npm", Name: "alice-cli", Version: "2.0.0",
			URL: "https://www.npmjs.com/package/alice-cli", RepositoryURL: "https://github.com/alice/cli",
		}}},
	}

	document := Build(job, ViewTechnical, now)
	if document.Packages == nil || len(document.Packages.Packages) != 1 {
		t.Fatalf("package report missing: %#v", document.Packages)
	}
	if len(document.Sources) != 2 {
		t.Fatalf("expected package and repository sources, got %#v", document.Sources)
	}
	if len(document.Warnings) == 0 || !strings.Contains(document.Warnings[len(document.Warnings)-1], "identidade civil") {
		t.Fatalf("expected package identity caveat, got %#v", document.Warnings)
	}
}
