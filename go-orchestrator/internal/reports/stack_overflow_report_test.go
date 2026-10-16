package reports

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/ovrride404/osint-orchestrator/internal/models"
)

func TestBuildReportIncludesStackOverflowCandidateAndCaveat(t *testing.T) {
	now := time.Date(2026, 10, 15, 14, 0, 0, 0, time.UTC)
	job := &models.Job{
		ID: "job-stack", Status: models.StatusDone, CreatedAt: now.Add(-time.Minute), UpdatedAt: now,
		StackOverflow: &models.StackOverflowReport{Query: "alice", Status: "found", Profiles: []models.StackOverflowProfile{{
			UserID: 42, DisplayName: "Alice", ProfileURL: "https://stackoverflow.com/users/42/alice",
			WebsiteURL: "https://github.com/alice", MatchType: "linked_profile", MatchReason: "link público aponta para o mesmo username", Confidence: .9,
		}}},
	}
	document := Build(job, ViewTechnical, now)
	if document.StackOverflow == nil || len(document.StackOverflow.Profiles) != 1 {
		t.Fatalf("Stack Overflow report missing: %#v", document.StackOverflow)
	}
	if len(document.Sources) != 2 {
		t.Fatalf("expected profile and declared link sources, got %#v", document.Sources)
	}
	if len(document.Warnings) == 0 || !strings.Contains(document.Warnings[len(document.Warnings)-1], "candidatas") {
		t.Fatalf("candidate caveat missing: %#v", document.Warnings)
	}
	var output bytes.Buffer
	if err := RenderPDF(document, &output); err != nil || !bytes.HasPrefix(output.Bytes(), []byte("%PDF-")) {
		t.Fatalf("Stack Overflow PDF invalid: %v / %d bytes", err, output.Len())
	}
}
