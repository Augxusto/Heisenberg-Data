package reports

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/ovrride404/osint-orchestrator/internal/models"
)

func TestBuildTechnicalReportIncludesProvenanceWithoutRawPayloads(t *testing.T) {
	now := time.Date(2026, 10, 4, 12, 0, 0, 0, time.UTC)
	job := &models.Job{
		ID: "job-1", Target: "person@example.com", TargetType: models.TargetEmail,
		Status: models.StatusDone, CreatedAt: now.Add(-time.Minute), UpdatedAt: now,
		Findings: []models.Finding{{
			Type: "username_candidate", Value: "person", Sources: []string{"email_analysis"},
			Confidence: 0.25, FetchedAt: now.Add(-30 * time.Second),
		}},
		Raw: []models.ModuleResult{
			{
				Source: "gravatar", URL: "https://api.gravatar.com/v3/profiles/hash",
				Data: map[string]string{"must_not": "appear"}, FetchedAt: now.Add(-20 * time.Second),
			},
			{
				Source: "github_email", Data: []models.EmailProfile{{
					DisplayName: "Person Example", ProfileURL: "https://github.com/person",
					EmailAccountScore: .98, AccountPersonScore: .55,
				}}, FetchedAt: now.Add(-10 * time.Second),
			},
		},
		Pivots: models.PivotProgress{MaxDepth: 2, TargetBudget: 6, Scheduled: 1, Completed: 1, DeepestLevel: 1},
	}

	document := Build(job, ViewTechnical, now)
	if len(document.Modules) != 2 || document.Modules[0].Source != "gravatar" {
		t.Fatalf("módulos = %+v", document.Modules)
	}
	if len(document.Timeline) != 4 || len(document.Sources) != 1 {
		t.Fatalf("timeline/fontes inesperadas: %+v / %+v", document.Timeline, document.Sources)
	}
	if document.Findings[0].ConfidenceLabel != "baixa" || document.Findings[0].ConfidenceWarning == "" {
		t.Fatalf("confiança = %+v", document.Findings[0])
	}
	if document.Pivots.Scheduled != 1 || document.Pivots.Completed != 1 {
		t.Fatalf("pivôs = %+v", document.Pivots)
	}
	if len(document.EmailProfiles) != 1 || document.EmailProfiles[0].EmailAccountScore != .98 || document.EmailProfiles[0].AccountPersonScore != .55 {
		t.Fatalf("perfis de email = %+v", document.EmailProfiles)
	}
	encoded, err := json.Marshal(document)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(encoded), "must_not") {
		t.Fatal("payload bruto do coletor apareceu no relatório")
	}
}

func TestBuildReportKeepsGuidedModeAndAppliedFilters(t *testing.T) {
	job := &models.Job{
		ID: "guided-1", Target: "Pessoa Exemplo", TargetType: models.TargetPerson,
		Mode: models.ModeGuided, Status: models.StatusDone,
		Guided: &models.GuidedInvestigation{AppliedFilters: map[string][]string{"city": {"Maringá"}}},
	}
	document := Build(job, ViewTechnical, time.Now())
	if document.Investigation.Mode != models.ModeGuided || document.Guided.AppliedFilters["city"][0] != "Maringá" {
		t.Fatalf("guided context was lost: %+v", document)
	}
}

func TestBuildSummaryLimitsFindingsAndOmitsTechnicalDetails(t *testing.T) {
	job := &models.Job{ID: "job-1", Status: models.StatusDone}
	for index := range 15 {
		job.Findings = append(job.Findings, models.Finding{Type: "test", Value: string(rune('a' + index))})
	}
	job.Raw = []models.ModuleResult{{Source: "source", Error: "failed"}}
	document := Build(job, ViewSummary, time.Now())
	if len(document.Findings) != 8 || document.Modules != nil || document.Summary.FindingCount != 15 || document.Summary.ErrorCount != 1 {
		t.Fatalf("resumo inesperado: %+v", document)
	}
}

func TestBuildVisualReportIncludesOnlyPublicTimeline(t *testing.T) {
	now := time.Date(2026, 10, 14, 12, 0, 0, 0, time.UTC)
	job := &models.Job{
		ID: "job-timeline", Status: models.StatusDone,
		CreatedAt: now.Add(-time.Minute), UpdatedAt: now,
		Timeline: []models.TimelineEvent{{
			At: time.Date(2008, 1, 14, 0, 0, 0, 0, time.UTC), Kind: "account_created",
			Meaning: "declared", EntityType: "account", Entity: "@octocat",
			Title: "Conta do GitHub criada", Source: "GitHub", URL: "https://github.com/octocat",
		}},
		Raw: []models.ModuleResult{{Source: "github_intelligence", FetchedAt: now.Add(-30 * time.Second)}},
	}
	document := Build(job, ViewVisual, now)
	if len(document.Timeline) != 1 || document.Timeline[0].Kind != "account_created" {
		t.Fatalf("timeline visual = %+v", document.Timeline)
	}
	if document.Timeline[0].Entity != "@octocat" || document.Timeline[0].Meaning != "declared" {
		t.Fatalf("proveniência temporal = %+v", document.Timeline[0])
	}
}

func TestParseViewAcceptsVisualAndKeepsSummaryAsAlias(t *testing.T) {
	for _, value := range []string{"", "summary", "visual"} {
		view, err := ParseView(value)
		if err != nil || view != ViewVisual {
			t.Fatalf("view %q = %q, %v", value, view, err)
		}
	}
}

func TestParseViewRejectsUnknownValue(t *testing.T) {
	if _, err := ParseView("full"); err == nil {
		t.Fatal("view desconhecida deveria falhar")
	}
}
