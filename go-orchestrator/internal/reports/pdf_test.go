package reports

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/ovrride404/osint-orchestrator/internal/models"
)

func TestRenderPDFProducesValidDocument(t *testing.T) {
	for _, view := range []View{ViewVisual, ViewTechnical} {
		document := sampleDocument()
		document.View = view
		if view == ViewVisual {
			document.Title = "Resumo visual da investigação"
		}
		var output bytes.Buffer
		if err := RenderPDF(document, &output); err != nil {
			t.Fatal(err)
		}
		if output.Len() < 1_000 || !bytes.HasPrefix(output.Bytes(), []byte("%PDF-")) {
			t.Fatalf("PDF %s inválido: %d bytes", view, output.Len())
		}

		if directory := os.Getenv("REPORT_SAMPLE_DIR"); directory != "" {
			if err := os.MkdirAll(directory, 0o755); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(directory, "heisenberg-sample-"+string(view)+".pdf")
			if err := os.WriteFile(path, output.Bytes(), 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}
}

func sampleDocument() Document {
	now := time.Date(2026, 10, 4, 15, 30, 0, 0, time.UTC)
	return Document{
		SchemaVersion: "1.0", View: ViewTechnical, Title: "Relatório de investigação", GeneratedAt: now,
		Investigation: Investigation{
			ID: "amostra-2026", Target: "analista@example.com", TargetType: models.TargetEmail,
			Status: models.StatusDone, CreatedAt: now.Add(-2 * time.Minute), UpdatedAt: now,
		},
		Summary: Summary{FindingCount: 3, EvidenceCount: 2, CandidateCount: 1, SourceCount: 3, BreachCount: 1},
		Warnings: []string{
			"Este relatório reúne sinais públicos e exige revisão humana.",
			"Ausência de resultado não prova inexistência.",
		},
		EmailAnalysis: &models.EmailAnalysis{
			Normalized: "analista@example.com", Domain: "example.com", DomainType: "corporate",
			MXStatus: "valid", ReceivesEmail: true, SuggestedPivot: "domain", CheckedAt: now,
		},
		BreachReport: &models.EmailBreachReport{
			Status: models.BreachStatusFound, Source: "fonte pública de demonstração", Count: 1,
			Breaches: []models.EmailBreach{{Name: "ExampleIncident", Title: "Incidente de exemplo", BreachDate: "2024-05-10"}},
		},
		Findings: []Finding{
			{Type: "username_candidate", Value: "analista", Sources: []string{"email_analysis"}, Confidence: .25, ConfidenceLabel: "baixa", State: models.EvidenceDerived, ConfidenceWarning: "Username derivado do email; não confirma titularidade.", ObservedAt: now},
			{Type: "profile_url", Value: "https://github.com/example", Sources: []string{"github_email"}, Confidence: .92, ConfidenceLabel: "muito alta", State: models.EvidenceVerified, ObservedAt: now},
			{Type: "subdomain", Value: "portal.example.com", Sources: []string{"certspotter", "crtsh"}, Confidence: .76, ConfidenceLabel: "alta", State: models.EvidenceCorroborated, ConfidenceWarning: "Infraestrutura pública não identifica uma pessoa.", ObservedAt: now},
		},
		Candidates: []models.PersonCandidate{{
			ID: "candidate-1", DisplayName: "Pessoa de Exemplo", Score: .88,
			Contradictions: []string{"localização ainda não corroborada"},
		}},
		Evidence: []models.Evidence{
			{Source: "github_email", URL: "https://github.com/example", Title: "Perfil público", Snippet: "Email público correspondente no perfil.", Reliability: .95, State: models.EvidenceVerified, ObservedAt: now},
			{Source: "openpgp", URL: "https://keys.openpgp.org/", Title: "Identidade OpenPGP", Reliability: .8, State: models.EvidenceObserved, ObservedAt: now},
		},
		Modules: []Module{
			{Source: "github_email", URL: "https://api.github.com/", FetchedAt: now, Status: "success"},
			{Source: "gravatar", URL: "https://gravatar.com/", FetchedAt: now, Status: "success"},
		},
		Timeline: []TimelineEvent{
			{At: now.Add(-2 * time.Minute), Kind: "created", Description: "Investigação criada."},
			{At: now.Add(-time.Minute), Kind: "source", Description: "Fonte consultada com sucesso.", Source: "github_email"},
			{At: now, Kind: "completed", Description: "Investigação finalizada com status done."},
		},
		Sources: []Source{
			{Name: "GitHub", URL: "https://github.com/example"},
			{Name: "OpenPGP", URL: "https://keys.openpgp.org/"},
			{Name: "Certificate Transparency", URL: "https://crt.sh/?q=example.com"},
		},
	}
}
