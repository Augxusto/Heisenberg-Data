package orchestrator

import (
	"testing"
	"time"

	"github.com/ovrride404/osint-orchestrator/internal/models"
)

func TestDeduplicateUsesCanonicalValuesAndMergesSources(t *testing.T) {
	findings := deduplicate([]models.Finding{
		{Type: "profile_url", Value: "https://Example.com/Joao/", Sources: []string{"source_a"}, Confidence: .7},
		{Type: "profile_url", Value: "https://example.com/Joao", Sources: []string{"source_b"}, Confidence: .8},
		{Type: "public_name", Value: "João Silva", Sources: []string{"source_a"}},
		{Type: "public_name", Value: "joao  silva", Sources: []string{"source_b"}},
	})
	if len(findings) != 2 || len(findings[0].Sources) != 2 || len(findings[1].Sources) != 2 {
		t.Fatalf("deduplicação inesperada: %#v", findings)
	}
}

func TestCorrelateExplainsCrossPlatformUsernameWithoutClaimingIdentity(t *testing.T) {
	now := time.Now()
	findings := correlate([]models.Finding{
		{Type: "username_candidate", Value: "joao.dev", Sources: []string{"email_analysis"}, Confidence: .25, State: models.EvidenceDerived, FetchedAt: now},
		{Type: "profile_url", Value: "https://github.com/joao.dev", Sources: []string{"github_email"}, Confidence: .8, State: models.EvidenceObserved, FetchedAt: now},
		{Type: "profile_url", Value: "https://x.com/joao.dev", Sources: []string{"username_recon:x"}, Confidence: .85, State: models.EvidenceObserved, FetchedAt: now},
	})
	if len(findings[1].Correlations) != 1 || findings[1].Correlations[0].Kind != "cross_platform_username" {
		t.Fatalf("correlação ausente: %#v", findings)
	}
	if findings[1].State != models.EvidenceCorroborated || findings[1].Confidence <= .8 {
		t.Fatalf("corroboração não aplicada: %#v", findings[1])
	}
	if findings[0].State != models.EvidenceDerived || findings[0].Confidence != .25 {
		t.Fatalf("username derivado virou prova de identidade: %#v", findings[0])
	}
}
