package orchestrator

import (
	"testing"
	"time"

	"github.com/ovrride404/osint-orchestrator/internal/models"
)

func TestGenerateNameVariantsIsBoundedAndNormalized(t *testing.T) {
	variants := GenerateNameVariants("João Augusto da Silva")
	if len(variants) == 0 || len(variants) > 5 {
		t.Fatalf("quantidade inesperada de variantes: %#v", variants)
	}
	want := map[string]bool{"joao augusto da silva": false, "joao augusto silva": false, "joao silva": false}
	for _, variant := range variants {
		if _, ok := want[normalizeText(variant)]; ok {
			want[normalizeText(variant)] = true
		}
	}
	for variant, found := range want {
		if !found {
			t.Errorf("variante %q ausente em %#v", variant, variants)
		}
	}
}

func TestResolvePeopleRewardsContextAndReportsContradictions(t *testing.T) {
	target := models.PersonTarget{
		FullName: "João Silva", City: "São Paulo", Organization: "Acme", Usernames: []string{"joaosilva"},
	}
	evidence := []models.Evidence{
		{
			Source: "github_people", URL: "https://github.com/joaosilva", MatchedName: "João Silva",
			Signals:     map[string]string{"city": "São Paulo, Brasil", "organization": "Acme", "username": "joaosilva"},
			Reliability: 0.9, ObservedAt: time.Now(),
		},
		{
			Source: "searxng_people", URL: "https://example.com/outro", MatchedName: "João Silva",
			Signals: map[string]string{"city": "Recife"}, Reliability: 0.6, ObservedAt: time.Now(),
		},
	}

	candidates := ResolvePeople(target, evidence)
	if len(candidates) != 2 {
		t.Fatalf("esperados 2 candidatos separados; obtidos %#v", candidates)
	}
	if candidates[0].Score <= candidates[1].Score {
		t.Fatalf("contexto confirmado deveria pontuar melhor: %#v", candidates)
	}
	if len(candidates[1].Contradictions) == 0 {
		t.Fatalf("cidade divergente deveria aparecer como contradição: %#v", candidates[1])
	}
	if candidates[1].Evidence[0].State != models.EvidenceContradicted {
		t.Fatalf("evidência divergente deveria ser contraditória: %#v", candidates[1].Evidence)
	}
}

func TestDeduplicateEvidenceCanonicalizesURL(t *testing.T) {
	evidence := deduplicateEvidence([]models.Evidence{
		{Source: "a", URL: "https://Example.com/profile/?utm=test"},
		{Source: "a", URL: "https://example.com/profile"},
	})
	if len(evidence) != 1 {
		t.Fatalf("evidências duplicadas não foram unificadas: %#v", evidence)
	}
}

func TestResolvePeopleKeepsCrossSourceCorroboration(t *testing.T) {
	evidence := []models.Evidence{
		{Source: "github_people", URL: "https://github.com/joao", MatchedName: "João Silva", Reliability: 0.9},
		{Source: "searxng_people", URL: "https://github.com/joao/", MatchedName: "João Silva", Reliability: 0.6},
	}
	candidates := ResolvePeople(models.PersonTarget{FullName: "João Silva"}, evidence)
	if len(candidates) != 1 || len(candidates[0].Evidence) != 2 {
		t.Fatalf("fontes independentes deveriam corroborar o mesmo candidato: %#v", candidates)
	}
	if candidates[0].ScoreBreakdown["corroboracao"] <= 0 {
		t.Fatalf("corroboração não entrou no score: %#v", candidates[0])
	}
	for _, item := range candidates[0].Evidence {
		if item.State != models.EvidenceCorroborated {
			t.Fatalf("evidência deveria estar corroborada: %#v", candidates[0].Evidence)
		}
	}
}
