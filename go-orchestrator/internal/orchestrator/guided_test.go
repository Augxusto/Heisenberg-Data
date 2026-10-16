package orchestrator

import (
	"testing"
	"time"

	"github.com/ovrride404/osint-orchestrator/internal/models"
)

func TestGuidedInvestigationBuildsFacetsAndBestQuestion(t *testing.T) {
	candidates := []models.PersonCandidate{
		{ID: "a", Evidence: []models.Evidence{{Signals: map[string]string{"city": "Maringá", "organization": "Acme"}}}},
		{ID: "b", Evidence: []models.Evidence{{Signals: map[string]string{"city": "São Paulo", "organization": "Acme"}}}},
		{ID: "c", Evidence: []models.Evidence{{Signals: map[string]string{"city": "Maringá", "organization": "Outra"}}}},
	}
	guided := buildGuidedInvestigation(candidates, map[string][]string{"city": {"Maringá"}})
	if len(guided.Facets) != 2 || guided.SuggestedFacet != "city" {
		t.Fatalf("facets/question = %+v", guided)
	}
	if guided.AppliedFilters["city"][0] != "Maringá" {
		t.Fatalf("filters = %+v", guided.AppliedFilters)
	}
}

func TestGuidedInvestigationRequestsAnchorWithoutDistinguishingFacet(t *testing.T) {
	candidates := []models.PersonCandidate{
		{ID: "a", Evidence: []models.Evidence{{Signals: map[string]string{"city": "Maringá"}}}},
		{ID: "b", Evidence: []models.Evidence{{Signals: map[string]string{"city": "Maringá"}}}},
	}
	guided := buildGuidedInvestigation(candidates, nil)
	if guided.SuggestedFacet != "anchor" || guided.SuggestedQuestion == "" {
		t.Fatalf("expected anchor question: %+v", guided)
	}
}

func TestGuidedFiltersRejectUnknownFacet(t *testing.T) {
	if _, err := validateGuidedFilters(map[string][]string{"phone": {"123"}}); err == nil {
		t.Fatal("unknown sensitive facet should be rejected")
	}
}

func TestUpdateGuidedInvestigationPersistsModeAndFilters(t *testing.T) {
	orch := New()
	job := orch.StartJob(models.Target{
		Type: models.TargetPerson, Value: "Pessoa Exemplo", Mode: models.ModeDirect,
		Person: &models.PersonTarget{FullName: "Pessoa Exemplo"},
	})
	deadline := time.Now().Add(time.Second)
	for {
		current, ok := orch.GetJob(job.ID)
		if ok && current.Status == models.StatusDone {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("job did not finish")
		}
		time.Sleep(time.Millisecond)
	}
	updated, err := orch.UpdateGuidedInvestigation(job.ID, models.ModeGuided, map[string][]string{"city": {"Maringá"}})
	if err != nil || updated.Mode != models.ModeGuided || updated.Guided.AppliedFilters["city"][0] != "Maringá" {
		t.Fatalf("guided state was not persisted: %+v, %v", updated, err)
	}
	updated, err = orch.UpdateGuidedInvestigation(job.ID, models.ModeDirect, nil)
	if err != nil || updated.Mode != models.ModeDirect || updated.Guided != nil {
		t.Fatalf("direct mode was not restored: %+v, %v", updated, err)
	}
}
