package orchestrator

import (
	"fmt"
	"sort"
	"strings"

	"github.com/ovrride404/osint-orchestrator/internal/models"
)

var guidedFacetLabels = map[string]string{
	"city":         "cidade",
	"organization": "organização",
	"username":     "username",
	"domain":       "domínio",
}

func buildGuidedInvestigation(candidates []models.PersonCandidate, filters map[string][]string) *models.GuidedInvestigation {
	result := &models.GuidedInvestigation{AppliedFilters: cloneGuidedFilters(filters)}
	for _, key := range []string{"city", "organization", "username", "domain"} {
		values := map[string]map[string]bool{}
		display := map[string]string{}
		for _, candidate := range candidates {
			for _, evidence := range candidate.Evidence {
				value := strings.TrimSpace(evidence.Signals[key])
				canonical := normalizeText(value)
				if canonical == "" {
					continue
				}
				if values[canonical] == nil {
					values[canonical] = map[string]bool{}
					display[canonical] = value
				}
				values[canonical][candidate.ID] = true
			}
		}
		facet := models.GuidedFacet{Key: key, Label: guidedFacetLabels[key]}
		for canonical, ids := range values {
			candidateIDs := make([]string, 0, len(ids))
			for id := range ids {
				candidateIDs = append(candidateIDs, id)
			}
			sort.Strings(candidateIDs)
			facet.Values = append(facet.Values, models.GuidedFacetValue{Value: display[canonical], Count: len(candidateIDs), CandidateIDs: candidateIDs})
		}
		sort.SliceStable(facet.Values, func(i, j int) bool {
			if facet.Values[i].Count == facet.Values[j].Count {
				return facet.Values[i].Value < facet.Values[j].Value
			}
			return facet.Values[i].Count > facet.Values[j].Count
		})
		if len(facet.Values) > 0 {
			result.Facets = append(result.Facets, facet)
		}
	}
	result.SuggestedFacet, result.SuggestedQuestion = bestGuidedQuestion(result.Facets, len(candidates))
	return result
}

func bestGuidedQuestion(facets []models.GuidedFacet, candidateCount int) (string, string) {
	if candidateCount < 2 {
		return "", ""
	}
	bestKey, bestScore := "", 0
	for _, facet := range facets {
		covered := 0
		for _, value := range facet.Values {
			covered += value.Count
		}
		score := len(facet.Values) * min(covered, candidateCount)
		if len(facet.Values) > 1 && score > bestScore {
			bestKey, bestScore = facet.Key, score
		}
	}
	questions := map[string]string{
		"city":         "qual cidade está ligada à pessoa procurada?",
		"organization": "qual empresa ou instituição está ligada à pessoa?",
		"username":     "você reconhece algum destes usernames?",
		"domain":       "você reconhece algum destes sites ou domínios?",
	}
	if bestKey == "" {
		return "anchor", "você tem algum email, @ ou site público dessa pessoa?"
	}
	return bestKey, questions[bestKey]
}

func validateGuidedFilters(filters map[string][]string) (map[string][]string, error) {
	clean := map[string][]string{}
	if len(filters) > len(guidedFacetLabels) {
		return nil, fmt.Errorf("quantidade de filtros guiados excedida")
	}
	for key, values := range filters {
		if guidedFacetLabels[key] == "" {
			return nil, fmt.Errorf("filtro guiado não suportado: %s", key)
		}
		if len(values) > 8 {
			return nil, fmt.Errorf("use no máximo 8 valores por filtro")
		}
		for _, value := range values {
			value = strings.TrimSpace(value)
			if value == "" || len([]rune(value)) > 100 {
				return nil, fmt.Errorf("valor de filtro guiado inválido")
			}
			clean[key] = append(clean[key], value)
		}
		clean[key] = uniqueStrings(clean[key])
	}
	return clean, nil
}

func cloneGuidedFilters(input map[string][]string) map[string][]string {
	if len(input) == 0 {
		return nil
	}
	output := make(map[string][]string, len(input))
	for key, values := range input {
		output[key] = append([]string(nil), values...)
	}
	return output
}

func cloneGuidedInvestigation(input *models.GuidedInvestigation) *models.GuidedInvestigation {
	if input == nil {
		return nil
	}
	output := *input
	output.AppliedFilters = cloneGuidedFilters(input.AppliedFilters)
	output.Facets = make([]models.GuidedFacet, len(input.Facets))
	for index, facet := range input.Facets {
		output.Facets[index] = facet
		output.Facets[index].Values = make([]models.GuidedFacetValue, len(facet.Values))
		for valueIndex, value := range facet.Values {
			output.Facets[index].Values[valueIndex] = value
			output.Facets[index].Values[valueIndex].CandidateIDs = append([]string(nil), value.CandidateIDs...)
		}
	}
	return &output
}

func (o *Orchestrator) UpdateGuidedInvestigation(jobID string, mode models.InvestigationMode, filters map[string][]string) (*models.Job, error) {
	if mode == "" {
		mode = models.ModeGuided
	}
	if mode != models.ModeDirect && mode != models.ModeGuided {
		return nil, fmt.Errorf("modo de investigação não suportado")
	}
	clean, err := validateGuidedFilters(filters)
	if err != nil {
		return nil, err
	}
	o.mu.Lock()
	job, ok := o.jobs[jobID]
	if !ok {
		o.mu.Unlock()
		return nil, fmt.Errorf("job não encontrado")
	}
	if job.TargetType != models.TargetPerson {
		o.mu.Unlock()
		return nil, fmt.Errorf("modo guiado disponível somente para busca por pessoa")
	}
	job.Mode = mode
	if mode == models.ModeGuided {
		job.Guided = buildGuidedInvestigation(job.Candidates, clean)
	} else {
		job.Guided = nil
	}
	o.mu.Unlock()
	snapshot, ok := o.GetJob(jobID)
	if !ok {
		return nil, fmt.Errorf("job não encontrado")
	}
	return snapshot, nil
}
