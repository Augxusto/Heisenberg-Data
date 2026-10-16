package orchestrator

import (
	"crypto/sha256"
	"encoding/hex"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/ovrride404/osint-orchestrator/internal/models"
)

const (
	collectorContractVersion = "source-contract-1.0"
	passportRuleVersion      = "evidence-passport-1.0"
)

func attachFindingPassports(findings []models.Finding, results []models.ModuleResult) []models.Finding {
	urls := make(map[string]string)
	for _, result := range results {
		if result.URL != "" {
			urls[result.Source] = result.URL
		}
	}
	for index := range findings {
		finding := &findings[index]
		finding.Passports = make([]models.EvidencePassport, 0, len(finding.Sources))
		for _, source := range finding.Sources {
			baseSource := strings.SplitN(source, ":", 2)[0]
			sourceURL := urls[baseSource]
			if sourceURL == "" && isPublicHTTPURL(finding.Value) {
				sourceURL = finding.Value
			}
			finding.Passports = append(finding.Passports, newEvidencePassport(
				source, sourceURL, finding.Type, finding.Value, finding.State, finding.FetchedAt,
			))
		}
	}
	return findings
}

func attachEvidencePassports(evidence []models.Evidence) []models.Evidence {
	for index := range evidence {
		item := &evidence[index]
		passport := newEvidencePassport(
			item.Source, item.URL, "person_evidence", firstNonEmpty(item.MatchedName, item.Title, item.URL),
			item.State, item.ObservedAt,
		)
		item.Passport = &passport
	}
	return evidence
}

func newEvidencePassport(source, sourceURL, entityType, entityValue string, state models.EvidenceState, observedAt time.Time) models.EvidencePassport {
	if observedAt.IsZero() {
		observedAt = time.Now()
	}
	if state == "" {
		state = models.EvidenceObserved
	}
	canonical := strings.Join([]string{
		strings.TrimSpace(source), strings.TrimSpace(sourceURL), strings.TrimSpace(entityType),
		strings.TrimSpace(entityValue), string(state),
	}, "\x00")
	digest := sha256.Sum256([]byte(canonical))
	hexDigest := hex.EncodeToString(digest[:])
	return models.EvidencePassport{
		ID: "evp-" + hexDigest[:16], Source: source, SourceURL: sourceURL,
		EntityType: entityType, EntityValue: entityValue, State: state,
		ObservedAt: observedAt.UTC(), FreshUntil: observedAt.UTC().Add(evidenceTTL(source, entityType)),
		ContentSHA256: hexDigest, CollectorVersion: collectorContractVersion, RuleVersion: passportRuleVersion,
	}
}

func evidenceTTL(source, entityType string) time.Duration {
	value := strings.ToLower(source + " " + entityType)
	switch {
	case strings.Contains(value, "dns"), strings.Contains(value, "email_analysis"):
		return 30 * time.Minute
	case strings.Contains(value, "domain_web"), strings.Contains(value, "website"):
		return 6 * time.Hour
	case strings.Contains(value, "xposedornot"), strings.Contains(value, "breach"):
		return 6 * time.Hour
	case strings.Contains(value, "rdap"), strings.Contains(value, "document"), strings.Contains(value, "history"):
		return 7 * 24 * time.Hour
	case strings.Contains(value, "crtsh"), strings.Contains(value, "certspotter"), strings.Contains(value, "network"):
		return 24 * time.Hour
	default:
		return 24 * time.Hour
	}
}

func buildSourceCoverage(results []models.ModuleResult) []models.SourceCoverage {
	coverage := make(map[string]models.SourceCoverage)
	for _, result := range results {
		if profiles, ok := result.Data.([]models.UsernameProfile); ok {
			for _, profile := range profiles {
				id := usernameSourceID(profile.Platform)
				state := sourceStateForUsernameProfile(profile)
				coverage[id] = models.SourceCoverage{
					ID: id, Label: profile.Platform, Group: profile.Category, State: state,
					CheckedAt: result.FetchedAt, DurationMS: result.DurationMS,
					ResultCount: boolCount(profile.Status == "found"), Message: profile.Error,
				}
			}
			continue
		}
		state := classifyModuleResult(result)
		coverage[result.Source] = models.SourceCoverage{
			ID: result.Source, Label: sourceLabel(result.Source),
			Group: sourceGroupForID(result.Source), State: state, CheckedAt: result.FetchedAt,
			DurationMS: result.DurationMS, ResultCount: moduleResultCount(result), Message: result.Error,
		}
	}
	items := make([]models.SourceCoverage, 0, len(coverage))
	for _, item := range coverage {
		items = append(items, item)
	}
	sort.SliceStable(items, func(i, j int) bool {
		if items[i].Group == items[j].Group {
			return items[i].Label < items[j].Label
		}
		return items[i].Group < items[j].Group
	})
	return items
}

func sourceStateForUsernameProfile(profile models.UsernameProfile) models.SourceState {
	switch profile.Status {
	case "found":
		return models.SourceConfirmed
	case "not_found":
		return models.SourceNoResult
	case "blocked", "error":
		return models.SourceUnavailable
	default:
		return models.SourceUnconfirmed
	}
}

func sourceGroupForID(id string) string {
	types := map[string]string{
		"dns_domain": "domínio", "domain_web": "domínio", "domain_rdap": "domínio",
		"domain_network": "domínio", "domain_history": "domínio", "document_metadata": "domínio",
		"crtsh": "domínio", "certspotter": "domínio", "email_analysis": "email",
		"github_email": "email", "gravatar": "email", "openpgp": "email", "xposedornot": "email",
		"github_people": "pessoa", "searxng_people": "pessoa", "wikidata_people": "pessoa",
		"github_intelligence": "username", "package_intelligence": "username", "stack_overflow": "username",
		"cpf_local_validation": "documento", "brasilapi_cnpj": "documento",
	}
	if group := types[id]; group != "" {
		return group
	}
	return "geral"
}

func isPublicHTTPURL(value string) bool {
	parsed, err := url.Parse(value)
	return err == nil && (parsed.Scheme == "http" || parsed.Scheme == "https") && parsed.Host != ""
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return value
		}
	}
	return "evidência pública"
}

func boolCount(value bool) int {
	if value {
		return 1
	}
	return 0
}
