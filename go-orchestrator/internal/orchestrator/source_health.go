package orchestrator

import (
	"sort"
	"strings"
	"time"

	"github.com/ovrride404/osint-orchestrator/internal/models"
)

type sourceDefinition struct {
	ID          string
	Label       string
	Group       string
	TargetTypes []models.TargetType
}

type sourceCatalogueProvider interface {
	HealthSources() []sourceDefinition
}

func (o *Orchestrator) initializeSourceHealth() {
	for _, collector := range o.collectors {
		if provider, ok := collector.(sourceCatalogueProvider); ok {
			for _, definition := range provider.HealthSources() {
				o.registerSource(definition)
			}
			continue
		}
		types := supportedTargetTypes(collector)
		o.registerSource(sourceDefinition{
			ID: collector.Name(), Label: sourceLabel(collector.Name()),
			Group: sourceGroup(types), TargetTypes: types,
		})
	}
}

func (o *Orchestrator) registerSource(definition sourceDefinition) {
	if definition.ID == "" {
		return
	}
	o.sourceHealth[definition.ID] = models.SourceHealth{
		ID: definition.ID, Label: definition.Label, Group: definition.Group,
		TargetTypes: append([]models.TargetType(nil), definition.TargetTypes...),
		State:       models.SourceUnchecked,
	}
}

func supportedTargetTypes(collector Collector) []models.TargetType {
	candidates := []models.TargetType{
		models.TargetUsername, models.TargetIdentifier, models.TargetDomain,
		models.TargetPerson, models.TargetEmail, models.TargetCPF, models.TargetCNPJ,
	}
	result := make([]models.TargetType, 0, len(candidates))
	for _, targetType := range candidates {
		if collector.Supports(targetType) {
			result = append(result, targetType)
		}
	}
	return result
}

func sourceGroup(types []models.TargetType) string {
	if len(types) == 0 {
		return "geral"
	}
	switch types[0] {
	case models.TargetUsername, models.TargetIdentifier:
		return "username"
	case models.TargetDomain:
		return "domínio"
	case models.TargetPerson:
		return "pessoa"
	case models.TargetEmail:
		return "email"
	case models.TargetCPF, models.TargetCNPJ:
		return "documento"
	default:
		return "geral"
	}
}

func sourceLabel(id string) string {
	labels := map[string]string{
		"dns_domain": "DNS público", "domain_web": "Web e TLS", "domain_rdap": "RDAP",
		"domain_network": "RIPEstat", "domain_history": "Arquivos históricos",
		"document_metadata": "Documentos públicos", "crtsh": "crt.sh",
		"certspotter": "CertSpotter", "github_intelligence": "GitHub",
		"package_intelligence": "Registros de pacotes", "stack_overflow": "Stack Overflow",
		"github_people": "GitHub People", "searxng_people": "SearXNG",
		"wikidata_people": "Wikidata", "xposedornot": "XposedOrNot",
		"email_analysis": "DNS de email", "gravatar": "Gravatar",
		"github_email": "GitHub por email", "openpgp": "keys.openpgp.org",
		"cpf_local_validation": "Validação local de CPF", "brasilapi_cnpj": "BrasilAPI",
	}
	if label := labels[id]; label != "" {
		return label
	}
	return strings.ReplaceAll(id, "_", " ")
}

func usernameSourceID(platform string) string {
	return "username:" + strings.ToLower(strings.NewReplacer(" ", "_", ".", "_", "/", "_").Replace(platform))
}

func (o *Orchestrator) observeModuleResult(result models.ModuleResult, latency time.Duration) {
	if profiles, ok := result.Data.([]models.UsernameProfile); ok {
		for _, profile := range profiles {
			o.observeUsernameProfile(profile, latency)
		}
		return
	}
	o.observeSource(result.Source, classifyModuleResult(result), latency, result.Error)
}

func classifyModuleResult(result models.ModuleResult) models.SourceState {
	if result.Error != "" {
		return models.SourceUnavailable
	}
	if moduleResultCount(result) == 0 {
		return models.SourceNoResult
	}
	if evidence, ok := result.Data.([]models.Evidence); ok {
		for _, item := range evidence {
			if item.State == models.EvidenceVerified || item.State == models.EvidenceCorroborated {
				return models.SourceConfirmed
			}
		}
		return models.SourceUnconfirmed
	}
	return models.SourceConfirmed
}

func moduleResultCount(result models.ModuleResult) int {
	switch data := result.Data.(type) {
	case nil:
		return 0
	case []models.Evidence:
		return len(data)
	case []models.Finding:
		return len(data)
	case []models.UsernameProfile:
		count := 0
		for _, profile := range data {
			if profile.Status == "found" {
				count++
			}
		}
		return count
	case []models.EmailProfile:
		return len(data)
	case []string:
		return len(data)
	case models.GitHubIntelligenceReport:
		return boolCount(data.Found)
	case models.StackOverflowReport:
		return len(data.Profiles)
	case models.PackageIntelligenceReport:
		return len(data.Packages)
	case models.DocumentMetadataReport:
		return len(data.Documents)
	case models.DomainHistoryReport:
		return len(data.URLs)
	case models.DomainNetworkAddress:
		return boolCount(data.Address != "")
	case models.DomainInfrastructureReport:
		return len(data.Addresses) + len(data.ASNs)
	case models.DomainRegistrationReport:
		return boolCount(data.Found)
	case models.DomainWebReport:
		return boolCount(data.Reachable)
	case models.DomainDNSReport:
		return boolCount(data.Resolved)
	case models.EmailBreachReport:
		return data.Count
	case models.EmailAnalysis:
		return boolCount(data.Domain != "")
	case models.CNPJReport:
		return boolCount(data.Status == models.CNPJStatusFound)
	case models.CPFReport:
		return boolCount(data.Valid)
	default:
		return 1
	}
}

func (o *Orchestrator) observeUsernameProfile(profile models.UsernameProfile, latency time.Duration) {
	state := sourceStateForUsernameProfile(profile)
	message := profile.Error
	o.observeSource(usernameSourceID(profile.Platform), state, latency, message)
}

func (o *Orchestrator) observeSource(id string, state models.SourceState, latency time.Duration, message string) {
	if id == "" {
		return
	}
	o.healthMu.Lock()
	defer o.healthMu.Unlock()
	item, exists := o.sourceHealth[id]
	if !exists {
		item = models.SourceHealth{ID: id, Label: sourceLabel(id), Group: "geral", State: models.SourceUnchecked}
	}
	item.State = state
	item.LastCheckedAt = time.Now().UTC().Format(time.RFC3339Nano)
	item.LatencyMS = latency.Milliseconds()
	item.Checks++
	item.Message = strings.TrimSpace(message)
	if state == models.SourceUnavailable {
		item.Failures++
		item.ConsecutiveFailures++
	} else {
		item.ConsecutiveFailures = 0
	}
	o.sourceHealth[id] = item
}

func (o *Orchestrator) SourceHealth() models.SourceHealthSummary {
	o.healthMu.RLock()
	defer o.healthMu.RUnlock()
	summary := models.SourceHealthSummary{GeneratedAt: time.Now(), Total: len(o.sourceHealth)}
	for _, item := range o.sourceHealth {
		copyItem := item
		copyItem.TargetTypes = append([]models.TargetType(nil), item.TargetTypes...)
		summary.Sources = append(summary.Sources, copyItem)
		if item.State != models.SourceUnchecked {
			summary.Checked++
		}
		if item.State == models.SourceUnavailable {
			summary.Unavailable++
		} else if item.State != models.SourceUnchecked {
			summary.Online++
		}
	}
	sort.Slice(summary.Sources, func(i, j int) bool {
		if summary.Sources[i].Group == summary.Sources[j].Group {
			return summary.Sources[i].Label < summary.Sources[j].Label
		}
		return summary.Sources[i].Group < summary.Sources[j].Group
	})
	return summary
}
