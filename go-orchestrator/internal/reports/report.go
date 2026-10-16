package reports

import (
	"fmt"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/ovrride404/osint-orchestrator/internal/models"
)

type View string

const (
	ViewSummary   View = "summary"
	ViewVisual    View = "visual"
	ViewTechnical View = "technical"
)

func ParseView(value string) (View, error) {
	switch View(strings.ToLower(strings.TrimSpace(value))) {
	case "", ViewSummary, ViewVisual:
		return ViewVisual, nil
	case ViewTechnical:
		return ViewTechnical, nil
	default:
		return "", fmt.Errorf("view deve ser visual ou technical")
	}
}

type Document struct {
	SchemaVersion string                             `json:"schema_version"`
	View          View                               `json:"view"`
	Title         string                             `json:"title"`
	GeneratedAt   time.Time                          `json:"generated_at"`
	Investigation Investigation                      `json:"investigation"`
	Summary       Summary                            `json:"summary"`
	Findings      []Finding                          `json:"findings,omitempty"`
	Evidence      []models.Evidence                  `json:"evidence,omitempty"`
	Coverage      []models.SourceCoverage            `json:"coverage,omitempty"`
	Guided        *models.GuidedInvestigation        `json:"guided,omitempty"`
	Candidates    []models.PersonCandidate           `json:"candidates,omitempty"`
	Modules       []Module                           `json:"modules,omitempty"`
	Timeline      []TimelineEvent                    `json:"timeline"`
	Sources       []Source                           `json:"sources,omitempty"`
	Warnings      []string                           `json:"warnings"`
	Pivots        models.PivotProgress               `json:"pivots"`
	EmailAnalysis *models.EmailAnalysis              `json:"email_analysis,omitempty"`
	EmailProfiles []models.EmailProfile              `json:"email_profiles,omitempty"`
	BreachReport  *models.EmailBreachReport          `json:"breach_report,omitempty"`
	CPFReport     *models.CPFReport                  `json:"cpf_report,omitempty"`
	CNPJReport    *models.CNPJReport                 `json:"cnpj_report,omitempty"`
	DomainDNS     *models.DomainDNSReport            `json:"domain_dns,omitempty"`
	DomainWeb     *models.DomainWebReport            `json:"domain_web,omitempty"`
	DomainRDAP    *models.DomainRegistrationReport   `json:"domain_rdap,omitempty"`
	DomainNetwork *models.DomainInfrastructureReport `json:"domain_network,omitempty"`
	DomainHistory *models.DomainHistoryReport        `json:"domain_history,omitempty"`
	Documents     *models.DocumentMetadataReport     `json:"documents,omitempty"`
	GitHub        *models.GitHubIntelligenceReport   `json:"github,omitempty"`
	Packages      *models.PackageIntelligenceReport  `json:"packages,omitempty"`
	StackOverflow *models.StackOverflowReport        `json:"stack_overflow,omitempty"`
}

type Investigation struct {
	ID         string                   `json:"id"`
	Target     string                   `json:"target"`
	TargetType models.TargetType        `json:"target_type"`
	Status     models.JobStatus         `json:"status"`
	CreatedAt  time.Time                `json:"created_at"`
	UpdatedAt  time.Time                `json:"updated_at"`
	Error      string                   `json:"error,omitempty"`
	Mode       models.InvestigationMode `json:"mode"`
}

type Summary struct {
	FindingCount   int `json:"finding_count"`
	EvidenceCount  int `json:"evidence_count"`
	CandidateCount int `json:"candidate_count"`
	SourceCount    int `json:"source_count"`
	ErrorCount     int `json:"error_count"`
	BreachCount    int `json:"breach_count"`
}

type Finding struct {
	Type              string                      `json:"type"`
	Value             string                      `json:"value"`
	Sources           []string                    `json:"sources"`
	Confidence        float64                     `json:"confidence"`
	State             models.EvidenceState        `json:"state"`
	ConfidenceLabel   string                      `json:"confidence_label"`
	ConfidenceWarning string                      `json:"confidence_warning,omitempty"`
	Correlations      []models.FindingCorrelation `json:"correlations,omitempty"`
	ObservedAt        time.Time                   `json:"observed_at"`
	Passports         []models.EvidencePassport   `json:"passports,omitempty"`
}

type Module struct {
	Source     string    `json:"source"`
	URL        string    `json:"url,omitempty"`
	FetchedAt  time.Time `json:"fetched_at"`
	DurationMS int64     `json:"duration_ms,omitempty"`
	Status     string    `json:"status"`
	Error      string    `json:"error,omitempty"`
}

type TimelineEvent struct {
	At          time.Time            `json:"at"`
	Kind        string               `json:"kind"`
	Description string               `json:"description"`
	Source      string               `json:"source,omitempty"`
	Meaning     string               `json:"meaning,omitempty"`
	EntityType  string               `json:"entity_type,omitempty"`
	Entity      string               `json:"entity,omitempty"`
	URL         string               `json:"url,omitempty"`
	State       models.EvidenceState `json:"state,omitempty"`
}

type Source struct {
	Name string `json:"name"`
	URL  string `json:"url"`
}

func Build(job *models.Job, view View, generatedAt time.Time) Document {
	title := "Resumo visual da investigação"
	if view == ViewTechnical {
		title = "Relatório técnico da investigação"
	}
	document := Document{
		SchemaVersion: "1.0",
		View:          view,
		Title:         title,
		GeneratedAt:   generatedAt.UTC(),
		Investigation: Investigation{
			ID: job.ID, Target: job.Target, TargetType: job.TargetType, Status: job.Status,
			CreatedAt: job.CreatedAt, UpdatedAt: job.UpdatedAt, Error: job.Error, Mode: job.Mode,
		},
		EmailAnalysis: cloneEmailAnalysis(job.EmailAnalysis),
		EmailProfiles: reportEmailProfiles(job.Raw),
		BreachReport:  cloneBreachReport(job.BreachReport),
		CPFReport:     cloneCPFReport(job.CPFReport),
		CNPJReport:    cloneCNPJReport(job.CNPJReport),
		DomainDNS:     cloneDomainDNSReport(job.DomainDNS),
		DomainWeb:     cloneDomainWebReport(job.DomainWeb),
		DomainRDAP:    cloneDomainRegistrationReport(job.DomainRDAP),
		DomainNetwork: cloneDomainInfrastructureReport(job.DomainNetwork),
		DomainHistory: cloneDomainHistoryReport(job.DomainHistory),
		Documents:     cloneDocumentMetadataReport(job.Documents),
		GitHub:        cloneGitHubReport(job.GitHub),
		Packages:      clonePackageReport(job.Packages),
		StackOverflow: cloneStackOverflowReport(job.StackOverflow),
		Warnings:      reportWarnings(job),
		Pivots:        job.Pivots,
		Coverage:      append([]models.SourceCoverage(nil), job.Coverage...),
		Guided:        cloneGuidedReport(job.Guided),
	}

	document.Findings = reportFindings(job.Findings)
	if view != ViewTechnical && len(document.Findings) > 8 {
		document.Findings = document.Findings[:8]
	}
	if view == ViewTechnical {
		document.Evidence = append([]models.Evidence(nil), job.Evidence...)
		document.Candidates = append([]models.PersonCandidate(nil), job.Candidates...)
		document.Modules = reportModules(job.Raw)
	} else if len(job.Candidates) > 0 {
		limit := min(3, len(job.Candidates))
		document.Candidates = append([]models.PersonCandidate(nil), job.Candidates[:limit]...)
	}
	document.Timeline = reportTimeline(job, view)
	document.Sources = reportSources(job)
	document.Summary = Summary{
		FindingCount: len(job.Findings), EvidenceCount: len(job.Evidence), CandidateCount: len(job.Candidates),
		SourceCount: len(document.Sources), ErrorCount: countModuleErrors(job.Raw),
	}
	if job.BreachReport != nil {
		document.Summary.BreachCount = job.BreachReport.Count
	}
	return document
}

func cloneGuidedReport(input *models.GuidedInvestigation) *models.GuidedInvestigation {
	if input == nil {
		return nil
	}
	output := *input
	if len(input.AppliedFilters) > 0 {
		output.AppliedFilters = make(map[string][]string, len(input.AppliedFilters))
		for key, values := range input.AppliedFilters {
			output.AppliedFilters[key] = append([]string(nil), values...)
		}
	}
	output.Facets = append([]models.GuidedFacet(nil), input.Facets...)
	return &output
}

func reportFindings(findings []models.Finding) []Finding {
	reported := make([]Finding, 0, len(findings))
	for _, finding := range findings {
		label, warning := explainConfidence(finding.Type, finding.Confidence)
		reported = append(reported, Finding{
			Type: finding.Type, Value: finding.Value, Sources: append([]string(nil), finding.Sources...),
			Confidence: finding.Confidence, ConfidenceLabel: label,
			State: finding.State, ConfidenceWarning: warning,
			Correlations: cloneCorrelations(finding.Correlations), ObservedAt: finding.FetchedAt,
			Passports: append([]models.EvidencePassport(nil), finding.Passports...),
		})
	}
	return reported
}

func cloneCorrelations(input []models.FindingCorrelation) []models.FindingCorrelation {
	output := make([]models.FindingCorrelation, len(input))
	for index, correlation := range input {
		output[index] = correlation
		output[index].RelatedValues = append([]string(nil), correlation.RelatedValues...)
	}
	return output
}

func explainConfidence(findingType string, confidence float64) (string, string) {
	label := "baixa"
	if confidence >= 0.9 {
		label = "muito alta"
	} else if confidence >= 0.75 {
		label = "alta"
	} else if confidence >= 0.5 {
		label = "média"
	}
	switch findingType {
	case "username_candidate":
		return "baixa", "Username derivado do email; não confirma que a conta pertença ao titular."
	case "subdomain":
		return label, "O subdomínio representa infraestrutura pública e não identifica uma pessoa."
	case "domain", "cname", "ip_address", "mail_server", "name_server", "website_url", "network_prefix", "asn":
		return label, "O DNS indica infraestrutura pública, mas serviços com DNS curinga também respondem para nomes sem site publicado."
	case "profile_url":
		if confidence < 0.9 {
			return label, "A associação ao perfil depende de corroboração por outra fonte."
		}
	}
	return label, ""
}

func reportModules(results []models.ModuleResult) []Module {
	modules := make([]Module, 0, len(results))
	for _, result := range results {
		status := "success"
		if result.Error != "" {
			status = "error"
		}
		modules = append(modules, Module{
			Source: result.Source, URL: safeSourceURL(result.URL), FetchedAt: result.FetchedAt,
			DurationMS: result.DurationMS, Status: status, Error: result.Error,
		})
	}
	return modules
}

func reportTimeline(job *models.Job, view View) []TimelineEvent {
	timeline := make([]TimelineEvent, 0, len(job.Timeline)+len(job.Raw)+2)
	for _, event := range job.Timeline {
		description := event.Title
		if event.Entity != "" {
			description += ": " + event.Entity
		}
		if event.Detail != "" {
			description += " — " + event.Detail
		}
		timeline = append(timeline, TimelineEvent{
			At: event.At, Kind: event.Kind, Description: description, Source: event.Source,
			Meaning: event.Meaning, EntityType: event.EntityType, Entity: event.Entity,
			URL: safeSourceURL(event.URL), State: event.State,
		})
	}
	if view == ViewTechnical {
		timeline = append(timeline, TimelineEvent{At: job.CreatedAt, Kind: "created", Description: "Investigação criada."})
		for _, result := range job.Raw {
			description := "Fonte consultada com sucesso."
			if result.Error != "" {
				description = "Fonte consultada com erro: " + result.Error
			}
			timeline = append(timeline, TimelineEvent{At: result.FetchedAt, Kind: "source", Description: description, Source: result.Source})
		}
		timeline = append(timeline, TimelineEvent{At: job.UpdatedAt, Kind: "completed", Description: "Investigação finalizada com status " + string(job.Status) + "."})
	}
	sort.SliceStable(timeline, func(i, j int) bool { return timeline[i].At.Before(timeline[j].At) })
	return timeline
}

func reportSources(job *models.Job) []Source {
	seen := make(map[string]struct{})
	var sources []Source
	add := func(name, rawURL string) {
		safe := safeSourceURL(rawURL)
		if safe == "" {
			return
		}
		key := name + "\x00" + safe
		if _, exists := seen[key]; exists {
			return
		}
		seen[key] = struct{}{}
		sources = append(sources, Source{Name: name, URL: safe})
	}
	for _, result := range job.Raw {
		add(result.Source, result.URL)
	}
	for _, finding := range job.Findings {
		if finding.Type != "profile_url" {
			continue
		}
		name := "perfil público"
		if len(finding.Sources) > 0 {
			name = strings.Join(finding.Sources, ", ")
		}
		add(name, finding.Value)
	}
	for _, evidence := range job.Evidence {
		add(evidence.Source, evidence.URL)
	}
	for _, event := range job.Timeline {
		add(event.Source, event.URL)
	}
	if job.Packages != nil {
		for _, pkg := range job.Packages.Packages {
			add(pkg.Registry+" · "+pkg.Name, pkg.URL)
			add("repositório · "+pkg.Name, pkg.RepositoryURL)
		}
	}
	if job.StackOverflow != nil {
		for _, profile := range job.StackOverflow.Profiles {
			add("Stack Overflow · "+profile.DisplayName, profile.ProfileURL)
			add("link público · "+profile.DisplayName, profile.WebsiteURL)
		}
	}
	if job.Documents != nil {
		for _, document := range job.Documents.Documents {
			add("documento público · "+document.Filename, document.URL)
		}
	}
	sort.SliceStable(sources, func(i, j int) bool {
		if sources[i].Name == sources[j].Name {
			return sources[i].URL < sources[j].URL
		}
		return sources[i].Name < sources[j].Name
	})
	return sources
}

func safeSourceURL(raw string) string {
	parsed, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || parsed.Host == "" || (parsed.Scheme != "http" && parsed.Scheme != "https") {
		return ""
	}
	return parsed.String()
}

func reportWarnings(job *models.Job) []string {
	warnings := []string{
		"O relatório reúne dados públicos e sinais heurísticos; não constitui confirmação automática de identidade.",
		"Ausência de resultado não prova inexistência, e fontes externas podem estar incompletas ou indisponíveis.",
	}
	if job.TargetType == models.TargetEmail {
		warnings = append(warnings, "Resultados de vazamentos indicam exposição histórica conhecida, não reputação nem comprometimento atual.")
		if job.EmailAnalysis != nil && job.EmailAnalysis.DomainType == "privacy_relay" {
			warnings = append(warnings, "O endereço usa um relay de privacidade e não deve ser tratado como identificador direto da caixa postal de destino.")
		}
	}
	if job.TargetType == models.TargetCNPJ {
		warnings = append(warnings, "Dados cadastrais empresariais refletem a fonte e a data da consulta; confirme decisões em canal oficial.")
	}
	if job.TargetType == models.TargetCPF {
		warnings = append(warnings, "A validação de CPF verifica somente formato e dígitos verificadores; não confirma existência, situação cadastral ou identidade.")
	}
	if job.GitHub != nil && job.GitHub.Found {
		warnings = append(warnings, "Metadados, organizações, chaves e assinaturas públicas do GitHub são sinais técnicos; isoladamente, não confirmam identidade civil.")
	}
	if job.Packages != nil && len(job.Packages.Packages) > 0 {
		warnings = append(warnings, "A manutenção pública de um pacote vincula uma conta técnica ao projeto, mas não confirma a identidade civil do titular.")
	}
	if job.StackOverflow != nil && len(job.StackOverflow.Profiles) > 0 {
		warnings = append(warnings, "Contas do Stack Overflow localizadas por nome de exibição ou link público são candidatas e não confirmam identidade civil.")
	}
	if job.Documents != nil && len(job.Documents.Documents) > 0 {
		warnings = append(warnings, "Metadados de documentos descrevem arquivos públicos na data da coleta; autor e datas são campos declarados e podem estar ausentes ou incorretos.")
	}
	if job.Pivots.SkippedBudget > 0 {
		warnings = append(warnings, fmt.Sprintf("%d pivô(s) foram ignorados porque o orçamento da investigação foi atingido.", job.Pivots.SkippedBudget))
	}
	if job.Pivots.SkippedDepth > 0 {
		warnings = append(warnings, fmt.Sprintf("%d pivô(s) foram ignorados porque excederiam a profundidade máxima.", job.Pivots.SkippedDepth))
	}
	return warnings
}

func countModuleErrors(results []models.ModuleResult) int {
	count := 0
	for _, result := range results {
		if result.Error != "" {
			count++
		}
	}
	return count
}

func cloneEmailAnalysis(value *models.EmailAnalysis) *models.EmailAnalysis {
	if value == nil {
		return nil
	}
	copy := *value
	copy.MXHosts = append([]string(nil), value.MXHosts...)
	copy.FallbackAddresses = append([]string(nil), value.FallbackAddresses...)
	return &copy
}

func cloneBreachReport(value *models.EmailBreachReport) *models.EmailBreachReport {
	if value == nil {
		return nil
	}
	copy := *value
	copy.Breaches = append([]models.EmailBreach(nil), value.Breaches...)
	return &copy
}

func cloneCNPJReport(value *models.CNPJReport) *models.CNPJReport {
	if value == nil {
		return nil
	}
	copy := *value
	copy.SecondaryActivities = append([]models.CNPJActivity(nil), value.SecondaryActivities...)
	copy.Provenance = make(map[string]models.FieldProvenance, len(value.Provenance))
	for field, provenance := range value.Provenance {
		copy.Provenance[field] = provenance
	}
	return &copy
}

func cloneCPFReport(value *models.CPFReport) *models.CPFReport {
	if value == nil {
		return nil
	}
	copy := *value
	return &copy
}

func cloneDomainDNSReport(value *models.DomainDNSReport) *models.DomainDNSReport {
	if value == nil {
		return nil
	}
	copy := *value
	copy.IPv4 = append([]string(nil), value.IPv4...)
	copy.IPv6 = append([]string(nil), value.IPv6...)
	copy.MX = append([]models.DomainMXRecord(nil), value.MX...)
	copy.NameServers = append([]string(nil), value.NameServers...)
	copy.TXT = append([]string(nil), value.TXT...)
	copy.CAA = append([]string(nil), value.CAA...)
	copy.SPF = append([]string(nil), value.SPF...)
	copy.DMARC = append([]string(nil), value.DMARC...)
	copy.MTASTS = append([]string(nil), value.MTASTS...)
	copy.TLSReporting = append([]string(nil), value.TLSReporting...)
	return &copy
}

func cloneDomainWebReport(value *models.DomainWebReport) *models.DomainWebReport {
	if value == nil {
		return nil
	}
	copy := *value
	copy.Redirects = append([]string(nil), value.Redirects...)
	copy.TLS.DNSNames = append([]string(nil), value.TLS.DNSNames...)
	copy.Headers = make(map[string]string, len(value.Headers))
	for key, headerValue := range value.Headers {
		copy.Headers[key] = headerValue
	}
	copy.SecurityTXT.Values = append([]string(nil), value.SecurityTXT.Values...)
	copy.RobotsTXT.Values = append([]string(nil), value.RobotsTXT.Values...)
	copy.Sitemap.Values = append([]string(nil), value.Sitemap.Values...)
	return &copy
}

func cloneDomainRegistrationReport(value *models.DomainRegistrationReport) *models.DomainRegistrationReport {
	if value == nil {
		return nil
	}
	copy := *value
	copy.Statuses = append([]string(nil), value.Statuses...)
	copy.NameServers = append([]string(nil), value.NameServers...)
	copy.Events = append([]models.DomainRegistrationEvent(nil), value.Events...)
	return &copy
}

func cloneDomainInfrastructureReport(value *models.DomainInfrastructureReport) *models.DomainInfrastructureReport {
	if value == nil {
		return nil
	}
	copy := *value
	copy.Addresses = append([]models.DomainNetworkAddress(nil), value.Addresses...)
	for index := range copy.Addresses {
		copy.Addresses[index].ASNs = append([]uint32(nil), value.Addresses[index].ASNs...)
	}
	copy.ASNs = append([]models.DomainASN(nil), value.ASNs...)
	copy.ObservedErrors = append([]string(nil), value.ObservedErrors...)
	return &copy
}

func cloneDomainHistoryReport(value *models.DomainHistoryReport) *models.DomainHistoryReport {
	if value == nil {
		return nil
	}
	copy := *value
	copy.URLs = append([]models.DomainHistoricalURL(nil), value.URLs...)
	for index := range copy.URLs {
		copy.URLs[index].Sources = append([]string(nil), value.URLs[index].Sources...)
	}
	copy.HistoricalHosts = append([]string(nil), value.HistoricalHosts...)
	copy.ObservedErrors = append([]string(nil), value.ObservedErrors...)
	copy.SourceCounts = make(map[string]int, len(value.SourceCounts))
	for source, count := range value.SourceCounts {
		copy.SourceCounts[source] = count
	}
	return &copy
}

func cloneDocumentMetadataReport(value *models.DocumentMetadataReport) *models.DocumentMetadataReport {
	if value == nil {
		return nil
	}
	copy := *value
	copy.Documents = append([]models.PublicDocument(nil), value.Documents...)
	for index := range copy.Documents {
		copy.Documents[index].Emails = append([]string(nil), value.Documents[index].Emails...)
		copy.Documents[index].Domains = append([]string(nil), value.Documents[index].Domains...)
		copy.Documents[index].Links = append([]string(nil), value.Documents[index].Links...)
	}
	copy.ObservedErrors = append([]string(nil), value.ObservedErrors...)
	return &copy
}

func cloneGitHubReport(value *models.GitHubIntelligenceReport) *models.GitHubIntelligenceReport {
	if value == nil {
		return nil
	}
	copy := *value
	copy.Organizations = append([]models.GitHubOrganization(nil), value.Organizations...)
	copy.Repositories = append([]models.GitHubRepository(nil), value.Repositories...)
	copy.Keys = append([]models.GitHubPublicKey(nil), value.Keys...)
	copy.CommitSignatures = append([]models.GitHubCommitSignature(nil), value.CommitSignatures...)
	copy.ObservedErrors = append([]string(nil), value.ObservedErrors...)
	if value.Languages != nil {
		copy.Languages = make(map[string]int, len(value.Languages))
		for language, count := range value.Languages {
			copy.Languages[language] = count
		}
	}
	return &copy
}

func clonePackageReport(value *models.PackageIntelligenceReport) *models.PackageIntelligenceReport {
	if value == nil {
		return nil
	}
	copy := *value
	copy.Packages = append([]models.PublicPackage(nil), value.Packages...)
	for index := range copy.Packages {
		copy.Packages[index].Maintainers = append([]string(nil), value.Packages[index].Maintainers...)
	}
	copy.Registries = append([]models.PackageRegistryStatus(nil), value.Registries...)
	copy.ObservedErrors = append([]string(nil), value.ObservedErrors...)
	return &copy
}

func cloneStackOverflowReport(value *models.StackOverflowReport) *models.StackOverflowReport {
	if value == nil {
		return nil
	}
	copy := *value
	copy.Profiles = append([]models.StackOverflowProfile(nil), value.Profiles...)
	for index := range copy.Profiles {
		copy.Profiles[index].Tags = append([]string(nil), value.Profiles[index].Tags...)
	}
	return &copy
}

func reportEmailProfiles(results []models.ModuleResult) []models.EmailProfile {
	var profiles []models.EmailProfile
	for _, result := range results {
		items, ok := result.Data.([]models.EmailProfile)
		if !ok {
			continue
		}
		for _, item := range items {
			copy := item
			copy.Accounts = append([]models.PublicAccount(nil), item.Accounts...)
			profiles = append(profiles, copy)
		}
	}
	return profiles
}
