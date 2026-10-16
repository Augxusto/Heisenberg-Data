// Package orchestrator coordena os coletores (web search, scrapers, APIs
// públicas), agrega os resultados brutos e dispara normalização/dedup/
// correlação antes de fechar o relatório final do job.
package orchestrator

import (
	"context"
	"fmt"
	"log"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/ovrride404/osint-orchestrator/internal/models"
	"github.com/ovrride404/osint-orchestrator/internal/scraper"
)

// Collector é a interface que qualquer fonte de dados implementa (scraper,
// API pública, web search). O orquestrador não sabe nem se importa como
// cada uma busca os dados -- só chama Collect e espera um ModuleResult.
type Collector interface {
	Name() string
	Supports(models.TargetType) bool
	Collect(ctx context.Context, target models.Target) models.ModuleResult
}

type progressiveUsernameCollector interface {
	Collector
	CollectWithProgress(context.Context, models.Target, func(models.UsernameProfile, int)) models.ModuleResult
}

type Orchestrator struct {
	mu              sync.RWMutex
	healthMu        sync.RWMutex
	jobs            map[string]*models.Job
	sourceHealth    map[string]models.SourceHealth
	collectors      []Collector
	jobSlots        chan struct{}
	jobTTL          time.Duration
	jobTimeout      time.Duration
	maxPivotDepth   int
	maxPivotTargets int
	cancels         map[string]context.CancelFunc
	activeTargets   map[string]models.Target
}

type Config struct {
	MaxConcurrentJobs int
	JobTTL            time.Duration
	JobTimeout        time.Duration
	MaxPivotDepth     int
	MaxPivotTargets   int
}

func DefaultConfig() Config {
	return Config{
		MaxConcurrentJobs: 4,
		JobTTL:            24 * time.Hour,
		JobTimeout:        3 * time.Minute,
		MaxPivotDepth:     2,
		MaxPivotTargets:   6,
	}
}

func New(collectors ...Collector) *Orchestrator {
	return NewWithConfig(DefaultConfig(), collectors...)
}

func NewWithConfig(config Config, collectors ...Collector) *Orchestrator {
	defaults := DefaultConfig()
	if config.MaxConcurrentJobs <= 0 {
		config.MaxConcurrentJobs = defaults.MaxConcurrentJobs
	}
	if config.JobTTL <= 0 {
		config.JobTTL = defaults.JobTTL
	}
	if config.JobTimeout <= 0 {
		config.JobTimeout = defaults.JobTimeout
	}
	if config.MaxPivotDepth <= 0 {
		config.MaxPivotDepth = defaults.MaxPivotDepth
	}
	if config.MaxPivotTargets <= 0 {
		config.MaxPivotTargets = defaults.MaxPivotTargets
	}
	orchestrator := &Orchestrator{
		jobs:            make(map[string]*models.Job),
		sourceHealth:    make(map[string]models.SourceHealth),
		collectors:      collectors,
		jobSlots:        make(chan struct{}, config.MaxConcurrentJobs),
		jobTTL:          config.JobTTL,
		jobTimeout:      config.JobTimeout,
		maxPivotDepth:   config.MaxPivotDepth,
		maxPivotTargets: config.MaxPivotTargets,
		cancels:         make(map[string]context.CancelFunc),
		activeTargets:   make(map[string]models.Target),
	}
	orchestrator.initializeSourceHealth()
	return orchestrator
}

// StartJob cria o job, devolve o ID na hora, e roda os coletores em
// background -- o front consulta o progresso via GetJob.
func (o *Orchestrator) StartJob(target models.Target) *models.Job {
	if target.Mode == "" {
		target.Mode = models.ModeDirect
	}
	job := &models.Job{
		ID:         uuid.NewString(),
		Target:     target.Value,
		TargetType: target.Type,
		Person:     target.Person,
		Mode:       target.Mode,
		Status:     models.StatusPending,
		CreatedAt:  time.Now(),
		UpdatedAt:  time.Now(),
		Pivots: models.PivotProgress{
			MaxDepth: o.maxPivotDepth, TargetBudget: o.maxPivotTargets,
		},
	}

	o.mu.Lock()
	o.cleanupExpiredLocked(job.CreatedAt)
	o.jobs[job.ID] = job
	o.activeTargets[job.ID] = target
	o.mu.Unlock()

	go o.runQueuedJob(job.ID)

	return job
}

func (o *Orchestrator) GetJob(id string) (*models.Job, bool) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.cleanupExpiredLocked(time.Now())
	job, ok := o.jobs[id]
	if !ok {
		return nil, false
	}
	// Handlers serializam o snapshot depois que o lock é liberado. Copiar as
	// slices evita corrida com atualizações progressivas em background.
	snapshot := *job
	snapshot.Raw = append([]models.ModuleResult(nil), job.Raw...)
	snapshot.Findings = cloneFindings(job.Findings)
	snapshot.Evidence = cloneEvidence(job.Evidence)
	snapshot.Candidates = append([]models.PersonCandidate(nil), job.Candidates...)
	snapshot.Timeline = append([]models.TimelineEvent(nil), job.Timeline...)
	snapshot.Coverage = append([]models.SourceCoverage(nil), job.Coverage...)
	snapshot.Guided = cloneGuidedInvestigation(job.Guided)
	if job.BreachReport != nil {
		reportCopy := *job.BreachReport
		reportCopy.Breaches = append([]models.EmailBreach(nil), job.BreachReport.Breaches...)
		snapshot.BreachReport = &reportCopy
	}
	if job.EmailAnalysis != nil {
		analysisCopy := *job.EmailAnalysis
		analysisCopy.MXHosts = append([]string(nil), job.EmailAnalysis.MXHosts...)
		analysisCopy.FallbackAddresses = append([]string(nil), job.EmailAnalysis.FallbackAddresses...)
		snapshot.EmailAnalysis = &analysisCopy
	}
	if job.CPFReport != nil {
		reportCopy := *job.CPFReport
		snapshot.CPFReport = &reportCopy
	}
	if job.CNPJReport != nil {
		reportCopy := *job.CNPJReport
		reportCopy.SecondaryActivities = append([]models.CNPJActivity(nil), job.CNPJReport.SecondaryActivities...)
		reportCopy.Provenance = cloneFieldProvenance(job.CNPJReport.Provenance)
		snapshot.CNPJReport = &reportCopy
	}
	if job.DomainDNS != nil {
		reportCopy := cloneDomainDNSReport(*job.DomainDNS)
		snapshot.DomainDNS = &reportCopy
	}
	if job.DomainWeb != nil {
		reportCopy := cloneDomainWebReport(*job.DomainWeb)
		snapshot.DomainWeb = &reportCopy
	}
	if job.DomainRDAP != nil {
		reportCopy := cloneDomainRegistrationReport(*job.DomainRDAP)
		snapshot.DomainRDAP = &reportCopy
	}
	if job.DomainNetwork != nil {
		reportCopy := cloneDomainInfrastructureReport(*job.DomainNetwork)
		snapshot.DomainNetwork = &reportCopy
	}
	if job.DomainHistory != nil {
		reportCopy := cloneDomainHistoryReport(*job.DomainHistory)
		snapshot.DomainHistory = &reportCopy
	}
	if job.Documents != nil {
		reportCopy := cloneDocumentMetadataReport(*job.Documents)
		snapshot.Documents = &reportCopy
	}
	if job.GitHub != nil {
		reportCopy := cloneGitHubReport(*job.GitHub)
		snapshot.GitHub = &reportCopy
	}
	if job.Packages != nil {
		reportCopy := clonePackageReport(*job.Packages)
		snapshot.Packages = &reportCopy
	}
	if job.StackOverflow != nil {
		reportCopy := cloneStackOverflowReport(*job.StackOverflow)
		snapshot.StackOverflow = &reportCopy
	}
	return &snapshot, true
}

func cloneFindings(input []models.Finding) []models.Finding {
	output := make([]models.Finding, len(input))
	for index, finding := range input {
		output[index] = finding
		output[index].Sources = append([]string(nil), finding.Sources...)
		output[index].Passports = append([]models.EvidencePassport(nil), finding.Passports...)
		output[index].Correlations = make([]models.FindingCorrelation, len(finding.Correlations))
		for correlationIndex, correlation := range finding.Correlations {
			output[index].Correlations[correlationIndex] = correlation
			output[index].Correlations[correlationIndex].RelatedValues = append([]string(nil), correlation.RelatedValues...)
		}
	}
	return output
}

func cloneEvidence(input []models.Evidence) []models.Evidence {
	output := make([]models.Evidence, len(input))
	for index, evidence := range input {
		output[index] = evidence
		if evidence.Passport != nil {
			passport := *evidence.Passport
			output[index].Passport = &passport
		}
	}
	return output
}

func (o *Orchestrator) DeleteJob(id string) bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	if _, exists := o.jobs[id]; !exists {
		return false
	}
	if cancel := o.cancels[id]; cancel != nil {
		cancel()
		delete(o.cancels, id)
	}
	delete(o.jobs, id)
	delete(o.activeTargets, id)
	return true
}

func (o *Orchestrator) runQueuedJob(jobID string) {
	o.jobSlots <- struct{}{}
	defer func() { <-o.jobSlots }()

	o.runJob(jobID)
}

func (o *Orchestrator) runJob(jobID string) {
	job, ok := o.GetJob(jobID)
	if !ok {
		return
	}

	o.setStatus(jobID, models.StatusRunning)

	ctx, cancel := context.WithTimeout(context.Background(), o.jobTimeout)
	if !o.registerJobCancel(jobID, cancel) {
		cancel()
		return
	}
	defer cancel()
	defer o.unregisterJobCancel(jobID)
	defer o.forgetActiveTarget(jobID)

	target := o.activeTarget(jobID, models.Target{Type: job.TargetType, Value: job.Target, Person: job.Person})
	results := o.collectAll(ctx, target, jobID)
	results = append(results, o.collectPivots(ctx, target, results, jobID)...)
	o.forgetActiveTarget(jobID)

	findings := normalize(results)
	findings = deduplicate(findings)
	findings = correlate(findings)
	findings = attachFindingPassports(findings, results)

	o.mu.Lock()
	if storedJob, exists := o.jobs[jobID]; exists {
		storedJob.Raw = results
		storedJob.Findings = findings
		storedJob.Evidence = attachEvidencePassports(storedJob.Evidence)
		storedJob.Coverage = buildSourceCoverage(results)
		storedJob.BreachReport = extractBreachReport(results)
		storedJob.EmailAnalysis = extractEmailAnalysis(results)
		storedJob.CPFReport = extractCPFReport(results)
		storedJob.CNPJReport = extractCNPJReport(results)
		storedJob.DomainDNS = extractDomainDNSReport(results)
		storedJob.DomainWeb = extractDomainWebReport(results)
		storedJob.DomainRDAP = extractDomainRegistrationReport(results)
		storedJob.DomainNetwork = extractDomainInfrastructureReport(results)
		storedJob.DomainHistory = extractDomainHistoryReport(results)
		storedJob.Documents = extractDocumentMetadataReport(results)
		storedJob.GitHub = extractGitHubReport(results)
		storedJob.Packages = extractPackageReport(results)
		storedJob.StackOverflow = extractStackOverflowReport(results)
		storedJob.Timeline = buildTimeline(storedJob)
		if target.Type == models.TargetPerson && target.Person != nil {
			storedJob.Candidates = ResolvePeople(*target.Person, storedJob.Evidence)
			if storedJob.Mode == models.ModeGuided {
				storedJob.Guided = buildGuidedInvestigation(storedJob.Candidates, nil)
			}
		}
		storedJob.Status = models.StatusDone
		if ctx.Err() != nil {
			storedJob.Status = models.StatusFailed
			storedJob.Error = "tempo máximo da investigação excedido"
		}
		storedJob.UpdatedAt = time.Now()
	}
	o.mu.Unlock()
}

func (o *Orchestrator) activeTarget(jobID string, fallback models.Target) models.Target {
	o.mu.RLock()
	defer o.mu.RUnlock()
	if target, ok := o.activeTargets[jobID]; ok {
		return target
	}
	return fallback
}

func (o *Orchestrator) forgetActiveTarget(jobID string) {
	o.mu.Lock()
	defer o.mu.Unlock()
	delete(o.activeTargets, jobID)
}

func (o *Orchestrator) registerJobCancel(jobID string, cancel context.CancelFunc) bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	if _, exists := o.jobs[jobID]; !exists {
		return false
	}
	o.cancels[jobID] = cancel
	return true
}

func (o *Orchestrator) unregisterJobCancel(jobID string) {
	o.mu.Lock()
	defer o.mu.Unlock()
	delete(o.cancels, jobID)
}

// collectDerived executa apenas um nível de pivô. Collectors progressivos são
// tratados como uma única unidade para o fan-out derivado não alterar nem
// reiniciar os contadores da investigação principal.
func (o *Orchestrator) collectDerived(ctx context.Context, target models.Target, jobID string) []models.ModuleResult {
	active := make([]Collector, 0, len(o.collectors))
	for _, collector := range o.collectors {
		if collector.Supports(target.Type) && isAllowedPivotCollector(target.Type, collector.Name()) {
			active = append(active, collector)
		}
	}
	o.addProgressTotal(jobID, len(active))
	results := make([]models.ModuleResult, len(active))
	var wg sync.WaitGroup
	for index, collector := range active {
		wg.Add(1)
		go func(index int, collector Collector) {
			startedAt := time.Now()
			defer wg.Done()
			defer func() {
				if recovered := recover(); recovered != nil {
					results[index] = models.ModuleResult{
						Source: collector.Name(), FetchedAt: time.Now(), Error: "collector interrompido",
					}
				}
				latency := time.Since(startedAt)
				results[index].DurationMS = latency.Milliseconds()
				o.observeModuleResult(results[index], latency)
			}()
			results[index] = collector.Collect(ctx, target)
		}(index, collector)
	}
	wg.Wait()
	for _, result := range results {
		o.recordCollectorProgress(jobID, result)
	}
	return results
}

func isAllowedPivotCollector(targetType models.TargetType, name string) bool {
	switch targetType {
	case models.TargetDomain:
		return name == "crtsh" || name == "certspotter"
	case models.TargetUsername:
		return name == "username_recon"
	default:
		return false
	}
}

func buildEmailPivotTargets(analysis models.EmailAnalysis) []models.Target {
	if !analysis.ReceivesEmail && analysis.MXStatus != "found" && analysis.MXStatus != "address_fallback" {
		return nil
	}
	switch analysis.SuggestedPivot {
	case "domain":
		if analysis.Domain != "" {
			return []models.Target{{Type: models.TargetDomain, Value: analysis.Domain}}
		}
	case "username":
		if analysis.UsernameCandidate != "" {
			return []models.Target{{Type: models.TargetUsername, Value: analysis.UsernameCandidate}}
		}
	}
	return nil
}

func (o *Orchestrator) cleanupExpiredLocked(now time.Time) {
	cutoff := now.Add(-o.jobTTL)
	for id, job := range o.jobs {
		if (job.Status == models.StatusDone || job.Status == models.StatusFailed) && job.UpdatedAt.Before(cutoff) {
			delete(o.jobs, id)
			delete(o.activeTargets, id)
		}
	}
}

// collectAll dispara todos os coletores concorrentemente e junta os
// resultados. Um coletor lento ou com erro não trava os outros.
func (o *Orchestrator) collectAll(ctx context.Context, target models.Target, jobID string) []models.ModuleResult {
	var wg sync.WaitGroup
	active := make([]Collector, 0, len(o.collectors))
	for _, collector := range o.collectors {
		if collector.Supports(target.Type) {
			active = append(active, collector)
		}
	}
	type collectorOutcome struct {
		result         models.ModuleResult
		latency        time.Duration
		healthObserved bool
	}
	resultsCh := make(chan collectorOutcome, len(active))
	if target.Type != models.TargetUsername && target.Type != models.TargetIdentifier {
		o.setProgressTotal(jobID, len(active))
	}

	for _, c := range active {
		wg.Add(1)
		go func(c Collector) {
			startedAt := time.Now()
			defer wg.Done()
			defer func() {
				if r := recover(); r != nil {
					log.Printf("collector %s panicked: %v", c.Name(), r)
					resultsCh <- collectorOutcome{result: models.ModuleResult{
						Source: c.Name(), FetchedAt: time.Now(), Error: "collector interrompido",
					}, latency: time.Since(startedAt)}
				}
			}()
			if progressive, ok := c.(progressiveUsernameCollector); ok {
				result := progressive.CollectWithProgress(ctx, target, func(profile models.UsernameProfile, total int) {
					o.recordUsernameProgress(jobID, c.Name(), profile, total)
					o.observeUsernameProfile(profile, time.Since(startedAt))
				})
				resultsCh <- collectorOutcome{result: result, latency: time.Since(startedAt), healthObserved: true}
				return
			}
			resultsCh <- collectorOutcome{result: c.Collect(ctx, target), latency: time.Since(startedAt)}
		}(c)
	}

	wg.Wait()
	close(resultsCh)

	var results []models.ModuleResult
	for outcome := range resultsCh {
		r := outcome.result
		r.DurationMS = outcome.latency.Milliseconds()
		if !outcome.healthObserved {
			o.observeModuleResult(r, outcome.latency)
		}
		results = append(results, r)
		if target.Type == models.TargetPerson {
			o.recordPersonResult(jobID, r)
		} else if target.Type != models.TargetUsername && target.Type != models.TargetIdentifier {
			o.recordCollectorProgress(jobID, r)
		}
	}
	return results
}

func (o *Orchestrator) setProgressTotal(jobID string, total int) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if job, ok := o.jobs[jobID]; ok {
		job.Progress.Total = total
		job.UpdatedAt = time.Now()
	}
}

func (o *Orchestrator) addProgressTotal(jobID string, additional int) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if job, ok := o.jobs[jobID]; ok {
		job.Progress.Total += additional
		job.UpdatedAt = time.Now()
	}
}

func (o *Orchestrator) recordCollectorProgress(jobID string, result models.ModuleResult) {
	o.mu.Lock()
	defer o.mu.Unlock()
	job, ok := o.jobs[jobID]
	if !ok {
		return
	}
	job.Progress.Checked++
	if result.Error != "" {
		job.Progress.Errors++
	}
	job.UpdatedAt = time.Now()
}

func (o *Orchestrator) recordPersonResult(jobID string, result models.ModuleResult) {
	o.mu.Lock()
	defer o.mu.Unlock()
	job, ok := o.jobs[jobID]
	if !ok {
		return
	}
	job.Raw = append(job.Raw, result)
	job.Progress.Checked++
	if result.Error != "" {
		job.Progress.Errors++
	} else if evidence, ok := result.Data.([]models.Evidence); ok {
		job.Evidence = deduplicateEvidence(append(job.Evidence, evidence...))
		job.Progress.Found = len(job.Evidence)
		if job.Person != nil {
			job.Candidates = ResolvePeople(*job.Person, job.Evidence)
			if job.Mode == models.ModeGuided {
				job.Guided = buildGuidedInvestigation(job.Candidates, nil)
			}
		}
		if len(evidence) == 0 {
			job.Progress.NotFound++
		}
	}
	job.UpdatedAt = time.Now()
}

func (o *Orchestrator) recordUsernameProgress(jobID, source string, profile models.UsernameProfile, total int) {
	o.mu.Lock()
	defer o.mu.Unlock()

	job, ok := o.jobs[jobID]
	if !ok {
		return
	}
	job.Progress.Total = total
	job.Progress.Checked++
	switch profile.Status {
	case "found":
		job.Progress.Found++
	case "not_found":
		job.Progress.NotFound++
	case "unconfirmed":
		job.Progress.Unconfirmed++
	case "blocked":
		job.Progress.Blocked++
	default:
		job.Progress.Errors++
	}

	partial := normalize([]models.ModuleResult{{
		Source: source, Data: []models.UsernameProfile{profile}, FetchedAt: time.Now(),
	}})
	if len(partial) > 0 {
		job.Findings = deduplicate(append(job.Findings, partial...))
	}
	job.UpdatedAt = time.Now()
}

func (o *Orchestrator) setStatus(jobID string, status models.JobStatus) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if job, ok := o.jobs[jobID]; ok {
		job.Status = status
		job.UpdatedAt = time.Now()
	}
}

// --- Pipeline de pós-processamento (esqueleto, refinar depois) ---

func normalize(results []models.ModuleResult) []models.Finding {
	var findings []models.Finding

	for _, r := range results {
		if r.Error != "" {
			continue
		}

		switch data := r.Data.(type) {
		case []models.UsernameProfile:
			for _, profile := range data {
				if profile.Status != "found" {
					continue
				}
				findings = append(findings, models.Finding{
					Type:       "profile_url",
					Value:      profile.URL,
					Sources:    []string{r.Source + ":" + strings.ToLower(profile.Platform)},
					Confidence: 0.85,
					FetchedAt:  r.FetchedAt,
				})
			}

		case []string:
			for _, v := range data {
				findings = append(findings, models.Finding{
					Type:       "subdomain",
					Value:      normalizeHost(v),
					Sources:    []string{r.Source},
					Confidence: 1.0,
					FetchedAt:  r.FetchedAt,
				})
			}

		case models.DomainDNSReport:
			if data.Resolved && data.Domain != "" {
				findings = append(findings, models.Finding{
					Type: "domain", Value: data.Domain, Sources: []string{r.Source},
					Confidence: 0.65, FetchedAt: r.FetchedAt,
				})
			}
			if data.CNAME != "" {
				findings = append(findings, models.Finding{
					Type: "cname", Value: data.CNAME, Sources: []string{r.Source},
					Confidence: 0.6, FetchedAt: r.FetchedAt,
				})
			}
			for _, address := range append(append([]string(nil), data.IPv4...), data.IPv6...) {
				findings = append(findings, models.Finding{
					Type: "ip_address", Value: address, Sources: []string{r.Source},
					Confidence: 0.7, State: models.EvidenceObserved, FetchedAt: r.FetchedAt,
				})
			}
			for _, record := range data.MX {
				findings = append(findings, models.Finding{
					Type: "mail_server", Value: record.Host, Sources: []string{r.Source},
					Confidence: 0.65, State: models.EvidenceObserved, FetchedAt: r.FetchedAt,
				})
			}
			for _, host := range data.NameServers {
				findings = append(findings, models.Finding{
					Type: "name_server", Value: host, Sources: []string{r.Source},
					Confidence: 0.65, State: models.EvidenceObserved, FetchedAt: r.FetchedAt,
				})
			}

		case models.DomainWebReport:
			if data.Reachable && data.FinalURL != "" {
				findings = append(findings, models.Finding{
					Type: "website_url", Value: data.FinalURL, Sources: []string{r.Source},
					Confidence: 0.85, State: models.EvidenceObserved, FetchedAt: r.FetchedAt,
				})
			}

		case models.DomainInfrastructureReport:
			for _, address := range data.Addresses {
				if address.Prefix == "" {
					continue
				}
				findings = append(findings, models.Finding{
					Type: "network_prefix", Value: address.Prefix, Sources: []string{r.Source},
					Confidence: 0.8, State: models.EvidenceObserved, FetchedAt: r.FetchedAt,
				})
			}
			for _, asn := range data.ASNs {
				findings = append(findings, models.Finding{
					Type: "asn", Value: fmt.Sprintf("AS%d", asn.Number), Sources: []string{r.Source},
					Confidence: 0.8, State: models.EvidenceObserved, FetchedAt: r.FetchedAt,
				})
			}

		case models.DomainRegistrationReport:
			// Dados cadastrais técnicos ficam no dossiê; contatos do RDAP não
			// são transformados em achados nem pivôs.
			continue

		case models.DomainHistoryReport:
			// O histórico permanece em seção própria. URLs arquivadas não são
			// tratadas como endpoints atuais nem geram fan-out automático.
			continue

		case models.GitHubIntelligenceReport:
			if data.Found && data.ProfileURL != "" {
				findings = append(findings, models.Finding{
					Type: "profile_url", Value: data.ProfileURL, Sources: []string{r.Source},
					Confidence: 1, State: models.EvidenceObserved, FetchedAt: r.FetchedAt,
				})
			}

		case models.PackageIntelligenceReport:
			for _, pkg := range data.Packages {
				findings = append(findings, models.Finding{
					Type: "package", Value: pkg.Registry + ":" + pkg.Name, Sources: []string{r.Source},
					Confidence: 0.9, State: models.EvidenceObserved, FetchedAt: r.FetchedAt,
				})
			}

		case models.StackOverflowReport:
			for _, profile := range data.Profiles {
				findings = append(findings, models.Finding{
					Type: "profile_url", Value: profile.ProfileURL, Sources: []string{r.Source},
					Confidence: profile.Confidence, State: models.EvidenceObserved, FetchedAt: r.FetchedAt,
				})
			}

		case models.EmailBreachReport:
			// Exposição fica em uma seção própria do relatório e nunca entra no
			// score de identidade ou reputação.
			continue

		case models.EmailAnalysis:
			findings = append(findings, models.Finding{
				Type: "email_domain", Value: data.Domain, Sources: []string{r.Source},
				Confidence: 1, FetchedAt: r.FetchedAt,
			})
			if data.UsernameCandidate != "" {
				findings = append(findings, models.Finding{
					Type: "username_candidate", Value: data.UsernameCandidate, Sources: []string{r.Source},
					Confidence: 0.25, FetchedAt: r.FetchedAt,
				})
			}

		case []models.EmailProfile:
			for _, profile := range data {
				emailAccountScore := profile.EmailAccountScore
				if emailAccountScore == 0 {
					emailAccountScore = profile.Confidence
				}
				accountPersonScore := profile.AccountPersonScore
				if profile.ProfileURL != "" {
					findings = append(findings, models.Finding{
						Type: "profile_url", Value: profile.ProfileURL, Sources: []string{r.Source},
						Confidence: emailAccountScore, FetchedAt: r.FetchedAt,
					})
				}
				if profile.DisplayName != "" {
					findings = append(findings, models.Finding{
						Type: "public_name", Value: profile.DisplayName, Sources: []string{r.Source},
						Confidence: accountPersonScore, FetchedAt: r.FetchedAt,
					})
				}
				for _, account := range profile.Accounts {
					findings = append(findings, models.Finding{
						Type: "profile_url", Value: account.URL, Sources: []string{r.Source + ":" + account.Service},
						Confidence: emailAccountScore, FetchedAt: r.FetchedAt,
					})
				}
			}

		case models.CNPJReport:
			if data.Status != models.CNPJStatusFound {
				continue
			}
			if data.LegalName != "" {
				findings = append(findings, models.Finding{
					Type: "legal_name", Value: data.LegalName, Sources: []string{r.Source},
					Confidence: 1, FetchedAt: r.FetchedAt,
				})
			}
			if data.TradeName != "" {
				findings = append(findings, models.Finding{
					Type: "trade_name", Value: data.TradeName, Sources: []string{r.Source},
					Confidence: 1, FetchedAt: r.FetchedAt,
				})
			}

		case models.CPFReport:
			// O resultado local de CPF possui seção própria e não produz pivôs.
			continue

		default:
			// Fallback: fontes que ainda não têm parsing dedicado (ex:
			// HTML bruto vindo do serviço Python) entram como "raw" até você
			// escrever a regra de normalização específica pra elas.
			if r.URL != "" {
				findings = append(findings, models.Finding{
					Type:       "raw",
					Value:      r.URL,
					Sources:    []string{r.Source},
					Confidence: 0.5,
					FetchedAt:  r.FetchedAt,
				})
			}
		}
	}

	return findings
}

func extractBreachReport(results []models.ModuleResult) *models.EmailBreachReport {
	for _, result := range results {
		if report, ok := result.Data.(models.EmailBreachReport); ok {
			copy := report
			copy.Breaches = append([]models.EmailBreach(nil), report.Breaches...)
			return &copy
		}
	}
	return nil
}

func extractEmailAnalysis(results []models.ModuleResult) *models.EmailAnalysis {
	for _, result := range results {
		if analysis, ok := result.Data.(models.EmailAnalysis); ok {
			copy := analysis
			copy.MXHosts = append([]string(nil), analysis.MXHosts...)
			copy.FallbackAddresses = append([]string(nil), analysis.FallbackAddresses...)
			return &copy
		}
	}
	return nil
}

func extractCPFReport(results []models.ModuleResult) *models.CPFReport {
	for _, result := range results {
		if report, ok := result.Data.(models.CPFReport); ok {
			copy := report
			return &copy
		}
	}
	return nil
}

func extractCNPJReport(results []models.ModuleResult) *models.CNPJReport {
	for _, result := range results {
		if report, ok := result.Data.(models.CNPJReport); ok {
			copy := report
			copy.SecondaryActivities = append([]models.CNPJActivity(nil), report.SecondaryActivities...)
			copy.Provenance = cloneFieldProvenance(report.Provenance)
			return &copy
		}
	}
	return nil
}

func extractDomainDNSReport(results []models.ModuleResult) *models.DomainDNSReport {
	for _, result := range results {
		if report, ok := result.Data.(models.DomainDNSReport); ok {
			copy := cloneDomainDNSReport(report)
			return &copy
		}
	}
	return nil
}

func extractDomainWebReport(results []models.ModuleResult) *models.DomainWebReport {
	for _, result := range results {
		if report, ok := result.Data.(models.DomainWebReport); ok {
			copy := cloneDomainWebReport(report)
			return &copy
		}
	}
	return nil
}

func extractDomainRegistrationReport(results []models.ModuleResult) *models.DomainRegistrationReport {
	for _, result := range results {
		if report, ok := result.Data.(models.DomainRegistrationReport); ok {
			copy := cloneDomainRegistrationReport(report)
			return &copy
		}
	}
	return nil
}

func extractDomainInfrastructureReport(results []models.ModuleResult) *models.DomainInfrastructureReport {
	for _, result := range results {
		if report, ok := result.Data.(models.DomainInfrastructureReport); ok {
			copy := cloneDomainInfrastructureReport(report)
			return &copy
		}
	}
	return nil
}

func extractDomainHistoryReport(results []models.ModuleResult) *models.DomainHistoryReport {
	for _, result := range results {
		if report, ok := result.Data.(models.DomainHistoryReport); ok {
			copy := cloneDomainHistoryReport(report)
			return &copy
		}
	}
	return nil
}

func extractDocumentMetadataReport(results []models.ModuleResult) *models.DocumentMetadataReport {
	for _, result := range results {
		if report, ok := result.Data.(models.DocumentMetadataReport); ok {
			copy := cloneDocumentMetadataReport(report)
			return &copy
		}
	}
	return nil
}

func extractGitHubReport(results []models.ModuleResult) *models.GitHubIntelligenceReport {
	for _, result := range results {
		if report, ok := result.Data.(models.GitHubIntelligenceReport); ok {
			copy := cloneGitHubReport(report)
			return &copy
		}
	}
	return nil
}

func extractPackageReport(results []models.ModuleResult) *models.PackageIntelligenceReport {
	for _, result := range results {
		if report, ok := result.Data.(models.PackageIntelligenceReport); ok {
			copy := clonePackageReport(report)
			return &copy
		}
	}
	return nil
}

func extractStackOverflowReport(results []models.ModuleResult) *models.StackOverflowReport {
	for _, result := range results {
		if report, ok := result.Data.(models.StackOverflowReport); ok {
			copy := cloneStackOverflowReport(report)
			return &copy
		}
	}
	return nil
}

func cloneDomainDNSReport(report models.DomainDNSReport) models.DomainDNSReport {
	report.IPv4 = append([]string(nil), report.IPv4...)
	report.IPv6 = append([]string(nil), report.IPv6...)
	report.MX = append([]models.DomainMXRecord(nil), report.MX...)
	report.NameServers = append([]string(nil), report.NameServers...)
	report.TXT = append([]string(nil), report.TXT...)
	report.CAA = append([]string(nil), report.CAA...)
	report.SPF = append([]string(nil), report.SPF...)
	report.DMARC = append([]string(nil), report.DMARC...)
	report.MTASTS = append([]string(nil), report.MTASTS...)
	report.TLSReporting = append([]string(nil), report.TLSReporting...)
	return report
}

func cloneDomainWebReport(report models.DomainWebReport) models.DomainWebReport {
	report.Redirects = append([]string(nil), report.Redirects...)
	report.TLS.DNSNames = append([]string(nil), report.TLS.DNSNames...)
	report.Headers = cloneStringMap(report.Headers)
	report.SecurityTXT.Values = append([]string(nil), report.SecurityTXT.Values...)
	report.RobotsTXT.Values = append([]string(nil), report.RobotsTXT.Values...)
	report.Sitemap.Values = append([]string(nil), report.Sitemap.Values...)
	return report
}

func cloneDomainRegistrationReport(report models.DomainRegistrationReport) models.DomainRegistrationReport {
	report.Statuses = append([]string(nil), report.Statuses...)
	report.NameServers = append([]string(nil), report.NameServers...)
	report.Events = append([]models.DomainRegistrationEvent(nil), report.Events...)
	return report
}

func cloneDomainInfrastructureReport(report models.DomainInfrastructureReport) models.DomainInfrastructureReport {
	report.Addresses = append([]models.DomainNetworkAddress(nil), report.Addresses...)
	for index := range report.Addresses {
		report.Addresses[index].ASNs = append([]uint32(nil), report.Addresses[index].ASNs...)
	}
	report.ASNs = append([]models.DomainASN(nil), report.ASNs...)
	report.ObservedErrors = append([]string(nil), report.ObservedErrors...)
	return report
}

func cloneDomainHistoryReport(report models.DomainHistoryReport) models.DomainHistoryReport {
	report.URLs = append([]models.DomainHistoricalURL(nil), report.URLs...)
	for index := range report.URLs {
		report.URLs[index].Sources = append([]string(nil), report.URLs[index].Sources...)
	}
	report.HistoricalHosts = append([]string(nil), report.HistoricalHosts...)
	report.ObservedErrors = append([]string(nil), report.ObservedErrors...)
	report.SourceCounts = cloneIntMap(report.SourceCounts)
	return report
}

func cloneDocumentMetadataReport(report models.DocumentMetadataReport) models.DocumentMetadataReport {
	report.Documents = append([]models.PublicDocument(nil), report.Documents...)
	for index := range report.Documents {
		report.Documents[index].Emails = append([]string(nil), report.Documents[index].Emails...)
		report.Documents[index].Domains = append([]string(nil), report.Documents[index].Domains...)
		report.Documents[index].Links = append([]string(nil), report.Documents[index].Links...)
	}
	report.ObservedErrors = append([]string(nil), report.ObservedErrors...)
	return report
}

func cloneGitHubReport(report models.GitHubIntelligenceReport) models.GitHubIntelligenceReport {
	report.Organizations = append([]models.GitHubOrganization(nil), report.Organizations...)
	report.Repositories = append([]models.GitHubRepository(nil), report.Repositories...)
	report.Keys = append([]models.GitHubPublicKey(nil), report.Keys...)
	report.CommitSignatures = append([]models.GitHubCommitSignature(nil), report.CommitSignatures...)
	report.ObservedErrors = append([]string(nil), report.ObservedErrors...)
	report.Languages = cloneIntMap(report.Languages)
	return report
}

func clonePackageReport(report models.PackageIntelligenceReport) models.PackageIntelligenceReport {
	report.Packages = append([]models.PublicPackage(nil), report.Packages...)
	for index := range report.Packages {
		report.Packages[index].Maintainers = append([]string(nil), report.Packages[index].Maintainers...)
	}
	report.Registries = append([]models.PackageRegistryStatus(nil), report.Registries...)
	report.ObservedErrors = append([]string(nil), report.ObservedErrors...)
	return report
}

func cloneStackOverflowReport(report models.StackOverflowReport) models.StackOverflowReport {
	report.Profiles = append([]models.StackOverflowProfile(nil), report.Profiles...)
	for index := range report.Profiles {
		report.Profiles[index].Tags = append([]string(nil), report.Profiles[index].Tags...)
	}
	return report
}

func cloneIntMap(input map[string]int) map[string]int {
	if input == nil {
		return nil
	}
	copy := make(map[string]int, len(input))
	for key, value := range input {
		copy[key] = value
	}
	return copy
}

func cloneStringMap(input map[string]string) map[string]string {
	if input == nil {
		return nil
	}
	copy := make(map[string]string, len(input))
	for key, value := range input {
		copy[key] = value
	}
	return copy
}

func cloneFieldProvenance(input map[string]models.FieldProvenance) map[string]models.FieldProvenance {
	if input == nil {
		return nil
	}
	copy := make(map[string]models.FieldProvenance, len(input))
	for field, provenance := range input {
		copy[field] = provenance
	}
	return copy
}

func normalizeHost(host string) string {
	return strings.ToLower(strings.TrimSpace(host))
}

func deduplicate(findings []models.Finding) []models.Finding {
	seen := make(map[string]*models.Finding)
	var order []string

	for _, f := range findings {
		key := f.Type + ":" + canonicalFindingValue(f)
		if existing, ok := seen[key]; ok {
			existing.Sources = uniqueStrings(append(existing.Sources, f.Sources...))
			existing.Correlations = append(existing.Correlations, f.Correlations...)
			if f.Confidence > existing.Confidence {
				existing.Confidence = f.Confidence
			}
			continue
		}
		fCopy := f
		seen[key] = &fCopy
		order = append(order, key)
	}

	out := make([]models.Finding, 0, len(order))
	for _, key := range order {
		finding := *seen[key]
		finding.Sources = uniqueStrings(finding.Sources)
		finding.State = classifyFindingState(finding)
		out = append(out, finding)
	}
	return out
}

func canonicalFindingValue(finding models.Finding) string {
	switch finding.Type {
	case "profile_url", "raw":
		if canonical := canonicalEvidenceURL(finding.Value); canonical != "" {
			return canonical
		}
	case "subdomain", "email_domain", "domain", "cname":
		return strings.TrimSuffix(normalizeHost(finding.Value), ".")
	case "username", "username_candidate":
		return normalizeUsername(finding.Value)
	case "public_name", "legal_name", "trade_name":
		return normalizeText(finding.Value)
	}
	return strings.ToLower(strings.TrimSpace(finding.Value))
}

func classifyFindingState(finding models.Finding) models.EvidenceState {
	if finding.Type == "username_candidate" {
		return models.EvidenceDerived
	}
	if finding.Type == "domain" {
		return models.EvidenceObserved
	}
	if finding.Type == "cname" {
		return models.EvidenceDerived
	}
	if len(finding.Sources) > 1 {
		return models.EvidenceCorroborated
	}
	switch finding.Type {
	case "email_domain", "legal_name", "trade_name":
		return models.EvidenceVerified
	case "profile_url":
		if finding.Confidence >= 0.9 {
			return models.EvidenceVerified
		}
	}
	return models.EvidenceObserved
}

func correlate(findings []models.Finding) []models.Finding {
	usernameCandidates := make(map[string][]int)
	profileGroups := make(map[string][]int)
	for index := range findings {
		switch findings[index].Type {
		case "username_candidate", "username":
			key := normalizeUsername(findings[index].Value)
			if key != "" {
				usernameCandidates[key] = append(usernameCandidates[key], index)
			}
		case "profile_url":
			if username := profileUsername(findings[index].Value); username != "" {
				profileGroups[username] = append(profileGroups[username], index)
			}
		}
	}

	for username, profileIndexes := range profileGroups {
		sourceSet := make(map[string]struct{})
		relatedValues := make([]string, 0, len(profileIndexes))
		for _, index := range profileIndexes {
			relatedValues = append(relatedValues, findings[index].Value)
			for _, source := range findings[index].Sources {
				sourceSet[strings.SplitN(source, ":", 2)[0]] = struct{}{}
			}
		}
		independentSources := len(sourceSet)
		_, derivedMatch := usernameCandidates[username]
		if independentSources < 2 && !derivedMatch {
			continue
		}
		delta := 0.0
		kind := "derived_username_match"
		if derivedMatch {
			delta += 0.05
		}
		if independentSources >= 2 {
			kind = "cross_platform_username"
			delta += minFloat(0.15, float64(independentSources-1)*0.075)
		}
		for _, index := range profileIndexes {
			finding := &findings[index]
			finding.Correlations = append(finding.Correlations, models.FindingCorrelation{
				Kind: kind, Signal: username, RelatedValues: append([]string(nil), relatedValues...),
				IndependentSources: independentSources, ConfidenceDelta: delta,
			})
			finding.Confidence = minFloat(0.99, finding.Confidence+delta)
			if independentSources >= 2 {
				finding.State = models.EvidenceCorroborated
			}
		}
		for _, index := range usernameCandidates[username] {
			findings[index].Correlations = append(findings[index].Correlations, models.FindingCorrelation{
				Kind: kind, Signal: username, RelatedValues: append([]string(nil), relatedValues...),
				IndependentSources: independentSources, ConfidenceDelta: 0,
			})
		}
	}
	return findings
}

func profileUsername(rawURL string) string {
	parsed, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || parsed.Hostname() == "" {
		return ""
	}
	parts := strings.FieldsFunc(parsed.EscapedPath(), func(char rune) bool { return char == '/' })
	if len(parts) == 0 {
		return ""
	}
	candidate, err := url.PathUnescape(parts[len(parts)-1])
	if err != nil {
		return ""
	}
	candidate = normalizeUsername(candidate)
	reserved := map[string]bool{"user": true, "users": true, "profile": true, "profiles": true, "people": true, "account": true}
	if len(candidate) < 2 || reserved[candidate] {
		return ""
	}
	return candidate
}

func normalizeUsername(value string) string {
	value = accentReplacer.Replace(strings.ToLower(strings.TrimSpace(strings.TrimPrefix(value, "@"))))
	return strings.Map(func(char rune) rune {
		if (char >= 'a' && char <= 'z') || (char >= '0' && char <= '9') || strings.ContainsRune("._-", char) {
			return char
		}
		return -1
	}, value)
}

// Garante em tempo de compilação que o client do scraper serve como
// referência de como um Collector real chamaria o serviço Python.
var _ = scraper.ModeFast
