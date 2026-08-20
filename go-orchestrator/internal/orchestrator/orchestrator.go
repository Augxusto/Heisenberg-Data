// Package orchestrator coordena os coletores (web search, scrapers, APIs
// públicas), agrega os resultados brutos e dispara normalização/dedup/
// correlação antes de fechar o relatório final do job.
package orchestrator

import (
	"context"
	"log"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/ovrride/osint-orchestrator/internal/models"
	"github.com/ovrride/osint-orchestrator/internal/scraper"
)

// Collector é a interface que qualquer fonte de dados implementa (scraper,
// API pública, web search). O orquestrador não sabe nem se importa como
// cada uma busca os dados -- só chama Collect e espera um ModuleResult.
type Collector interface {
	Name() string
	Collect(ctx context.Context, target string) models.ModuleResult
}

type Orchestrator struct {
	mu         sync.RWMutex
	jobs       map[string]*models.Job
	collectors []Collector
}

func New(collectors ...Collector) *Orchestrator {
	return &Orchestrator{
		jobs:       make(map[string]*models.Job),
		collectors: collectors,
	}
}

// StartJob cria o job, devolve o ID na hora, e roda os coletores em
// background -- o front consulta o progresso via GetJob.
func (o *Orchestrator) StartJob(target string) *models.Job {
	job := &models.Job{
		ID:        uuid.NewString(),
		Target:    target,
		Status:    models.StatusPending,
		CreatedAt: time.Now(),
		UpdatedAt: time.Now(),
	}

	o.mu.Lock()
	o.jobs[job.ID] = job
	o.mu.Unlock()

	go o.runJob(job.ID)

	return job
}

func (o *Orchestrator) GetJob(id string) (*models.Job, bool) {
	o.mu.RLock()
	defer o.mu.RUnlock()
	job, ok := o.jobs[id]
	return job, ok
}

func (o *Orchestrator) runJob(jobID string) {
	job, ok := o.GetJob(jobID)
	if !ok {
		return
	}

	o.setStatus(jobID, models.StatusRunning)

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	results := o.collectAll(ctx, job.Target)

	findings := normalize(results)
	findings = deduplicate(findings)
	findings = correlate(findings)

	o.mu.Lock()
	job.Raw = results
	job.Findings = findings
	job.Status = models.StatusDone
	job.UpdatedAt = time.Now()
	o.mu.Unlock()
}

// collectAll dispara todos os coletores concorrentemente e junta os
// resultados. Um coletor lento ou com erro não trava os outros.
func (o *Orchestrator) collectAll(ctx context.Context, target string) []models.ModuleResult {
	var wg sync.WaitGroup
	resultsCh := make(chan models.ModuleResult, len(o.collectors))

	for _, c := range o.collectors {
		wg.Add(1)
		go func(c Collector) {
			defer wg.Done()
			defer func() {
				if r := recover(); r != nil {
					log.Printf("collector %s panicked: %v", c.Name(), r)
				}
			}()
			resultsCh <- c.Collect(ctx, target)
		}(c)
	}

	wg.Wait()
	close(resultsCh)

	var results []models.ModuleResult
	for r := range resultsCh {
		results = append(results, r)
	}
	return results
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
		case []string:
			// Caso crt.sh e qualquer outro collector que devolva uma lista
			// de hosts/strings já discretas.
			for _, v := range data {
				findings = append(findings, models.Finding{
					Type:       "subdomain",
					Value:      normalizeHost(v),
					Sources:    []string{r.Source},
					Confidence: 1.0,
					FetchedAt:  r.FetchedAt,
				})
			}

		default:
			// Fallback: fontes que ainda não têm parsing dedicado (ex:
			// HTML bruto vindo do Scrapling) entram como "raw" até você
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

func normalizeHost(host string) string {
	return strings.ToLower(strings.TrimSpace(host))
}

func deduplicate(findings []models.Finding) []models.Finding {
	// TODO: chave de dedup por (type, value normalizado). Quando bater,
	// mesclar Sources em vez de descartar.
	seen := make(map[string]*models.Finding)
	var order []string

	for _, f := range findings {
		key := f.Type + ":" + f.Value
		if existing, ok := seen[key]; ok {
			existing.Sources = append(existing.Sources, f.Sources...)
			continue
		}
		fCopy := f
		seen[key] = &fCopy
		order = append(order, key)
	}

	out := make([]models.Finding, 0, len(order))
	for _, key := range order {
		out = append(out, *seen[key])
	}
	return out
}

func correlate(findings []models.Finding) []models.Finding {
	// TODO: aqui entra a identity resolution de verdade -- fuzzy matching
	// de nomes, cruzamento de username entre plataformas, confidence score
	// por combinação de sinais. Por enquanto é passthrough.
	return findings
}

// Garante em tempo de compilação que o client do scraper serve como
// referência de como um Collector real chamaria o serviço Python.
var _ = scraper.ModeFast