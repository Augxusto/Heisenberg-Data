package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/mail"
	"os"
	"strings"
	"time"
	"unicode"

	"github.com/ovrride404/osint-orchestrator/internal/middleware"
	"github.com/ovrride404/osint-orchestrator/internal/models"
	"github.com/ovrride404/osint-orchestrator/internal/orchestrator"
	"github.com/ovrride404/osint-orchestrator/internal/reports"
	"github.com/ovrride404/osint-orchestrator/internal/scraper"
)

func main() {
	scraperBaseURL := getEnv("SCRAPER_SERVICE_URL", "http://localhost:8000")
	scraperClient := scraper.NewClient(scraperBaseURL)

	// Fontes ativas. crt.sh e certspotter são duas fontes independentes
	// de certificate transparency -- rodam em paralelo, então se uma cair
	// (o crt.sh é conhecido por instabilidade), a outra ainda traz dados.
	// username_recon cobre o caso de input tipo "@handle".
	crtSh := orchestrator.NewCrtShCollector()
	certspotter := orchestrator.NewCertspotterCollector()
	dnsDomain := orchestrator.NewDNSDomainCollector()
	domainWeb := orchestrator.NewDomainWebCollector()
	domainRDAP := orchestrator.NewDomainRDAPCollector()
	domainNetwork := orchestrator.NewDomainNetworkCollector()
	domainHistory := orchestrator.NewDomainHistoryCollector()
	documentMetadata := orchestrator.NewDocumentMetadataCollector()
	usernameRecon := orchestrator.NewUsernameCollector(scraperClient)
	githubPeople := orchestrator.NewGitHubPersonCollector(getEnv("GITHUB_TOKEN", ""))
	githubIntelligence := orchestrator.NewGitHubIntelligenceCollector(getEnv("GITHUB_TOKEN", ""))
	packageIntelligence := orchestrator.NewPackageIntelligenceCollector()
	stackOverflow := orchestrator.NewStackOverflowCollector(getEnv("STACKEXCHANGE_KEY", ""))
	searxngPeople := orchestrator.NewSearXNGPersonCollector(getEnv("SEARXNG_URL", ""))
	wikidataPeople := orchestrator.NewWikidataPersonCollector()
	xposedOrNot := orchestrator.NewXposedOrNotCollector()
	emailAnalysis := orchestrator.NewEmailAnalysisCollector()
	gravatar := orchestrator.NewGravatarCollector(getEnv("GRAVATAR_API_KEY", ""))
	githubEmail := orchestrator.NewGitHubEmailCollector(getEnv("GITHUB_TOKEN", ""))
	openPGP := orchestrator.NewOpenPGPCollector()
	cpfValidation := orchestrator.NewCPFValidationCollector()
	brasilAPICNPJ := orchestrator.NewBrasilAPICNPJCollector()

	orchConfig := orchestrator.DefaultConfig()
	orchConfig.MaxConcurrentJobs = positiveIntEnv("JOB_MAX_CONCURRENT", orchConfig.MaxConcurrentJobs)
	orchConfig.JobTTL = time.Duration(positiveIntEnv("JOB_TTL_MINUTES", int(orchConfig.JobTTL/time.Minute))) * time.Minute
	orchConfig.JobTimeout = time.Duration(positiveIntEnv("JOB_TIMEOUT_SECONDS", int(orchConfig.JobTimeout/time.Second))) * time.Second
	orchConfig.MaxPivotDepth = positiveIntEnv("PIVOT_MAX_DEPTH", orchConfig.MaxPivotDepth)
	orchConfig.MaxPivotTargets = positiveIntEnv("PIVOT_MAX_TARGETS", orchConfig.MaxPivotTargets)
	orch := orchestrator.NewWithConfig(orchConfig, dnsDomain, domainWeb, domainRDAP, domainNetwork, domainHistory, documentMetadata, crtSh, certspotter, usernameRecon, githubIntelligence, packageIntelligence, stackOverflow, githubPeople, searxngPeople, wikidataPeople, xposedOrNot, emailAnalysis, gravatar, githubEmail, openPGP, cpfValidation, brasilAPICNPJ)
	apiKey := getEnv("API_KEY", "")
	if err := validateProductionConfig(apiKey); err != nil {
		log.Fatal(err)
	}
	rateLimit, err := NewRateLimiterFromEnv()
	if err != nil {
		log.Fatal(err)
	}

	mux := newMux(orch, rateLimit)

	addr := getEnv("LISTEN_ADDR", ":8080")

	// Proteções antes de expor publicamente: API key (opcional, ativa se
	// API_KEY estiver setada) e rate limit por IP para novos jobs.
	if apiKey == "" {
		log.Println("AVISO: API_KEY não configurada -- endpoints ficam sem autenticação. Defina API_KEY antes de expor isso publicamente.")
	}

	protected := middleware.APIKeyAuth(apiKey, mux)

	server := &http.Server{
		Addr:              addr,
		Handler:           withCORS(protected),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    1 << 20,
	}

	log.Printf("orquestrador OSINT rodando em %s (scraper service: %s)", addr, scraperBaseURL)
	log.Fatal(server.ListenAndServe())
}

func newMux(orch *orchestrator.Orchestrator, rateLimit *middleware.RateLimiter) *http.ServeMux {
	mux := http.NewServeMux()
	// Só criar uma investigação consome a cota. O polling de status e a
	// leitura do relatório não disparam scraping novo e não devem esgotá-la.
	mux.Handle("POST /investigate", rateLimit.Middleware(handleInvestigate(orch)))
	mux.HandleFunc("GET /investigate/{id}/status", handleStatus(orch))
	mux.HandleFunc("GET /investigate/{id}/report", handleReport(orch))
	mux.HandleFunc("POST /investigate/{id}/guided", handleGuidedInvestigation(orch))
	mux.HandleFunc("GET /investigate/{id}/export/json", handleJSONExport(orch))
	mux.HandleFunc("GET /investigate/{id}/export/pdf", handlePDFExport(orch))
	mux.HandleFunc("GET /investigate/{id}/export/csv", handleStructuredExport(orch, "text/csv; charset=utf-8", "csv", reports.RenderCSV))
	mux.HandleFunc("GET /investigate/{id}/export/relations", handleStructuredExport(orch, "text/csv; charset=utf-8", "relations.csv", reports.RenderRelationsCSV))
	mux.HandleFunc("GET /investigate/{id}/export/markdown", handleStructuredExport(orch, "text/markdown; charset=utf-8", "md", reports.RenderMarkdown))
	mux.HandleFunc("GET /investigate/{id}/export/stix", handleStructuredExport(orch, "application/stix+json; charset=utf-8", "stix.json", reports.RenderSTIX))
	mux.HandleFunc("GET /investigate/{id}/export/zip", handleStructuredExport(orch, "application/zip", "zip", reports.RenderArchive))
	mux.HandleFunc("DELETE /investigate/{id}", handleDeleteInvestigation(orch))
	mux.HandleFunc("GET /sources/status", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		json.NewEncoder(w).Encode(orch.SourceHealth())
	})
	mux.HandleFunc("GET /health", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(`{"status":"ok"}`))
	})
	return mux
}

// NewRateLimiterFromEnv lê RATE_LIMIT_REQUESTS e RATE_LIMIT_WINDOW_SECONDS
// do ambiente, com defaults de 10 novas investigações por minuto e por IP.
func NewRateLimiterFromEnv() (*middleware.RateLimiter, error) {
	limit := positiveIntEnv("RATE_LIMIT_REQUESTS", 10)
	windowSeconds := positiveIntEnv("RATE_LIMIT_WINDOW_SECONDS", 60)
	trustedProxies := strings.Split(os.Getenv("TRUSTED_PROXY_CIDRS"), ",")

	return middleware.NewRateLimiterWithTrustedProxies(limit, time.Duration(windowSeconds)*time.Second, trustedProxies)
}

func validateProductionConfig(apiKey string) error {
	if !strings.EqualFold(strings.TrimSpace(os.Getenv("APP_ENV")), "production") {
		return nil
	}
	if len(apiKey) < 16 || apiKey == "troque-por-sua-chave" {
		return fmt.Errorf("API_KEY deve ter pelo menos 16 caracteres em produção")
	}
	for _, origin := range strings.Split(os.Getenv("CORS_ALLOW_ORIGIN"), ",") {
		switch strings.TrimSpace(origin) {
		case "", "*", "null":
			return fmt.Errorf("CORS_ALLOW_ORIGIN deve listar origens explícitas em produção")
		}
	}
	return nil
}

func positiveIntEnv(name string, fallback int) int {
	if value := os.Getenv(name); value != "" {
		if parsed, err := parsePositiveInt(value); err == nil {
			return parsed
		}
	}
	return fallback
}

func parsePositiveInt(s string) (int, error) {
	var n int
	_, err := fmt.Sscanf(s, "%d", &n)
	if err != nil || n <= 0 {
		return 0, fmt.Errorf("valor inválido: %s", s)
	}
	return n, nil
}

// withCORS permite somente as origens configuradas. O valor aceita uma lista
// separada por vírgulas para cobrir localhost, 127.0.0.1 e arquivo local no
// desenvolvimento sem liberar a API para toda a internet.
func withCORS(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		origin := r.Header.Get("Origin")
		configured := strings.Split(getEnv("CORS_ALLOW_ORIGIN", "http://localhost:5500"), ",")
		for _, allowed := range configured {
			allowed = strings.TrimSpace(allowed)
			if allowed == "*" || (origin != "" && allowed == origin) {
				if allowed == "*" {
					w.Header().Set("Access-Control-Allow-Origin", "*")
				} else {
					w.Header().Set("Access-Control-Allow-Origin", origin)
					w.Header().Add("Vary", "Origin")
				}
				break
			}
		}
		w.Header().Set("Access-Control-Allow-Methods", "GET, POST, DELETE, OPTIONS")
		w.Header().Set("Access-Control-Allow-Headers", "Content-Type, X-API-Key")
		w.Header().Set("Access-Control-Expose-Headers", "Content-Disposition")

		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}

		next.ServeHTTP(w, r)
	})
}

func handleInvestigate(orch *orchestrator.Orchestrator) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		r.Body = http.MaxBytesReader(w, r.Body, 8<<10)
		decoder := json.NewDecoder(r.Body)
		decoder.DisallowUnknownFields()
		var req models.InvestigateRequest
		if err := decoder.Decode(&req); err != nil {
			http.Error(w, `{"error":"payload inválido"}`, http.StatusBadRequest)
			return
		}
		target, err := buildTarget(req)
		if err != nil {
			http.Error(w, `{"error":`+strconvQuote(err.Error())+`}`, http.StatusBadRequest)
			return
		}
		if target.Value == "" {
			http.Error(w, `{"error":"target é obrigatório"}`, http.StatusBadRequest)
			return
		}

		job := orch.StartJob(target)

		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusAccepted)
		json.NewEncoder(w).Encode(map[string]string{"job_id": job.ID})
	}
}

func handleStatus(orch *orchestrator.Orchestrator) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		job, ok := orch.GetJob(id)
		if !ok {
			http.Error(w, `{"error":"job não encontrado"}`, http.StatusNotFound)
			return
		}

		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{
			"job_id":         job.ID,
			"status":         job.Status,
			"target":         job.Target,
			"target_type":    job.TargetType,
			"mode":           job.Mode,
			"guided":         job.Guided,
			"progress":       job.Progress,
			"pivots":         job.Pivots,
			"findings":       job.Findings,
			"evidence":       job.Evidence,
			"candidates":     job.Candidates,
			"breach_report":  job.BreachReport,
			"email_analysis": job.EmailAnalysis,
			"cpf_report":     job.CPFReport,
			"cnpj_report":    job.CNPJReport,
			"domain_dns":     job.DomainDNS,
			"domain_web":     job.DomainWeb,
			"domain_rdap":    job.DomainRDAP,
			"domain_network": job.DomainNetwork,
			"domain_history": job.DomainHistory,
			"documents":      job.Documents,
			"raw":            job.Raw,
			"github":         job.GitHub,
			"packages":       job.Packages,
			"stack_overflow": job.StackOverflow,
			"timeline":       job.Timeline,
			"coverage":       job.Coverage,
			"updated_at":     job.UpdatedAt,
		})
	}
}

func handleGuidedInvestigation(orch *orchestrator.Orchestrator) http.HandlerFunc {
	type request struct {
		Filters map[string][]string      `json:"filters"`
		Mode    models.InvestigationMode `json:"mode,omitempty"`
	}
	return func(w http.ResponseWriter, r *http.Request) {
		r.Body = http.MaxBytesReader(w, r.Body, 8<<10)
		decoder := json.NewDecoder(r.Body)
		decoder.DisallowUnknownFields()
		var payload request
		if err := decoder.Decode(&payload); err != nil {
			http.Error(w, `{"error":"payload inválido"}`, http.StatusBadRequest)
			return
		}
		job, err := orch.UpdateGuidedInvestigation(r.PathValue("id"), payload.Mode, payload.Filters)
		if err != nil {
			status := http.StatusBadRequest
			if strings.Contains(err.Error(), "não encontrado") {
				status = http.StatusNotFound
			}
			http.Error(w, `{"error":`+strconvQuote(err.Error())+`}`, status)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{"mode": job.Mode, "guided": job.Guided})
	}
}

func buildTarget(req models.InvestigateRequest) (models.Target, error) {
	value := strings.TrimSpace(req.Target)
	if value == "" || len([]rune(value)) > 160 {
		return models.Target{}, fmt.Errorf("target deve ter entre 1 e 160 caracteres")
	}
	targetType := req.TargetType
	switch targetType {
	case "name":
		targetType = models.TargetPerson
	case "url":
		targetType = models.TargetDomain
	case "":
		targetType = inferTargetType(value)
	case models.TargetPerson, models.TargetDomain, models.TargetUsername, models.TargetIdentifier, models.TargetEmail, models.TargetCPF, models.TargetCNPJ, models.TargetUnknown:
	default:
		return models.Target{}, fmt.Errorf("target_type não suportado")
	}

	mode := req.Mode
	if mode == "" {
		mode = models.ModeDirect
	}
	if mode != models.ModeDirect && mode != models.ModeGuided {
		return models.Target{}, fmt.Errorf("modo de investigação não suportado")
	}
	if mode == models.ModeGuided && targetType != models.TargetPerson {
		return models.Target{}, fmt.Errorf("modo guiado disponível somente para busca por pessoa")
	}
	target := models.Target{Type: targetType, Value: value, Mode: mode}
	if targetType == models.TargetEmail {
		address, parseErr := mail.ParseAddress(value)
		if parseErr != nil || address.Address != value {
			return models.Target{}, fmt.Errorf("informe um endereço de email válido")
		}
	}
	if targetType == models.TargetCPF {
		if !req.CPFAuthorized {
			return models.Target{}, fmt.Errorf("confirme a autorização para validar o CPF")
		}
		normalized, normalizeErr := orchestrator.NormalizeCPF(value)
		if normalizeErr != nil {
			return models.Target{}, normalizeErr
		}
		target.Value = orchestrator.MaskCPF(normalized)
		target.SensitiveValue = normalized
	}
	if targetType == models.TargetCNPJ {
		normalized, normalizeErr := orchestrator.NormalizeCNPJ(value)
		if normalizeErr != nil {
			return models.Target{}, normalizeErr
		}
		target.Value = normalized
	}
	if targetType == models.TargetPerson {
		person := req.Context
		if person == nil {
			person = &models.PersonTarget{}
		}
		person.FullName = strings.TrimSpace(person.FullName)
		if person.FullName == "" {
			person.FullName = value
		}
		if err := validatePersonTarget(person); err != nil {
			return models.Target{}, err
		}
		target.Person = person
	}
	return target, nil
}

func inferTargetType(value string) models.TargetType {
	if _, err := orchestrator.NormalizeCNPJ(value); err == nil {
		return models.TargetCNPJ
	}
	if _, err := orchestrator.NormalizeCPF(value); err == nil {
		return models.TargetCPF
	}
	if address, err := mail.ParseAddress(value); err == nil && address.Address == value && strings.Contains(value, "@") {
		return models.TargetEmail
	}
	if strings.HasPrefix(value, "@") {
		return models.TargetUsername
	}
	if strings.Contains(value, " ") {
		return models.TargetPerson
	}
	if strings.Contains(value, ".") && !strings.Contains(value, "@") {
		return models.TargetDomain
	}
	return models.TargetIdentifier
}

func validatePersonTarget(person *models.PersonTarget) error {
	if len(strings.Fields(person.FullName)) < 2 || len([]rune(person.FullName)) > 120 {
		return fmt.Errorf("informe nome e sobrenome, com no máximo 120 caracteres")
	}
	for _, char := range person.FullName {
		if !unicode.IsLetter(char) && !strings.ContainsRune(" '-.", char) {
			return fmt.Errorf("o nome contém caracteres não permitidos")
		}
	}
	fields := []*string{&person.City, &person.State, &person.Country, &person.Organization}
	for _, field := range fields {
		*field = strings.TrimSpace(*field)
		if len([]rune(*field)) > 100 {
			return fmt.Errorf("campo de contexto excede 100 caracteres")
		}
	}
	if len(person.Usernames) > 5 || len(person.Domains) > 5 || len(person.KnownURLs) > 5 {
		return fmt.Errorf("use no máximo 5 dicas de cada tipo")
	}
	for _, hints := range [][]string{person.Usernames, person.Domains, person.KnownURLs} {
		for _, hint := range hints {
			if len([]rune(hint)) > 200 {
				return fmt.Errorf("cada dica deve ter no máximo 200 caracteres")
			}
		}
	}
	return nil
}

func strconvQuote(value string) string {
	encoded, _ := json.Marshal(value)
	return string(encoded)
}

func handleReport(orch *orchestrator.Orchestrator) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		job, ok := orch.GetJob(id)
		if !ok {
			http.Error(w, `{"error":"job não encontrado"}`, http.StatusNotFound)
			return
		}

		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(job)
	}
}

func handleJSONExport(orch *orchestrator.Orchestrator) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		job, ok := orch.GetJob(r.PathValue("id"))
		if !ok {
			http.Error(w, `{"error":"job não encontrado"}`, http.StatusNotFound)
			return
		}
		if job.Status == models.StatusPending || job.Status == models.StatusRunning {
			http.Error(w, `{"error":"a investigação ainda não foi finalizada"}`, http.StatusConflict)
			return
		}
		view, err := reports.ParseView(r.URL.Query().Get("view"))
		if err != nil {
			http.Error(w, `{"error":`+strconvQuote(err.Error())+`}`, http.StatusBadRequest)
			return
		}

		filename := fmt.Sprintf("heisenberg-%s-%s.json", job.ID, view)
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, filename))
		w.Header().Set("Cache-Control", "no-store")
		encoder := json.NewEncoder(w)
		encoder.SetIndent("", "  ")
		if err := encoder.Encode(reports.Build(job, view, time.Now())); err != nil {
			log.Printf("erro ao exportar relatório JSON %s: %v", job.ID, err)
		}
	}
}

func handlePDFExport(orch *orchestrator.Orchestrator) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		job, ok := orch.GetJob(r.PathValue("id"))
		if !ok {
			http.Error(w, `{"error":"job não encontrado"}`, http.StatusNotFound)
			return
		}
		if job.Status == models.StatusPending || job.Status == models.StatusRunning {
			http.Error(w, `{"error":"a investigação ainda não foi finalizada"}`, http.StatusConflict)
			return
		}
		view, err := reports.ParseView(r.URL.Query().Get("view"))
		if err != nil {
			http.Error(w, `{"error":`+strconvQuote(err.Error())+`}`, http.StatusBadRequest)
			return
		}

		var buffer bytes.Buffer
		if err := reports.RenderPDF(reports.Build(job, view, time.Now()), &buffer); err != nil {
			log.Printf("erro ao exportar relatório PDF %s: %v", job.ID, err)
			http.Error(w, `{"error":"não foi possível gerar o PDF"}`, http.StatusInternalServerError)
			return
		}
		filename := fmt.Sprintf("heisenberg-%s-%s.pdf", job.ID, view)
		w.Header().Set("Content-Type", "application/pdf")
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, filename))
		w.Header().Set("Cache-Control", "no-store")
		w.Write(buffer.Bytes())
	}
}

func handleStructuredExport(orch *orchestrator.Orchestrator, contentType, extension string, render func(reports.Document, io.Writer) error) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		job, ok := orch.GetJob(r.PathValue("id"))
		if !ok {
			http.Error(w, `{"error":"job não encontrado"}`, http.StatusNotFound)
			return
		}
		if job.Status == models.StatusPending || job.Status == models.StatusRunning {
			http.Error(w, `{"error":"a investigação ainda não foi finalizada"}`, http.StatusConflict)
			return
		}
		view := reports.ViewTechnical
		if requested := strings.TrimSpace(r.URL.Query().Get("view")); requested != "" {
			parsed, err := reports.ParseView(requested)
			if err != nil {
				http.Error(w, `{"error":`+strconvQuote(err.Error())+`}`, http.StatusBadRequest)
				return
			}
			view = parsed
		}
		var buffer bytes.Buffer
		if err := render(reports.Build(job, view, time.Now()), &buffer); err != nil {
			log.Printf("erro ao exportar %s para %s: %v", job.ID, extension, err)
			http.Error(w, `{"error":"não foi possível gerar a exportação"}`, http.StatusInternalServerError)
			return
		}
		filename := fmt.Sprintf("heisenberg-%s-%s.%s", job.ID, view, extension)
		w.Header().Set("Content-Type", contentType)
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, filename))
		w.Header().Set("Cache-Control", "no-store")
		w.Write(buffer.Bytes())
	}
}

func handleDeleteInvestigation(orch *orchestrator.Orchestrator) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !orch.DeleteJob(r.PathValue("id")) {
			http.Error(w, `{"error":"job não encontrado"}`, http.StatusNotFound)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusNoContent)
	}
}

func getEnv(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}
