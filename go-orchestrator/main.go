package main

import (
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"os"
	"time"

	"github.com/ovrride/osint-orchestrator/internal/middleware"
	"github.com/ovrride/osint-orchestrator/internal/orchestrator"
	"github.com/ovrride/osint-orchestrator/internal/scraper"
)

func main() {
	scraperBaseURL := getEnv("SCRAPER_SERVICE_URL", "http://localhost:8000")
	scraperClient := scraper.NewClient(scraperBaseURL)

	// Fontes ativas. crt.sh e certspotter são duas fontes independentes
	// de certificate transparency -- rodam em paralelo, então se uma cair
	// (o crt.sh é conhecido por instabilidade), a outra ainda traz dados.
	crtSh := orchestrator.NewCrtShCollector()
	certspotter := orchestrator.NewCertspotterCollector()

	// scraperClient ainda não tem collector plugado -- fica pronto pra
	// quando você adicionar a próxima fonte que precisa do Scrapling.
	_ = scraperClient

	orch := orchestrator.New(crtSh, certspotter)

	mux := http.NewServeMux()
	mux.HandleFunc("POST /investigate", handleInvestigate(orch))
	mux.HandleFunc("GET /investigate/{id}/status", handleStatus(orch))
	mux.HandleFunc("GET /investigate/{id}/report", handleReport(orch))
	mux.HandleFunc("GET /health", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(`{"status":"ok"}`))
	})

	addr := getEnv("LISTEN_ADDR", ":8080")

	// Proteções antes de expor publicamente: API key (opcional, ativa se
	// API_KEY estiver setada) e rate limit por IP (sempre ativo).
	apiKey := getEnv("API_KEY", "")
	rateLimit := NewRateLimiterFromEnv()

	if apiKey == "" {
		log.Println("AVISO: API_KEY não configurada -- endpoints ficam sem autenticação. Defina API_KEY antes de expor isso publicamente.")
	}

	protected := middleware.APIKeyAuth(apiKey, rateLimit.Middleware(mux))

	log.Printf("orquestrador OSINT rodando em %s (scraper service: %s)", addr, scraperBaseURL)
	log.Fatal(http.ListenAndServe(addr, withCORS(protected)))
}

// NewRateLimiterFromEnv lê RATE_LIMIT_REQUESTS e RATE_LIMIT_WINDOW_SECONDS
// do ambiente, com defaults razoáveis pra uso público (10 requisições por
// minuto por IP -- ajuste conforme o comportamento real do seu front).
func NewRateLimiterFromEnv() *middleware.RateLimiter {
	limit := 10
	if v := os.Getenv("RATE_LIMIT_REQUESTS"); v != "" {
		if parsed, err := parsePositiveInt(v); err == nil {
			limit = parsed
		}
	}

	windowSeconds := 60
	if v := os.Getenv("RATE_LIMIT_WINDOW_SECONDS"); v != "" {
		if parsed, err := parsePositiveInt(v); err == nil {
			windowSeconds = parsed
		}
	}

	return middleware.NewRateLimiter(limit, time.Duration(windowSeconds)*time.Second)
}

func parsePositiveInt(s string) (int, error) {
	var n int
	_, err := fmt.Sscanf(s, "%d", &n)
	if err != nil || n <= 0 {
		return 0, fmt.Errorf("valor inválido: %s", s)
	}
	return n, nil
}

// withCORS libera o front (origem diferente do orquestrador) a chamar a
// API. Em produção, troque "*" pela origem real do front em vez de
// liberar geral.
func withCORS(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", getEnv("CORS_ALLOW_ORIGIN", "*"))
		w.Header().Set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
		w.Header().Set("Access-Control-Allow-Headers", "Content-Type")

		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}

		next.ServeHTTP(w, r)
	})
}

func handleInvestigate(orch *orchestrator.Orchestrator) http.HandlerFunc {
	type request struct {
		Target string `json:"target"`
	}

	return func(w http.ResponseWriter, r *http.Request) {
		var req request
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Target == "" {
			http.Error(w, `{"error":"target é obrigatório"}`, http.StatusBadRequest)
			return
		}

		job := orch.StartJob(req.Target)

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
			"job_id":     job.ID,
			"status":     job.Status,
			"target":     job.Target,
			"updated_at": job.UpdatedAt,
		})
	}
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

func getEnv(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}