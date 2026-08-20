package main

import (
	"encoding/json"
	"log"
	"net/http"
	"os"

	"github.com/ovrride/osint-orchestrator/internal/orchestrator"
	"github.com/ovrride/osint-orchestrator/internal/scraper"
)

func main() {
	scraperBaseURL := getEnv("SCRAPER_SERVICE_URL", "http://localhost:8000")
	scraperClient := scraper.NewClient(scraperBaseURL)

	// Fontes ativas. crt.sh é API pública direta (sem Scrapling). Fontes
	// que precisam de scraping/anti-bot bypass entram via
	// orchestrator.NewScraplingCollector(...), usando scraperClient.
	crtSh := orchestrator.NewCrtShCollector()

	// scraperClient ainda não tem collector plugado -- fica pronto pra
	// quando você adicionar a próxima fonte que precisa do Scrapling.
	_ = scraperClient

	orch := orchestrator.New(crtSh)

	mux := http.NewServeMux()
	mux.HandleFunc("POST /investigate", handleInvestigate(orch))
	mux.HandleFunc("GET /investigate/{id}/status", handleStatus(orch))
	mux.HandleFunc("GET /investigate/{id}/report", handleReport(orch))
	mux.HandleFunc("GET /health", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(`{"status":"ok"}`))
	})

	addr := getEnv("LISTEN_ADDR", ":8080")
	log.Printf("orquestrador OSINT rodando em %s (scraper service: %s)", addr, scraperBaseURL)
	log.Fatal(http.ListenAndServe(addr, withCORS(mux)))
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