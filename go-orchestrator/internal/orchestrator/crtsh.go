package orchestrator

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/ovrride404/osint-orchestrator/internal/models"
)

// CrtShCollector consulta o crt.sh (certificate transparency logs) pra
// enumerar subdomínios/hosts associados a um domínio. É API pública, sem
// autenticação, sem precisar do serviço Python -- por isso implementa Collector
// direto em Go em vez de passar pelo serviço Python.
type CrtShCollector struct {
	httpClient *http.Client
}

func NewCrtShCollector() *CrtShCollector {
	return &CrtShCollector{
		// crt.sh é notoriamente lento/instável -- timeout curto causa
		// falso negativo com frequência. 45s dá margem sem travar o job
		// inteiro (o orchestrator tem timeout geral de 2 minutos).
		httpClient: &http.Client{Timeout: 45 * time.Second},
	}
}

func (c *CrtShCollector) Name() string {
	return "crtsh"
}

func (c *CrtShCollector) Supports(targetType models.TargetType) bool {
	return targetType == models.TargetDomain
}

// crtShEntry é o formato de cada item retornado pelo crt.sh?output=json.
type crtShEntry struct {
	NameValue string `json:"name_value"`
	IssuerCA  string `json:"issuer_name"`
}

func (c *CrtShCollector) Collect(ctx context.Context, target models.Target) models.ModuleResult {
	result := models.ModuleResult{
		Source:    c.Name(),
		FetchedAt: time.Now(),
	}

	// crt.sh só faz sentido pra domínio/URL -- se o target não parecer um
	// domínio, essa fonte não se aplica e volta vazio sem contar como erro.
	domain := extractDomain(target.Value)
	if domain == "" {
		result.Data = []string{}
		return result
	}

	url := fmt.Sprintf("https://crt.sh/?q=%%25.%s&output=json", domain)
	result.URL = url

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		result.Error = fmt.Sprintf("build request: %v", err)
		return result
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		result.Error = fmt.Sprintf("request failed: %v", err)
		return result
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		result.Error = fmt.Sprintf("crt.sh retornou status %d", resp.StatusCode)
		return result
	}

	var entries []crtShEntry
	if err := json.NewDecoder(resp.Body).Decode(&entries); err != nil {
		result.Error = fmt.Sprintf("decode failed: %v", err)
		return result
	}

	// crt.sh retorna várias entradas duplicadas (uma por certificado emitido)
	// e name_value às vezes vem multi-linha com vários SANs no mesmo campo.
	// Dedup aqui já economiza trabalho pro estágio de deduplicate() depois.
	seen := make(map[string]bool)
	var hosts []string
	for _, e := range entries {
		for _, line := range strings.Split(e.NameValue, "\n") {
			host := strings.ToLower(strings.TrimSpace(line))
			if host == "" || seen[host] {
				continue
			}
			seen[host] = true
			hosts = append(hosts, host)
		}
	}

	result.Data = hosts
	return result
}

// extractDomain tenta extrair um domínio "limpo" do target (que pode vir
// como URL completa, domínio nu, ou não ser um domínio de jeito nenhum).
func extractDomain(target string) string {
	t := strings.TrimSpace(target)
	t = strings.TrimPrefix(t, "https://")
	t = strings.TrimPrefix(t, "http://")
	t = strings.TrimPrefix(t, "www.")

	// corta path/query se vier junto (ex: "exemplo.com/algo")
	if idx := strings.IndexAny(t, "/?#"); idx != -1 {
		t = t[:idx]
	}

	// heurística simples: precisa ter pelo menos um ponto e nenhum espaço/@
	if !strings.Contains(t, ".") || strings.ContainsAny(t, " @") {
		return ""
	}

	return t
}
