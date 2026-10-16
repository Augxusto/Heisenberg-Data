package orchestrator

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"time"

	"github.com/ovrride404/osint-orchestrator/internal/models"
)

// CertspotterCollector consulta a API pública do SSLMate Certspotter --
// outra fonte de certificate transparency, independente do crt.sh. Serve
// como fallback: quando o crt.sh cai (o que acontece com frequência, é
// uma infra historicamente instável), essa fonte continua funcionando e o
// pipeline não fica sem dados de CT logs.
//
// API pública, sem necessidade de chave para uso básico (rate limit mais
// baixo que com chave, mas suficiente pra esse caso de uso).
type CertspotterCollector struct {
	httpClient *http.Client
}

func NewCertspotterCollector() *CertspotterCollector {
	return &CertspotterCollector{
		httpClient: &http.Client{Timeout: 30 * time.Second},
	}
}

func (c *CertspotterCollector) Name() string {
	return "certspotter"
}

func (c *CertspotterCollector) Supports(targetType models.TargetType) bool {
	return targetType == models.TargetDomain
}

type certspotterIssuance struct {
	DNSNames []string `json:"dns_names"`
}

func (c *CertspotterCollector) Collect(ctx context.Context, target models.Target) models.ModuleResult {
	result := models.ModuleResult{
		Source:    c.Name(),
		FetchedAt: time.Now(),
	}

	domain := extractDomain(target.Value)
	if domain == "" {
		result.Data = []string{}
		return result
	}

	url := fmt.Sprintf(
		"https://api.certspotter.com/v1/issuances?domain=%s&include_subdomains=true&expand=dns_names",
		domain,
	)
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

	if resp.StatusCode == http.StatusTooManyRequests {
		result.Error = "rate limit excedido (API pública sem chave); considere adicionar API key do Certspotter"
		return result
	}

	if resp.StatusCode != http.StatusOK {
		result.Error = fmt.Sprintf("certspotter retornou status %d", resp.StatusCode)
		return result
	}

	var issuances []certspotterIssuance
	if err := json.NewDecoder(resp.Body).Decode(&issuances); err != nil {
		result.Error = fmt.Sprintf("decode failed: %v", err)
		return result
	}

	seen := make(map[string]bool)
	var hosts []string
	for _, issuance := range issuances {
		for _, host := range issuance.DNSNames {
			h := normalizeHost(host)
			if h == "" || seen[h] {
				continue
			}
			seen[h] = true
			hosts = append(hosts, h)
		}
	}

	result.Data = hosts
	return result
}
