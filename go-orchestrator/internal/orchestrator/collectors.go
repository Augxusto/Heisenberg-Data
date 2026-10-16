package orchestrator

import (
	"context"
	"fmt"
	"time"

	"github.com/ovrride404/osint-orchestrator/internal/models"
	"github.com/ovrride404/osint-orchestrator/internal/scraper"
)

// HTTPCollector busca dados de uma fonte via microserviço Python.
// Cada instância representa UMA fonte (ex: um perfil público, uma página
// de busca) -- pra cada nova fonte que você adicionar, cria outra instância
// dessa struct com a URL/seletor certos, em vez de crescer esse arquivo.
type HTTPCollector struct {
	SourceName  string
	BuildURL    func(target string) string
	Mode        scraper.FetchMode
	CSSSelector string
	client      *scraper.Client
}

func NewHTTPCollector(
	name string,
	client *scraper.Client,
	buildURL func(target string) string,
	mode scraper.FetchMode,
	cssSelector string,
) *HTTPCollector {
	return &HTTPCollector{
		SourceName:  name,
		BuildURL:    buildURL,
		Mode:        mode,
		CSSSelector: cssSelector,
		client:      client,
	}
}

func (s *HTTPCollector) Name() string {
	return s.SourceName
}

func (s *HTTPCollector) Supports(models.TargetType) bool { return true }

func (s *HTTPCollector) Collect(ctx context.Context, target models.Target) models.ModuleResult {
	url := s.BuildURL(target.Value)

	resp, err := s.client.Scrape(ctx, scraper.ScrapeRequest{
		URL:         url,
		Mode:        s.Mode,
		CSSSelector: s.CSSSelector,
	})

	result := models.ModuleResult{
		Source:    s.SourceName,
		URL:       url,
		FetchedAt: time.Now(),
	}

	if err != nil {
		result.Error = fmt.Sprintf("scrape failed: %v", err)
		return result
	}

	if resp.MatchedElements != nil {
		result.Data = resp.MatchedElements
	} else {
		result.Data = resp.HTML
	}

	return result
}
