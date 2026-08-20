package orchestrator

import (
	"context"
	"fmt"
	"time"

	"github.com/ovrride/osint-orchestrator/internal/models"
	"github.com/ovrride/osint-orchestrator/internal/scraper"
)

// ScraplingCollector busca dados de uma fonte via microserviço Python.
// Cada instância representa UMA fonte (ex: um perfil público, uma página
// de busca) -- pra cada nova fonte que você adicionar, cria outra instância
// dessa struct com a URL/seletor certos, em vez de crescer esse arquivo.
type ScraplingCollector struct {
	SourceName  string
	BuildURL    func(target string) string
	Mode        scraper.FetchMode
	CSSSelector string
	client      *scraper.Client
}

func NewScraplingCollector(
	name string,
	client *scraper.Client,
	buildURL func(target string) string,
	mode scraper.FetchMode,
	cssSelector string,
) *ScraplingCollector {
	return &ScraplingCollector{
		SourceName:  name,
		BuildURL:    buildURL,
		Mode:        mode,
		CSSSelector: cssSelector,
		client:      client,
	}
}

func (s *ScraplingCollector) Name() string {
	return s.SourceName
}

func (s *ScraplingCollector) Collect(ctx context.Context, target string) models.ModuleResult {
	url := s.BuildURL(target)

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