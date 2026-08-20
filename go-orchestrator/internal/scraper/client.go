// Package scraper é o client Go que fala com o microserviço Python
// (Scrapling). O resto do orquestrador nunca chama HTTP diretamente pro
// serviço de scraping -- sempre passa por aqui, então se um dia trocar
// Scrapling por outra coisa (ou reescrever em Go), só esse arquivo muda.
package scraper

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"time"
)

type FetchMode string

const (
	ModeFast     FetchMode = "fast"
	ModeStealthy FetchMode = "stealthy"
	ModeDynamic  FetchMode = "dynamic"
)

type Client struct {
	baseURL    string
	httpClient *http.Client
}

func NewClient(baseURL string) *Client {
	return &Client{
		baseURL: baseURL,
		httpClient: &http.Client{
			Timeout: 60 * time.Second,
		},
	}
}

type ScrapeRequest struct {
	URL            string    `json:"url"`
	Mode           FetchMode `json:"mode"`
	CSSSelector    string    `json:"css_selector,omitempty"`
	TimeoutSeconds int       `json:"timeout_seconds,omitempty"`
}

type ScrapeResponse struct {
	URL             string    `json:"url"`
	Status          int       `json:"status"`
	Mode            FetchMode `json:"mode"`
	HTML            string    `json:"html,omitempty"`
	MatchedElements []string  `json:"matched_elements,omitempty"`
	Error           string    `json:"error,omitempty"`
}

// Scrape chama o microserviço Python e devolve o resultado já desserializado.
func (c *Client) Scrape(ctx context.Context, req ScrapeRequest) (*ScrapeResponse, error) {
	body, err := json.Marshal(req)
	if err != nil {
		return nil, fmt.Errorf("marshal request: %w", err)
	}

	httpReq, err := http.NewRequestWithContext(
		ctx, http.MethodPost, c.baseURL+"/scrape", bytes.NewReader(body),
	)
	if err != nil {
		return nil, fmt.Errorf("build request: %w", err)
	}
	httpReq.Header.Set("Content-Type", "application/json")

	resp, err := c.httpClient.Do(httpReq)
	if err != nil {
		return nil, fmt.Errorf("call scraper service: %w", err)
	}
	defer resp.Body.Close()

	var out ScrapeResponse
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return nil, fmt.Errorf("decode response: %w", err)
	}

	if resp.StatusCode >= 400 {
		return &out, fmt.Errorf("scraper service returned %d: %s", resp.StatusCode, out.Error)
	}

	return &out, nil
}