package orchestrator

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/ovrride404/osint-orchestrator/internal/models"
)

// SearXNGPersonCollector consulta uma instância própria do SearXNG. Assim a
// busca web não depende de uma chave comercial e o endereço do serviço fica
// sob controle da instalação.
type SearXNGPersonCollector struct {
	client  *http.Client
	baseURL string
	cache   personResultCache
	pacer   requestPacer
}

func NewSearXNGPersonCollector(baseURL string) *SearXNGPersonCollector {
	return &SearXNGPersonCollector{
		client:  &http.Client{Timeout: 20 * time.Second},
		baseURL: strings.TrimRight(strings.TrimSpace(baseURL), "/"),
		cache:   newPersonResultCache(),
		pacer:   requestPacer{interval: 800 * time.Millisecond},
	}
}

func (c *SearXNGPersonCollector) Name() string { return "searxng_people" }
func (c *SearXNGPersonCollector) Supports(targetType models.TargetType) bool {
	return targetType == models.TargetPerson && c.baseURL != ""
}

type searXNGResponse struct {
	Results []struct {
		URL     string `json:"url"`
		Title   string `json:"title"`
		Content string `json:"content"`
		Engine  string `json:"engine"`
	} `json:"results"`
}

func (c *SearXNGPersonCollector) Collect(ctx context.Context, target models.Target) models.ModuleResult {
	result := models.ModuleResult{Source: c.Name(), FetchedAt: time.Now()}
	if target.Person == nil || c.baseURL == "" {
		result.Data = []models.Evidence{}
		return result
	}
	cacheKey := personCacheKey(target)
	if cached, ok := c.cache.get(cacheKey); ok {
		cached.FetchedAt = time.Now()
		return cached
	}

	seen := make(map[string]bool)
	evidence := make([]models.Evidence, 0, 12)
	queries := buildPersonQueries(*target.Person)
	if len(queries) > 2 {
		queries = queries[:2]
	}
	for _, query := range queries {
		if err := c.pacer.wait(ctx); err != nil {
			result.Error = "busca SearXNG cancelada"
			break
		}
		endpoint, err := buildSearXNGURL(c.baseURL, query)
		if err != nil {
			result.Error = err.Error()
			break
		}
		result.URL = endpoint
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
		if err != nil {
			result.Error = "não foi possível preparar a busca SearXNG"
			break
		}
		req.Header.Set("Accept", "application/json")
		req.Header.Set("User-Agent", "Heisenberg-Data/1.0")
		resp, err := c.client.Do(req)
		if err != nil {
			result.Error = fmt.Sprintf("SearXNG indisponível: %v", err)
			break
		}
		var payload searXNGResponse
		decodeErr := json.NewDecoder(io.LimitReader(resp.Body, maxPersonResponseBytes)).Decode(&payload)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			result.Error = fmt.Sprintf("SearXNG retornou status %d", resp.StatusCode)
			break
		}
		if decodeErr != nil {
			result.Error = "SearXNG retornou uma resposta inválida"
			break
		}
		for _, item := range payload.Results {
			canonical := canonicalEvidenceURL(item.URL)
			if canonical == "" || seen[canonical] {
				continue
			}
			seen[canonical] = true
			signals := inferWebSignals(item.URL, *target.Person)
			addContextSignals(signals, item.Title+" "+item.Content, *target.Person)
			matchedName := item.Title
			if signalContains(target.Person.FullName, item.Title) {
				matchedName = target.Person.FullName
			}
			evidence = append(evidence, models.Evidence{
				Source: c.Name(), URL: item.URL, Title: item.Title, Snippet: item.Content,
				MatchedName: matchedName, Signals: signals, Reliability: 0.55, ObservedAt: time.Now(),
			})
			if len(evidence) >= 12 {
				break
			}
		}
		if len(evidence) >= 12 {
			break
		}
	}
	result.Data = evidence
	if len(evidence) > 0 {
		result.Error = ""
	}
	if result.Error == "" {
		c.cache.put(cacheKey, result)
	}
	return result
}

func buildSearXNGURL(baseURL, query string) (string, error) {
	parsed, err := url.Parse(baseURL + "/search")
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
		return "", fmt.Errorf("SEARXNG_URL inválida")
	}
	params := parsed.Query()
	params.Set("q", query)
	params.Set("format", "json")
	params.Set("language", "pt-BR")
	params.Set("safesearch", "1")
	params.Set("categories", "general")
	parsed.RawQuery = params.Encode()
	return parsed.String(), nil
}

// WikidataPersonCollector usa somente endpoints públicos da Wikimedia e
// confirma que o item encontrado é uma pessoa (instance of: human/Q5).
type WikidataPersonCollector struct {
	client *http.Client
	apiURL string
	cache  personResultCache
	pacer  requestPacer
}

func NewWikidataPersonCollector() *WikidataPersonCollector {
	return &WikidataPersonCollector{
		client: &http.Client{Timeout: 15 * time.Second},
		apiURL: "https://www.wikidata.org/w/api.php",
		cache:  newPersonResultCache(),
		pacer:  requestPacer{interval: 500 * time.Millisecond},
	}
}

func (c *WikidataPersonCollector) Name() string { return "wikidata_people" }
func (c *WikidataPersonCollector) Supports(targetType models.TargetType) bool {
	return targetType == models.TargetPerson
}

type wikidataSearchResponse struct {
	Search []struct {
		ID          string `json:"id"`
		Label       string `json:"label"`
		Description string `json:"description"`
		ConceptURI  string `json:"concepturi"`
	} `json:"search"`
}

type wikidataEntityResponse struct {
	Entities map[string]struct {
		Claims map[string][]wikidataClaim `json:"claims"`
	} `json:"entities"`
}

type wikidataClaim struct {
	MainSnak struct {
		DataValue struct {
			Value json.RawMessage `json:"value"`
		} `json:"datavalue"`
	} `json:"mainsnak"`
}

func (c *WikidataPersonCollector) Collect(ctx context.Context, target models.Target) models.ModuleResult {
	result := models.ModuleResult{Source: c.Name(), FetchedAt: time.Now()}
	if target.Person == nil {
		result.Data = []models.Evidence{}
		return result
	}
	cacheKey := personCacheKey(target)
	if cached, ok := c.cache.get(cacheKey); ok {
		cached.FetchedAt = time.Now()
		return cached
	}

	searchURL := c.wikidataURL(map[string]string{
		"action": "wbsearchentities", "search": target.Person.FullName, "language": "pt",
		"uselang": "pt", "type": "item", "limit": "8", "format": "json",
	})
	result.URL = searchURL
	var search wikidataSearchResponse
	if err := c.getJSON(ctx, searchURL, &search); err != nil {
		result.Error = err.Error()
		return result
	}
	if len(search.Search) == 0 {
		result.Data = []models.Evidence{}
		c.cache.put(cacheKey, result)
		return result
	}

	ids := make([]string, 0, len(search.Search))
	for _, item := range search.Search {
		if strings.HasPrefix(item.ID, "Q") {
			ids = append(ids, item.ID)
		}
	}
	entityURL := c.wikidataURL(map[string]string{
		"action": "wbgetentities", "ids": strings.Join(ids, "|"), "props": "claims", "format": "json",
	})
	var entities wikidataEntityResponse
	if err := c.getJSON(ctx, entityURL, &entities); err != nil {
		result.Error = err.Error()
		return result
	}

	evidence := make([]models.Evidence, 0, len(search.Search))
	for _, item := range search.Search {
		entity, ok := entities.Entities[item.ID]
		if !ok || !hasWikidataInstance(entity.Claims, "Q5") {
			continue
		}
		signals := make(map[string]string)
		addContextSignals(signals, item.Description, *target.Person)
		itemURL := item.ConceptURI
		if itemURL == "" {
			itemURL = "https://www.wikidata.org/wiki/" + url.PathEscape(item.ID)
		}
		evidence = append(evidence, models.Evidence{
			Source: c.Name(), URL: itemURL, Title: item.Label, Snippet: item.Description,
			MatchedName: item.Label, Signals: signals, Reliability: 0.85, ObservedAt: time.Now(),
		})
	}
	result.Data = evidence
	c.cache.put(cacheKey, result)
	return result
}

func (c *WikidataPersonCollector) wikidataURL(values map[string]string) string {
	parsed, _ := url.Parse(c.apiURL)
	params := parsed.Query()
	for key, value := range values {
		params.Set(key, value)
	}
	parsed.RawQuery = params.Encode()
	return parsed.String()
}

func (c *WikidataPersonCollector) getJSON(ctx context.Context, endpoint string, destination any) error {
	if err := c.pacer.wait(ctx); err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "Heisenberg-Data/1.0 (public OSINT research tool)")
	resp, err := c.client.Do(req)
	if err != nil {
		return fmt.Errorf("Wikidata indisponível: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusTooManyRequests {
		return fmt.Errorf("limite de requisições do Wikidata atingido")
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("Wikidata retornou status %d", resp.StatusCode)
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxPersonResponseBytes)).Decode(destination); err != nil {
		return fmt.Errorf("Wikidata retornou uma resposta inválida: %w", err)
	}
	return nil
}

func hasWikidataInstance(claims map[string][]wikidataClaim, wantedID string) bool {
	for _, claim := range claims["P31"] {
		var entityID struct {
			ID string `json:"id"`
		}
		if json.Unmarshal(claim.MainSnak.DataValue.Value, &entityID) == nil && entityID.ID == wantedID {
			return true
		}
	}
	return false
}

func addContextSignals(signals map[string]string, text string, person models.PersonTarget) {
	if signalContains(person.City, text) {
		signals["city"] = person.City
	}
	if signalContains(person.Organization, text) {
		signals["organization"] = person.Organization
	}
}
