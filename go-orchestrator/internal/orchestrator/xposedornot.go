package orchestrator

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/mail"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/ovrride404/osint-orchestrator/internal/models"
)

const (
	defaultXposedOrNotBaseURL = "https://api.xposedornot.com"
	maxXposedOrNotResponse    = 24 << 20
)

// XposedOrNotCollector consulta somente metadados públicos de exposição. A
// API gratuita recebe o endereço completo; por isso o collector deve ser
// usado apenas para emails próprios ou expressamente autorizados.
type XposedOrNotCollector struct {
	baseURL string
	client  *http.Client

	catalogueMu        sync.Mutex
	catalogue          map[string]xposedOrNotBreach
	catalogueExpiresAt time.Time
}

func NewXposedOrNotCollector() *XposedOrNotCollector {
	return &XposedOrNotCollector{
		baseURL: defaultXposedOrNotBaseURL,
		client:  &http.Client{Timeout: 25 * time.Second},
	}
}

func (c *XposedOrNotCollector) Name() string { return "xposedornot" }

func (c *XposedOrNotCollector) Supports(targetType models.TargetType) bool {
	return targetType == models.TargetEmail
}

func (c *XposedOrNotCollector) Collect(ctx context.Context, target models.Target) models.ModuleResult {
	result := models.ModuleResult{Source: c.Name(), FetchedAt: time.Now()}
	report := models.EmailBreachReport{
		Status:    models.BreachStatusError,
		Source:    c.Name(),
		CheckedAt: time.Now(),
	}

	address, err := canonicalEmail(target.Value)
	if err != nil {
		report.Message = "O endereço de email é inválido."
		result.Data = report
		result.Error = report.Message
		return result
	}

	var lookup xposedOrNotLookup
	status, err := c.getJSON(ctx, "/v1/check-email/"+url.PathEscape(address), &lookup)
	if err != nil {
		if status == http.StatusNotFound {
			report.Status = models.BreachStatusNotFound
			report.Message = "Nenhuma exposição foi localizada na fonte consultada."
			result.Data = report
			return result
		}
		if status == http.StatusTooManyRequests {
			report.Message = "O limite gratuito da fonte foi atingido. Tente novamente mais tarde."
		} else {
			report.Message = "Não foi possível consultar a fonte de vazamentos."
		}
		result.Data = report
		result.Error = err.Error()
		return result
	}

	names := flattenBreachNames(lookup.Breaches)
	if len(names) == 0 {
		report.Status = models.BreachStatusNotFound
		report.Message = "Nenhuma exposição foi localizada na fonte consultada."
		result.Data = report
		return result
	}

	// O catálogo não contém emails e é mantido em cache para evitar gastar a
	// cota gratuita e baixar a lista completa a cada investigação.
	catalogue, _ := c.getCatalogue(ctx)
	for _, name := range names {
		breach := models.EmailBreach{Name: name, Title: name}
		if metadata, found := catalogue[strings.ToLower(name)]; found {
			breach.Domain = metadata.Domain
			breach.BreachDate = dateOnly(metadata.BreachedDate)
			breach.AddedDate = dateOnly(metadata.AddedDate)
			breach.DataClasses = append([]string(nil), metadata.ExposedData...)
			breach.PasswordsExposed = containsPasswordClass(metadata.ExposedData)
			breach.Verified = metadata.Verified
			breach.Sensitive = metadata.Sensitive
		}
		report.Breaches = append(report.Breaches, breach)
	}

	sort.SliceStable(report.Breaches, func(i, j int) bool {
		return report.Breaches[i].BreachDate < report.Breaches[j].BreachDate
	})
	report.Count = len(report.Breaches)
	report.Status = models.BreachStatusFound
	report.Message = "Exposições conhecidas encontradas; isso não indica má reputação do titular."
	for _, breach := range report.Breaches {
		if breach.BreachDate == "" {
			continue
		}
		if report.FirstBreachDate == "" || breach.BreachDate < report.FirstBreachDate {
			report.FirstBreachDate = breach.BreachDate
		}
		if report.LastBreachDate == "" || breach.BreachDate > report.LastBreachDate {
			report.LastBreachDate = breach.BreachDate
		}
	}
	result.Data = report
	return result
}

func canonicalEmail(value string) (string, error) {
	trimmed := strings.TrimSpace(value)
	address, err := mail.ParseAddress(trimmed)
	if err != nil || address.Address != trimmed {
		return "", fmt.Errorf("invalid email")
	}
	return strings.ToLower(address.Address), nil
}

func (c *XposedOrNotCollector) getCatalogue(ctx context.Context) (map[string]xposedOrNotBreach, error) {
	c.catalogueMu.Lock()
	defer c.catalogueMu.Unlock()
	if time.Now().Before(c.catalogueExpiresAt) && c.catalogue != nil {
		return c.catalogue, nil
	}

	var response xposedOrNotCatalogue
	_, err := c.getJSON(ctx, "/v1/breaches", &response)
	if err != nil {
		return nil, err
	}
	byName := make(map[string]xposedOrNotBreach, len(response.ExposedBreaches))
	for _, breach := range response.ExposedBreaches {
		byName[strings.ToLower(breach.BreachID)] = breach
	}
	c.catalogue = byName
	c.catalogueExpiresAt = time.Now().Add(6 * time.Hour)
	return c.catalogue, nil
}

func (c *XposedOrNotCollector) getJSON(ctx context.Context, path string, destination any) (int, error) {
	requestURL, err := url.JoinPath(c.baseURL, path)
	if err != nil {
		return 0, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, requestURL, nil)
	if err != nil {
		return 0, err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "Heisenberg-Data/1.0")
	resp, err := c.client.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return resp.StatusCode, fmt.Errorf("xposedornot returned status %d", resp.StatusCode)
	}
	limited := io.LimitReader(resp.Body, maxXposedOrNotResponse)
	return resp.StatusCode, json.NewDecoder(limited).Decode(destination)
}

func flattenBreachNames(groups [][]string) []string {
	seen := make(map[string]struct{})
	var names []string
	for _, group := range groups {
		for _, name := range group {
			name = strings.TrimSpace(name)
			key := strings.ToLower(name)
			if key == "" {
				continue
			}
			if _, exists := seen[key]; exists {
				continue
			}
			seen[key] = struct{}{}
			names = append(names, name)
		}
	}
	return names
}

func containsPasswordClass(classes []string) bool {
	for _, class := range classes {
		if strings.Contains(strings.ToLower(class), "password") {
			return true
		}
	}
	return false
}

func dateOnly(value string) string {
	if len(value) >= 10 {
		return value[:10]
	}
	return value
}

type xposedOrNotLookup struct {
	Breaches [][]string `json:"breaches"`
	Status   string     `json:"status"`
}

type xposedOrNotCatalogue struct {
	ExposedBreaches []xposedOrNotBreach `json:"exposedBreaches"`
}

type xposedOrNotBreach struct {
	BreachID     string   `json:"breachID"`
	BreachedDate string   `json:"breachedDate"`
	AddedDate    string   `json:"addedDate"`
	Domain       string   `json:"domain"`
	ExposedData  []string `json:"exposedData"`
	Sensitive    bool     `json:"sensitive"`
	Verified     bool     `json:"verified"`
}
