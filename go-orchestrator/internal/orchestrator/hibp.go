package orchestrator

import (
	"context"
	"crypto/sha1"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/mail"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/ovrride/osint-orchestrator/internal/models"
)

const defaultHIBPBaseURL = "https://haveibeenpwned.com/api/v3"

type HIBPCollector struct {
	apiKey    string
	userAgent string
	baseURL   string
	client    *http.Client
}

func NewHIBPCollector(apiKey, userAgent string) *HIBPCollector {
	if strings.TrimSpace(userAgent) == "" {
		userAgent = "Heisenberg-Data/1.0"
	}
	return &HIBPCollector{
		apiKey: strings.TrimSpace(apiKey), userAgent: userAgent,
		baseURL: defaultHIBPBaseURL,
		client:  &http.Client{Timeout: 20 * time.Second},
	}
}

func (c *HIBPCollector) Name() string { return "haveibeenpwned" }

func (c *HIBPCollector) Supports(targetType models.TargetType) bool {
	return targetType == models.TargetEmail
}

func (c *HIBPCollector) Collect(ctx context.Context, target models.Target) models.ModuleResult {
	result := models.ModuleResult{Source: c.Name(), FetchedAt: time.Now()}
	report := models.EmailBreachReport{
		Status: models.BreachStatusNotConfigured, Source: c.Name(), CheckedAt: time.Now(),
		Message: "Configure HIBP_API_KEY para consultar exposição conhecida.",
	}
	if c.apiKey == "" {
		result.Data = report
		return result
	}

	address, err := canonicalEmail(target.Value)
	if err != nil {
		report.Status = models.BreachStatusError
		report.Message = "O endereço de email é inválido."
		result.Data = report
		result.Error = report.Message
		return result
	}

	digest := sha1.Sum([]byte(address))
	hash := strings.ToUpper(hex.EncodeToString(digest[:]))
	prefix, expectedSuffix := hash[:6], hash[6:]

	var ranges []hibpRangeResult
	if err := c.getJSON(ctx, "/breachedaccount/range/"+prefix, true, &ranges); err != nil {
		report.Status = models.BreachStatusError
		report.Message = "Não foi possível consultar a fonte de vazamentos."
		result.Data = report
		result.Error = err.Error()
		return result
	}

	var breachNames []string
	for _, candidate := range ranges {
		if strings.EqualFold(candidate.HashSuffix, expectedSuffix) {
			breachNames = append(breachNames, candidate.Websites...)
			break
		}
	}
	if len(breachNames) == 0 {
		report.Status = models.BreachStatusNotFound
		report.Message = "Nenhuma exposição foi localizada na fonte consultada."
		result.Data = report
		return result
	}

	var catalogue []hibpBreach
	if err := c.getJSON(ctx, "/breaches", false, &catalogue); err != nil {
		// Os nomes encontrados continuam sendo úteis mesmo se o catálogo de
		// metadados estiver temporariamente indisponível.
		catalogue = nil
	}
	byName := make(map[string]hibpBreach, len(catalogue))
	for _, breach := range catalogue {
		byName[strings.ToLower(breach.Name)] = breach
	}

	seen := make(map[string]struct{})
	for _, name := range breachNames {
		key := strings.ToLower(strings.TrimSpace(name))
		if key == "" {
			continue
		}
		if _, exists := seen[key]; exists {
			continue
		}
		seen[key] = struct{}{}
		metadata, found := byName[key]
		breach := models.EmailBreach{Name: name}
		if found {
			breach.Title = metadata.Title
			breach.Domain = metadata.Domain
			breach.BreachDate = metadata.BreachDate
			breach.AddedDate = metadata.AddedDate
			breach.DataClasses = append([]string(nil), metadata.DataClasses...)
			breach.PasswordsExposed = containsPasswordClass(metadata.DataClasses)
			breach.Verified = metadata.IsVerified
			breach.Sensitive = metadata.IsSensitive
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

func (c *HIBPCollector) getJSON(ctx context.Context, path string, authenticated bool, destination any) error {
	requestURL, err := url.JoinPath(c.baseURL, path)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, requestURL, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", c.userAgent)
	req.Header.Set("Accept", "application/json")
	if authenticated {
		req.Header.Set("hibp-api-key", c.apiKey)
	}
	resp, err := c.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("hibp returned status %d", resp.StatusCode)
	}
	return json.NewDecoder(resp.Body).Decode(destination)
}

func containsPasswordClass(classes []string) bool {
	for _, class := range classes {
		if strings.Contains(strings.ToLower(class), "password") {
			return true
		}
	}
	return false
}

type hibpRangeResult struct {
	HashSuffix string   `json:"hashSuffix"`
	Websites   []string `json:"websites"`
}

type hibpBreach struct {
	Name        string   `json:"Name"`
	Title       string   `json:"Title"`
	Domain      string   `json:"Domain"`
	BreachDate  string   `json:"BreachDate"`
	AddedDate   string   `json:"AddedDate"`
	DataClasses []string `json:"DataClasses"`
	IsVerified  bool     `json:"IsVerified"`
	IsSensitive bool     `json:"IsSensitive"`
}
