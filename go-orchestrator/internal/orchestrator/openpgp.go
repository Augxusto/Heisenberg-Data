package orchestrator

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/mail"
	"net/url"
	"strings"
	"time"

	"github.com/ovrride404/osint-orchestrator/internal/models"
)

const defaultOpenPGPBaseURL = "https://keys.openpgp.org"

type OpenPGPCollector struct {
	baseURL string
	client  *http.Client
}

func NewOpenPGPCollector() *OpenPGPCollector {
	return &OpenPGPCollector{
		baseURL: defaultOpenPGPBaseURL,
		client:  &http.Client{Timeout: 15 * time.Second},
	}
}

func (c *OpenPGPCollector) Name() string { return "openpgp" }

func (c *OpenPGPCollector) Supports(targetType models.TargetType) bool {
	return targetType == models.TargetEmail
}

func (c *OpenPGPCollector) Collect(ctx context.Context, target models.Target) models.ModuleResult {
	result := models.ModuleResult{Source: c.Name(), FetchedAt: time.Now()}
	address, err := canonicalEmail(target.Value)
	if err != nil {
		result.Error = "email inválido"
		return result
	}
	endpoint, err := url.Parse(strings.TrimRight(c.baseURL, "/") + "/pks/lookup")
	if err != nil {
		result.Error = "endpoint OpenPGP inválido"
		return result
	}
	query := endpoint.Query()
	query.Set("op", "index")
	query.Set("options", "mr")
	query.Set("search", address)
	endpoint.RawQuery = query.Encode()
	result.URL = "https://keys.openpgp.org/search?q=" + url.QueryEscape(address)

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint.String(), nil)
	if err != nil {
		result.Error = err.Error()
		return result
	}
	req.Header.Set("Accept", "text/plain")
	req.Header.Set("User-Agent", "Heisenberg-Data/1.0")
	resp, err := c.client.Do(req)
	if err != nil {
		result.Error = "keys.openpgp.org indisponível"
		return result
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		result.Data = []models.EmailProfile{}
		return result
	}
	if resp.StatusCode == http.StatusTooManyRequests {
		result.Error = "limite de consultas do keys.openpgp.org atingido"
		return result
	}
	if resp.StatusCode != http.StatusOK {
		result.Error = fmt.Sprintf("keys.openpgp.org retornou status %d", resp.StatusCode)
		return result
	}

	profiles, err := parseHKPIndex(io.LimitReader(resp.Body, 1<<20), address, result.URL)
	if err != nil {
		result.Error = "resposta OpenPGP inválida"
		return result
	}
	result.Data = profiles
	return result
}

func parseHKPIndex(reader io.Reader, address, profileURL string) ([]models.EmailProfile, error) {
	scanner := bufio.NewScanner(reader)
	scanner.Buffer(make([]byte, 4096), 1<<20)
	identifier := ""
	seen := make(map[string]struct{})
	profiles := make([]models.EmailProfile, 0, 1)
	for scanner.Scan() {
		fields := strings.Split(scanner.Text(), ":")
		if len(fields) < 2 {
			continue
		}
		switch fields[0] {
		case "pub":
			identifier = strings.ToUpper(strings.TrimSpace(fields[1]))
		case "fpr":
			identifier = strings.ToUpper(strings.TrimSpace(fields[1]))
		case "uid":
			decoded, err := url.QueryUnescape(fields[1])
			if err != nil {
				continue
			}
			identity, err := mail.ParseAddress(decoded)
			if err != nil || !strings.EqualFold(identity.Address, address) {
				continue
			}
			key := strings.ToLower(identity.Address) + ":" + identifier
			if _, exists := seen[key]; exists {
				continue
			}
			seen[key] = struct{}{}
			profiles = append(profiles, models.EmailProfile{
				Source: "openpgp", Kind: "openpgp", DisplayName: strings.TrimSpace(identity.Name),
				Identifier: identifier, ProfileURL: profileURL, EmailAccountScore: 0.95,
				AccountPersonScore: openPGPPersonScore(identity.Name), Confidence: 0.95,
			})
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	return profiles, nil
}

func openPGPPersonScore(name string) float64 {
	if strings.TrimSpace(name) == "" {
		return 0.3
	}
	return 0.7
}
