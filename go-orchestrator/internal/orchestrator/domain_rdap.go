package orchestrator

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/ovrride404/osint-orchestrator/internal/models"
)

const ianaRDAPDNSBootstrap = "https://data.iana.org/rdap/dns.json"

type DomainRDAPCollector struct {
	client       *http.Client
	bootstrapURL string
	mu           sync.Mutex
	services     map[string][]string
	expiresAt    time.Time
}

func NewDomainRDAPCollector() *DomainRDAPCollector {
	return &DomainRDAPCollector{
		client: newSafePublicHTTPClient(12 * time.Second), bootstrapURL: ianaRDAPDNSBootstrap,
	}
}

func (c *DomainRDAPCollector) Name() string { return "domain_rdap" }

func (c *DomainRDAPCollector) Supports(targetType models.TargetType) bool {
	return targetType == models.TargetDomain
}

func (c *DomainRDAPCollector) Collect(ctx context.Context, target models.Target) models.ModuleResult {
	checkedAt := time.Now()
	result := models.ModuleResult{Source: c.Name(), FetchedAt: checkedAt}
	domain := strings.TrimSuffix(normalizeHost(extractDomain(target.Value)), ".")
	if !allowedPublicDNSName(domain) {
		result.Error = "domínio não é elegível para consulta RDAP pública"
		return result
	}
	report := models.DomainRegistrationReport{Domain: domain, CheckedAt: checkedAt}
	baseURL, err := c.rdapBaseURL(ctx, domain)
	if err != nil {
		report.ObservedError = compactError(err)
		result.Data = report
		return result
	}
	labels := strings.Split(domain, ".")
	var payload rdapDomainResponse
	var queryURL string
	found := false
	for index := 0; index < len(labels)-1; index++ {
		candidate := strings.Join(labels[index:], ".")
		payload, queryURL, found, err = c.fetchDomain(ctx, baseURL, candidate)
		if err != nil || found {
			if found {
				report.RegisteredDomain = candidate
			}
			break
		}
	}
	report.SourceURL = queryURL
	if err != nil {
		report.ObservedError = compactError(err)
		result.Data = report
		return result
	}
	if !found {
		report.ObservedError = "registro RDAP não localizado"
		result.Data = report
		return result
	}
	report.Found = true
	report.Handle = payload.Handle
	report.Statuses = uniqueSorted(payload.Status)
	report.DelegationSigned = payload.SecureDNS.DelegationSigned
	for _, nameserver := range payload.NameServers {
		if host := strings.TrimSuffix(normalizeHost(nameserver.LDHName), "."); host != "" {
			report.NameServers = append(report.NameServers, host)
		}
	}
	report.NameServers = uniqueSorted(report.NameServers)
	for _, event := range payload.Events {
		date, parseErr := time.Parse(time.RFC3339, event.EventDate)
		if parseErr != nil {
			continue
		}
		report.Events = append(report.Events, models.DomainRegistrationEvent{Action: event.EventAction, Date: date})
	}
	if registrar := findRegistrar(payload.Entities); registrar != nil {
		report.RegistrarHandle = registrar.Handle
		report.Registrar = rdapEntityName(registrar.VCardArray)
	}
	result.URL = queryURL
	result.Data = report
	return result
}

func (c *DomainRDAPCollector) fetchDomain(ctx context.Context, baseURL, domain string) (rdapDomainResponse, string, bool, error) {
	queryURL := strings.TrimRight(baseURL, "/") + "/domain/" + url.PathEscape(domain)
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, queryURL, nil)
	if err != nil {
		return rdapDomainResponse{}, queryURL, false, err
	}
	request.Header.Set("Accept", "application/rdap+json, application/json")
	request.Header.Set("User-Agent", "Heisenberg-Data/1.0 public-domain-audit")
	response, err := c.client.Do(request)
	if err != nil {
		return rdapDomainResponse{}, queryURL, false, err
	}
	defer response.Body.Close()
	if response.StatusCode == http.StatusNotFound {
		return rdapDomainResponse{}, queryURL, false, nil
	}
	if response.StatusCode != http.StatusOK {
		return rdapDomainResponse{}, queryURL, false, fmt.Errorf("servidor RDAP respondeu HTTP %d", response.StatusCode)
	}
	var payload rdapDomainResponse
	if err := json.NewDecoder(io.LimitReader(response.Body, 2<<20)).Decode(&payload); err != nil {
		return rdapDomainResponse{}, queryURL, false, fmt.Errorf("resposta RDAP inválida")
	}
	if payload.ObjectClassName != "domain" {
		return rdapDomainResponse{}, queryURL, false, fmt.Errorf("resposta RDAP não representa um domínio")
	}
	return payload, queryURL, true, nil
}

type ianaRDAPBootstrap struct {
	Services [][][]string `json:"services"`
}

func (c *DomainRDAPCollector) rdapBaseURL(ctx context.Context, domain string) (string, error) {
	labels := strings.Split(domain, ".")
	tld := labels[len(labels)-1]
	c.mu.Lock()
	if time.Now().Before(c.expiresAt) && c.services != nil {
		urls := append([]string(nil), c.services[tld]...)
		c.mu.Unlock()
		if len(urls) == 0 {
			return "", fmt.Errorf("TLD sem serviço RDAP publicado pela IANA")
		}
		return urls[0], nil
	}
	c.mu.Unlock()

	request, err := http.NewRequestWithContext(ctx, http.MethodGet, c.bootstrapURL, nil)
	if err != nil {
		return "", err
	}
	request.Header.Set("Accept", "application/json")
	response, err := c.client.Do(request)
	if err != nil {
		return "", fmt.Errorf("bootstrap RDAP indisponível: %w", err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return "", fmt.Errorf("bootstrap RDAP respondeu HTTP %d", response.StatusCode)
	}
	var bootstrap ianaRDAPBootstrap
	if err := json.NewDecoder(io.LimitReader(response.Body, 2<<20)).Decode(&bootstrap); err != nil {
		return "", fmt.Errorf("bootstrap RDAP inválido: %w", err)
	}
	services := make(map[string][]string)
	for _, service := range bootstrap.Services {
		if len(service) != 2 {
			continue
		}
		for _, zone := range service[0] {
			services[strings.ToLower(zone)] = append([]string(nil), service[1]...)
		}
	}
	c.mu.Lock()
	c.services = services
	c.expiresAt = time.Now().Add(24 * time.Hour)
	urls := append([]string(nil), services[tld]...)
	c.mu.Unlock()
	if len(urls) == 0 {
		return "", fmt.Errorf("TLD sem serviço RDAP publicado pela IANA")
	}
	return urls[0], nil
}

type rdapDomainResponse struct {
	ObjectClassName string   `json:"objectClassName"`
	Handle          string   `json:"handle"`
	Status          []string `json:"status"`
	NameServers     []struct {
		LDHName string `json:"ldhName"`
	} `json:"nameservers"`
	Events []struct {
		EventAction string `json:"eventAction"`
		EventDate   string `json:"eventDate"`
	} `json:"events"`
	Entities  []rdapEntity `json:"entities"`
	SecureDNS struct {
		DelegationSigned bool `json:"delegationSigned"`
	} `json:"secureDNS"`
}

type rdapEntity struct {
	Handle     string       `json:"handle"`
	Roles      []string     `json:"roles"`
	VCardArray []any        `json:"vcardArray"`
	Entities   []rdapEntity `json:"entities"`
}

func findRegistrar(entities []rdapEntity) *rdapEntity {
	for index := range entities {
		for _, role := range entities[index].Roles {
			if strings.EqualFold(role, "registrar") {
				return &entities[index]
			}
		}
		if nested := findRegistrar(entities[index].Entities); nested != nil {
			return nested
		}
	}
	return nil
}

func rdapEntityName(vcard []any) string {
	if len(vcard) < 2 {
		return ""
	}
	properties, ok := vcard[1].([]any)
	if !ok {
		return ""
	}
	for _, rawProperty := range properties {
		property, ok := rawProperty.([]any)
		if !ok || len(property) < 4 || !strings.EqualFold(fmt.Sprint(property[0]), "fn") {
			continue
		}
		return strings.TrimSpace(fmt.Sprint(property[3]))
	}
	return ""
}
