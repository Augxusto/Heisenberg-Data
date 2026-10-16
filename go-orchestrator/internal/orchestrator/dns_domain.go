package orchestrator

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/ovrride404/osint-orchestrator/internal/models"
)

type domainResolver interface {
	LookupHost(context.Context, string) ([]string, error)
	LookupCNAME(context.Context, string) (string, error)
}

// DNSDomainCollector observa diretamente a resolução do domínio informado. Isso cobre
// provedores com certificados curinga, nos quais crt.sh e CertSpotter não
// revelam o hostname específico do projeto (por exemplo, *.vercel.app e *.github.io).
type DNSDomainCollector struct {
	resolver domainResolver
	client   *http.Client
	dohURL   string
}

func NewDNSDomainCollector() *DNSDomainCollector {
	return &DNSDomainCollector{
		resolver: net.DefaultResolver,
		client:   &http.Client{Timeout: 8 * time.Second},
		dohURL:   "https://cloudflare-dns.com/dns-query",
	}
}

func (c *DNSDomainCollector) Name() string { return "dns_domain" }

func (c *DNSDomainCollector) Supports(targetType models.TargetType) bool {
	return targetType == models.TargetDomain
}

func (c *DNSDomainCollector) Collect(ctx context.Context, target models.Target) models.ModuleResult {
	checkedAt := time.Now()
	result := models.ModuleResult{Source: c.Name(), FetchedAt: checkedAt}
	domain := strings.TrimSuffix(normalizeHost(extractDomain(target.Value)), ".")
	if !allowedPublicDNSName(domain) {
		result.Error = "domínio não é elegível para consulta DNS pública"
		return result
	}

	addresses, err := c.resolver.LookupHost(ctx, domain)
	if err != nil {
		result.Error = fmt.Sprintf("domínio não resolvido por DNS: %v", err)
		return result
	}
	if len(addresses) == 0 {
		result.Error = "domínio não resolvido por DNS"
		return result
	}

	report := models.DomainDNSReport{Domain: domain, Resolved: true, DNSSECStatus: "desconhecido", CheckedAt: checkedAt}
	for _, address := range addresses {
		ip := net.ParseIP(address)
		if ip == nil {
			continue
		}
		if ip.To4() != nil {
			report.IPv4 = append(report.IPv4, ip.String())
		} else {
			report.IPv6 = append(report.IPv6, ip.String())
		}
	}
	report.IPv4 = uniqueSorted(report.IPv4)
	report.IPv6 = uniqueSorted(report.IPv6)
	if cname, cnameErr := c.resolver.LookupCNAME(ctx, domain); cnameErr == nil {
		cname = strings.TrimSuffix(normalizeHost(cname), ".")
		if cname != "" && cname != domain && allowedPublicDNSName(cname) {
			report.CNAME = cname
		}
	}
	c.enrichWithDoH(ctx, &report)
	result.Data = report
	return result
}

type dohResponse struct {
	Status int  `json:"Status"`
	AD     bool `json:"AD"`
	Answer []struct {
		Type int    `json:"type"`
		Data string `json:"data"`
	} `json:"Answer"`
}

type dohResult struct {
	name     string
	record   string
	response dohResponse
}

func (c *DNSDomainCollector) enrichWithDoH(ctx context.Context, report *models.DomainDNSReport) {
	if c.client == nil || c.dohURL == "" {
		return
	}
	queries := []struct{ name, record string }{
		{report.Domain, "MX"}, {report.Domain, "NS"}, {report.Domain, "TXT"},
		{report.Domain, "CAA"}, {report.Domain, "SOA"}, {report.Domain, "DNSKEY"},
		{"_dmarc." + report.Domain, "TXT"}, {"_mta-sts." + report.Domain, "TXT"},
		{"_smtp._tls." + report.Domain, "TXT"},
	}
	results := make(chan dohResult, len(queries))
	for _, query := range queries {
		query := query
		go func() {
			response, err := c.queryDoH(ctx, query.name, query.record)
			if err == nil {
				results <- dohResult{name: query.name, record: query.record, response: response}
				return
			}
			results <- dohResult{name: query.name, record: query.record}
		}()
	}
	for range queries {
		item := <-results
		answers := dohAnswerData(item.response, item.record)
		switch {
		case item.name == report.Domain && item.record == "MX":
			report.MX = parseMXRecords(answers)
		case item.name == report.Domain && item.record == "NS":
			report.NameServers = trimDNSNames(answers)
		case item.name == report.Domain && item.record == "TXT":
			report.TXT = cleanTXTRecords(answers)
			for _, value := range report.TXT {
				if strings.HasPrefix(strings.ToLower(value), "v=spf1") {
					report.SPF = append(report.SPF, value)
				}
			}
		case item.name == report.Domain && item.record == "CAA":
			report.CAA = cleanDNSRecords(answers)
		case item.name == report.Domain && item.record == "SOA" && len(answers) > 0:
			report.SOA = strings.TrimSpace(answers[0])
		case item.name == report.Domain && item.record == "DNSKEY":
			if item.response.AD {
				report.DNSSECStatus = "validado"
			} else if len(answers) > 0 {
				report.DNSSECStatus = "publicado, sem validação"
			} else {
				report.DNSSECStatus = "não publicado"
			}
		case item.name == "_dmarc."+report.Domain:
			report.DMARC = cleanTXTRecords(answers)
		case item.name == "_mta-sts."+report.Domain:
			report.MTASTS = cleanTXTRecords(answers)
		case item.name == "_smtp._tls."+report.Domain:
			report.TLSReporting = cleanTXTRecords(answers)
		}
	}
}

func (c *DNSDomainCollector) queryDoH(ctx context.Context, name, record string) (dohResponse, error) {
	endpoint, err := url.Parse(c.dohURL)
	if err != nil {
		return dohResponse{}, err
	}
	query := endpoint.Query()
	query.Set("name", name)
	query.Set("type", record)
	query.Set("do", "true")
	endpoint.RawQuery = query.Encode()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint.String(), nil)
	if err != nil {
		return dohResponse{}, err
	}
	request.Header.Set("Accept", "application/dns-json")
	response, err := c.client.Do(request)
	if err != nil {
		return dohResponse{}, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return dohResponse{}, fmt.Errorf("DoH respondeu HTTP %d", response.StatusCode)
	}
	var decoded dohResponse
	if err := json.NewDecoder(http.MaxBytesReader(nil, response.Body, 1<<20)).Decode(&decoded); err != nil {
		return dohResponse{}, err
	}
	return decoded, nil
}

func dohAnswerData(response dohResponse, record string) []string {
	values := make([]string, 0, len(response.Answer))
	expectedType := dnsRecordTypeCode(record)
	for _, answer := range response.Answer {
		if answer.Type == expectedType && strings.TrimSpace(answer.Data) != "" {
			values = append(values, answer.Data)
		}
	}
	return values
}

func dnsRecordTypeCode(record string) int {
	return map[string]int{"NS": 2, "SOA": 6, "MX": 15, "TXT": 16, "DNSKEY": 48, "CAA": 257}[record]
}

func parseMXRecords(values []string) []models.DomainMXRecord {
	records := make([]models.DomainMXRecord, 0, len(values))
	for _, value := range values {
		parts := strings.Fields(value)
		if len(parts) < 2 {
			continue
		}
		preference, err := strconv.ParseUint(parts[0], 10, 16)
		if err != nil {
			continue
		}
		records = append(records, models.DomainMXRecord{Preference: uint16(preference), Host: strings.TrimSuffix(normalizeHost(parts[1]), ".")})
	}
	sort.Slice(records, func(i, j int) bool { return records[i].Preference < records[j].Preference })
	return records
}

func cleanTXTRecords(values []string) []string {
	cleaned := make([]string, 0, len(values))
	for _, value := range values {
		value = strings.ReplaceAll(strings.TrimSpace(value), `" "`, "")
		value = strings.Trim(value, `"`)
		if value != "" {
			cleaned = append(cleaned, value)
		}
	}
	return uniqueSorted(cleaned)
}

func trimDNSNames(values []string) []string {
	for index := range values {
		values[index] = strings.TrimSuffix(normalizeHost(values[index]), ".")
	}
	return uniqueSorted(values)
}

func cleanDNSRecords(values []string) []string {
	cleaned := make([]string, 0, len(values))
	for _, value := range values {
		if value = strings.TrimSpace(value); value != "" {
			cleaned = append(cleaned, value)
		}
	}
	return uniqueSorted(cleaned)
}

func uniqueSorted(values []string) []string {
	seen := make(map[string]struct{}, len(values))
	result := make([]string, 0, len(values))
	for _, value := range values {
		if value == "" {
			continue
		}
		if _, exists := seen[value]; exists {
			continue
		}
		seen[value] = struct{}{}
		result = append(result, value)
	}
	sort.Strings(result)
	return result
}

func allowedPublicDNSName(domain string) bool {
	if domain == "" || net.ParseIP(domain) != nil || !strings.Contains(domain, ".") {
		return false
	}
	lower := strings.ToLower(strings.TrimSuffix(domain, "."))
	for _, suffix := range []string{".local", ".localhost", ".internal", ".lan", ".home", ".invalid", ".test"} {
		if strings.HasSuffix(lower, suffix) {
			return false
		}
	}
	for _, label := range strings.Split(lower, ".") {
		if label == "" || strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") {
			return false
		}
		for _, char := range label {
			if (char < 'a' || char > 'z') && (char < '0' || char > '9') && char != '-' {
				return false
			}
		}
	}
	return true
}
