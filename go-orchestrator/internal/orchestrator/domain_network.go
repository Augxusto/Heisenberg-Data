package orchestrator

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/ovrride404/osint-orchestrator/internal/models"
)

const ripeStatBaseURL = "https://stat.ripe.net/data"

type DomainNetworkCollector struct {
	resolver domainResolver
	client   *http.Client
	baseURL  string
}

func NewDomainNetworkCollector() *DomainNetworkCollector {
	return &DomainNetworkCollector{
		resolver: net.DefaultResolver, client: newSafePublicHTTPClient(10 * time.Second), baseURL: ripeStatBaseURL,
	}
}

func (c *DomainNetworkCollector) Name() string { return "domain_network" }

func (c *DomainNetworkCollector) Supports(targetType models.TargetType) bool {
	return targetType == models.TargetDomain
}

func (c *DomainNetworkCollector) Collect(ctx context.Context, target models.Target) models.ModuleResult {
	checkedAt := time.Now()
	result := models.ModuleResult{Source: c.Name(), FetchedAt: checkedAt, URL: "https://stat.ripe.net/"}
	domain := strings.TrimSuffix(normalizeHost(extractDomain(target.Value)), ".")
	if !allowedPublicDNSName(domain) {
		result.Error = "domínio não é elegível para enriquecimento de rede"
		return result
	}
	addresses, err := c.resolver.LookupHost(ctx, domain)
	if err != nil {
		result.Error = fmt.Sprintf("domínio não resolvido para enriquecimento de rede: %v", err)
		return result
	}
	addresses = limitPublicAddresses(addresses, 6)
	report := models.DomainInfrastructureReport{Domain: domain, CheckedAt: checkedAt}
	if len(addresses) == 0 {
		result.Data = report
		return result
	}

	type networkResult struct {
		address string
		data    ripeNetworkInfoData
		err     error
	}
	results := make(chan networkResult, len(addresses))
	for _, address := range addresses {
		address := address
		go func() {
			var response ripeNetworkInfoResponse
			if err := c.getJSON(ctx, "network-info", address, &response); err == nil && response.Status == "ok" {
				results <- networkResult{address: address, data: response.Data}
				return
			} else if err != nil {
				results <- networkResult{address: address, err: err}
				return
			}
			results <- networkResult{address: address, err: fmt.Errorf("RIPEstat retornou estado %q", response.Status)}
		}()
	}
	asnSet := make(map[uint32]struct{})
	for range addresses {
		item := <-results
		entry := models.DomainNetworkAddress{Address: item.address, Prefix: item.data.Prefix}
		if item.err != nil {
			report.ObservedErrors = append(report.ObservedErrors, item.address+": "+compactError(item.err))
		}
		for _, rawASN := range item.data.ASNs {
			asn, parseErr := parseRIPEASN(rawASN)
			if parseErr != nil || asn == 0 {
				continue
			}
			entry.ASNs = append(entry.ASNs, asn)
			asnSet[asn] = struct{}{}
		}
		sort.Slice(entry.ASNs, func(i, j int) bool { return entry.ASNs[i] < entry.ASNs[j] })
		report.Addresses = append(report.Addresses, entry)
	}
	sort.Slice(report.Addresses, func(i, j int) bool { return report.Addresses[i].Address < report.Addresses[j].Address })

	type asnResult struct {
		number uint32
		data   ripeASNOverviewData
		err    error
	}
	asnResults := make(chan asnResult, len(asnSet))
	for number := range asnSet {
		number := number
		go func() {
			var response ripeASNOverviewResponse
			if err := c.getJSON(ctx, "as-overview", "AS"+strconv.FormatUint(uint64(number), 10), &response); err == nil && response.Status == "ok" {
				asnResults <- asnResult{number: number, data: response.Data}
				return
			} else if err != nil {
				asnResults <- asnResult{number: number, err: err}
				return
			}
			asnResults <- asnResult{number: number, err: fmt.Errorf("RIPEstat retornou estado %q", response.Status)}
		}()
	}
	for range asnSet {
		item := <-asnResults
		if item.err != nil {
			report.ObservedErrors = append(report.ObservedErrors, fmt.Sprintf("AS%d: %s", item.number, compactError(item.err)))
		}
		report.ASNs = append(report.ASNs, models.DomainASN{
			Number: item.number, Holder: strings.TrimSpace(item.data.Holder), Announced: item.data.Announced,
			Registry: item.data.Block.Name, Description: item.data.Block.Description,
		})
	}
	sort.Slice(report.ASNs, func(i, j int) bool { return report.ASNs[i].Number < report.ASNs[j].Number })
	result.Data = report
	return result
}

type ripeNetworkInfoResponse struct {
	Status string              `json:"status"`
	Data   ripeNetworkInfoData `json:"data"`
}

type ripeNetworkInfoData struct {
	ASNs   []json.RawMessage `json:"asns"`
	Prefix string            `json:"prefix"`
}

func parseRIPEASN(raw json.RawMessage) (uint32, error) {
	value := strings.Trim(strings.TrimSpace(string(raw)), `"`)
	parsed, err := strconv.ParseUint(value, 10, 32)
	return uint32(parsed), err
}

type ripeASNOverviewResponse struct {
	Status string              `json:"status"`
	Data   ripeASNOverviewData `json:"data"`
}

type ripeASNOverviewData struct {
	Holder    string `json:"holder"`
	Announced bool   `json:"announced"`
	Block     struct {
		Name        string `json:"name"`
		Description string `json:"desc"`
	} `json:"block"`
}

func (c *DomainNetworkCollector) getJSON(ctx context.Context, endpoint, resource string, output any) error {
	query := url.Values{}
	query.Set("resource", resource)
	query.Set("sourceapp", "heisenberg-data")
	rawURL := strings.TrimRight(c.baseURL, "/") + "/" + endpoint + "/data.json?" + query.Encode()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return err
	}
	request.Header.Set("Accept", "application/json")
	request.Header.Set("User-Agent", "Heisenberg-Data/1.0 public-domain-audit")
	response, err := c.client.Do(request)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return fmt.Errorf("RIPEstat respondeu HTTP %d", response.StatusCode)
	}
	return json.NewDecoder(io.LimitReader(response.Body, 1<<20)).Decode(output)
}

func limitPublicAddresses(addresses []string, limit int) []string {
	seen := make(map[string]struct{})
	result := make([]string, 0, min(limit, len(addresses)))
	for _, raw := range addresses {
		ip := net.ParseIP(strings.TrimSpace(raw))
		if !isPublicIP(ip) {
			continue
		}
		value := ip.String()
		if _, exists := seen[value]; exists {
			continue
		}
		seen[value] = struct{}{}
		result = append(result, value)
		if len(result) == limit {
			break
		}
	}
	return result
}
