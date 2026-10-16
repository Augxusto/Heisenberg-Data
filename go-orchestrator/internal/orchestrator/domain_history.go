package orchestrator

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/ovrride404/osint-orchestrator/internal/models"
)

const (
	waybackCDXURL       = "https://web.archive.org/cdx/search/cdx"
	commonCrawlInfoURL  = "https://index.commoncrawl.org/collinfo.json"
	domainHistoryLimit  = 80
	archiveResponseSize = 4 << 20
)

type DomainHistoryCollector struct {
	client          *http.Client
	waybackURL      string
	commonInfoURL   string
	commonIndexCap  int
	waybackQueryCap int
}

func NewDomainHistoryCollector() *DomainHistoryCollector {
	client := newSafePublicHTTPClient(25 * time.Second)
	client.Timeout = 25 * time.Second
	if transport, ok := client.Transport.(*http.Transport); ok {
		// O CDX da Wayback apresenta timeouts intermitentes na negociação HTTP/2.
		// HTTP/1.1 é suficiente para as respostas pequenas e limitadas daqui.
		transport.ForceAttemptHTTP2 = false
		transport.ResponseHeaderTimeout = 20 * time.Second
	}
	return &DomainHistoryCollector{
		client: client, waybackURL: waybackCDXURL,
		commonInfoURL: commonCrawlInfoURL, commonIndexCap: 4, waybackQueryCap: 60,
	}
}

func (c *DomainHistoryCollector) Name() string { return "domain_history" }

func (c *DomainHistoryCollector) Supports(targetType models.TargetType) bool {
	return targetType == models.TargetDomain
}

type archiveObservation struct {
	URL, MIMEType, Source, ArchiveURL string
	ObservedAt                        time.Time
	StatusCode                        int
}

type archiveQueryResult struct {
	observations []archiveObservation
	errorText    string
}

func (c *DomainHistoryCollector) Collect(ctx context.Context, target models.Target) models.ModuleResult {
	checkedAt := time.Now()
	result := models.ModuleResult{Source: c.Name(), FetchedAt: checkedAt, URL: "https://web.archive.org/"}
	domain := strings.TrimSuffix(normalizeHost(extractDomain(target.Value)), ".")
	if !allowedPublicDNSName(domain) {
		result.Error = "domínio não é elegível para consulta histórica"
		return result
	}
	report := models.DomainHistoryReport{Domain: domain, CheckedAt: checkedAt, SourceCounts: make(map[string]int)}

	queries := make(chan archiveQueryResult, 3)
	var wait sync.WaitGroup
	wait.Add(3)
	go func() { defer wait.Done(); queries <- c.fetchWayback(ctx, domain, c.waybackQueryCap) }()
	go func() { defer wait.Done(); queries <- c.fetchWayback(ctx, domain, -c.waybackQueryCap) }()
	go func() { defer wait.Done(); queries <- c.fetchCommonCrawl(ctx, domain) }()
	go func() { wait.Wait(); close(queries) }()

	var observations []archiveObservation
	for query := range queries {
		observations = append(observations, query.observations...)
		if query.errorText != "" {
			report.ObservedErrors = append(report.ObservedErrors, query.errorText)
		}
	}
	report = aggregateDomainHistory(report, observations)
	result.Data = report
	return result
}

func (c *DomainHistoryCollector) fetchWayback(ctx context.Context, domain string, limit int) archiveQueryResult {
	query := url.Values{}
	query.Set("url", domain+"/*")
	query.Set("output", "json")
	query.Set("fl", "timestamp,original,mimetype,statuscode")
	query.Add("filter", "statuscode:200")
	if limit < 0 {
		// O limite negativo obriga o CDX a percorrer todo o índice e costuma
		// expirar em domínios grandes. Uma segunda janela recente é previsível.
		query.Set("from", strconv.Itoa(time.Now().Year()-5))
		limit = -limit
	}
	query.Set("limit", strconv.Itoa(limit))
	rawURL := c.waybackURL + "?" + query.Encode()
	response, err := c.get(ctx, rawURL)
	if err != nil {
		return archiveQueryResult{errorText: "Wayback Machine: " + compactError(err)}
	}
	defer response.Close()
	var rows [][]string
	if err := json.NewDecoder(io.LimitReader(response, archiveResponseSize)).Decode(&rows); err != nil {
		return archiveQueryResult{errorText: "Wayback Machine: resposta inválida"}
	}
	if len(rows) < 2 {
		return archiveQueryResult{}
	}
	header := indexArchiveHeader(rows[0])
	var observations []archiveObservation
	for _, row := range rows[1:] {
		original := archiveCell(row, header["original"])
		observedAt, parseErr := time.Parse("20060102150405", archiveCell(row, header["timestamp"]))
		if parseErr != nil || !historicalURLAllowed(original, domain) {
			continue
		}
		status, _ := strconv.Atoi(archiveCell(row, header["statuscode"]))
		observations = append(observations, archiveObservation{
			URL: original, MIMEType: archiveCell(row, header["mimetype"]), StatusCode: status,
			ObservedAt: observedAt, Source: "Wayback Machine",
			ArchiveURL: "https://web.archive.org/web/" + observedAt.Format("20060102150405") + "/" + original,
		})
	}
	return archiveQueryResult{observations: observations}
}

type commonCrawlCollection struct {
	ID  string `json:"id"`
	API string `json:"cdx-api"`
}

type commonCrawlRow struct {
	URL       string `json:"url"`
	Timestamp string `json:"timestamp"`
	MIME      string `json:"mime"`
	Status    string `json:"status"`
}

func (c *DomainHistoryCollector) fetchCommonCrawl(ctx context.Context, domain string) archiveQueryResult {
	response, err := c.get(ctx, c.commonInfoURL)
	if err != nil {
		return archiveQueryResult{errorText: "Common Crawl: " + compactError(err)}
	}
	var collections []commonCrawlCollection
	err = json.NewDecoder(io.LimitReader(response, 1<<20)).Decode(&collections)
	response.Close()
	if err != nil || len(collections) == 0 {
		return archiveQueryResult{errorText: "Common Crawl: catálogo de índices inválido"}
	}
	cap := c.commonIndexCap
	if cap <= 0 || cap > len(collections) {
		cap = min(4, len(collections))
	}
	type commonIndexResult struct {
		observations []archiveObservation
		failedID     string
	}
	indexResults := make(chan commonIndexResult, cap)
	var wait sync.WaitGroup
	var observations []archiveObservation
	var failures []string
	for _, collection := range collections[:cap] {
		collection := collection
		wait.Add(1)
		go func() {
			defer wait.Done()
			endpoint := strings.TrimSpace(collection.API)
			if endpoint == "" {
				indexResults <- commonIndexResult{failedID: collection.ID}
				return
			}
			query := url.Values{}
			query.Set("url", domain)
			query.Set("matchType", "domain")
			query.Set("output", "json")
			query.Add("filter", "status:200")
			query.Set("collapse", "urlkey")
			query.Set("limit", "40")
			body, getErr := c.get(ctx, endpoint+"?"+query.Encode())
			if getErr != nil {
				indexResults <- commonIndexResult{failedID: collection.ID}
				return
			}
			var indexed []archiveObservation
			scanner := bufio.NewScanner(io.LimitReader(body, archiveResponseSize))
			scanner.Buffer(make([]byte, 64*1024), 512*1024)
			for scanner.Scan() {
				var row commonCrawlRow
				if json.Unmarshal(scanner.Bytes(), &row) != nil || !historicalURLAllowed(row.URL, domain) {
					continue
				}
				observedAt, parseErr := time.Parse("20060102150405", row.Timestamp)
				if parseErr != nil {
					continue
				}
				status, _ := strconv.Atoi(row.Status)
				indexed = append(indexed, archiveObservation{URL: row.URL, MIMEType: row.MIME, StatusCode: status, ObservedAt: observedAt, Source: "Common Crawl"})
			}
			body.Close()
			indexResults <- commonIndexResult{observations: indexed}
		}()
	}
	go func() { wait.Wait(); close(indexResults) }()
	for indexed := range indexResults {
		observations = append(observations, indexed.observations...)
		if indexed.failedID != "" {
			failures = append(failures, indexed.failedID)
		}
	}
	sort.Strings(failures)
	errorText := ""
	if len(failures) > 0 {
		errorText = "Common Crawl: índices indisponíveis " + strings.Join(failures, ", ")
	}
	return archiveQueryResult{observations: observations, errorText: errorText}
}

func (c *DomainHistoryCollector) get(ctx context.Context, rawURL string) (io.ReadCloser, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	request.Header.Set("Accept", "application/json")
	request.Header.Set("User-Agent", "Heisenberg-Data/1.0 public-web-history")
	response, err := c.client.Do(request)
	if err != nil {
		return nil, err
	}
	if response.StatusCode != http.StatusOK {
		response.Body.Close()
		return nil, fmt.Errorf("HTTP %d", response.StatusCode)
	}
	return response.Body, nil
}

func aggregateDomainHistory(report models.DomainHistoryReport, observations []archiveObservation) models.DomainHistoryReport {
	byURL := make(map[string]*models.DomainHistoricalURL)
	hosts := make(map[string]struct{})
	for _, observation := range observations {
		parsed, _ := url.Parse(observation.URL)
		parsed.Fragment = ""
		if (parsed.Scheme == "http" && parsed.Port() == "80") || (parsed.Scheme == "https" && parsed.Port() == "443") {
			parsed.Host = parsed.Hostname()
		}
		canonical := parsed.String()
		entry := byURL[canonical]
		if entry == nil {
			entry = &models.DomainHistoricalURL{URL: canonical, Host: strings.ToLower(parsed.Hostname()), FirstSeen: observation.ObservedAt, LastSeen: observation.ObservedAt}
			byURL[canonical] = entry
		}
		entry.Captures++
		if observation.ObservedAt.Before(entry.FirstSeen) {
			entry.FirstSeen = observation.ObservedAt
		}
		if observation.ObservedAt.After(entry.LastSeen) {
			entry.LastSeen, entry.StatusCode, entry.MIMEType = observation.ObservedAt, observation.StatusCode, observation.MIMEType
		}
		if !containsString(entry.Sources, observation.Source) {
			entry.Sources = append(entry.Sources, observation.Source)
		}
		if observation.ArchiveURL != "" {
			entry.ArchiveURL = observation.ArchiveURL
		}
		report.SourceCounts[observation.Source]++
		if entry.Host != report.Domain && entry.Host != "www."+report.Domain {
			hosts[entry.Host] = struct{}{}
		}
		if report.FirstSeen.IsZero() || observation.ObservedAt.Before(report.FirstSeen) {
			report.FirstSeen = observation.ObservedAt
		}
		if report.LastSeen.IsZero() || observation.ObservedAt.After(report.LastSeen) {
			report.LastSeen = observation.ObservedAt
		}
	}
	for _, entry := range byURL {
		sort.Strings(entry.Sources)
		report.URLs = append(report.URLs, *entry)
	}
	sort.Slice(report.URLs, func(i, j int) bool {
		if report.URLs[i].LastSeen.Equal(report.URLs[j].LastSeen) {
			return report.URLs[i].URL < report.URLs[j].URL
		}
		return report.URLs[i].LastSeen.After(report.URLs[j].LastSeen)
	})
	if len(report.URLs) > domainHistoryLimit {
		report.URLs = report.URLs[:domainHistoryLimit]
	}
	for host := range hosts {
		report.HistoricalHosts = append(report.HistoricalHosts, host)
	}
	sort.Strings(report.HistoricalHosts)
	sort.Strings(report.ObservedErrors)
	return report
}

func historicalURLAllowed(rawURL, domain string) bool {
	parsed, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.User != nil {
		return false
	}
	host := strings.ToLower(strings.TrimSuffix(parsed.Hostname(), "."))
	return host == domain || strings.HasSuffix(host, "."+domain)
}

func indexArchiveHeader(header []string) map[string]int {
	result := make(map[string]int, len(header))
	for index, value := range header {
		result[value] = index
	}
	return result
}

func archiveCell(row []string, index int) string {
	if index < 0 || index >= len(row) {
		return ""
	}
	return row[index]
}

func containsString(values []string, target string) bool {
	for _, value := range values {
		if value == target {
			return true
		}
	}
	return false
}
