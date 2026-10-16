package orchestrator

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/ovrride404/osint-orchestrator/internal/models"
)

const (
	documentDownloadLimit  = 8 << 20
	documentCandidateLimit = 8
	documentTextLimit      = 2 << 20
)

var (
	documentEmailPattern = regexp.MustCompile(`(?i)[a-z0-9._%+\-]+@[a-z0-9.\-]+\.[a-z]{2,}`)
	documentURLPattern   = regexp.MustCompile(`(?i)https?://[^\s<>'"\)\]]+`)
	pdfMetadataPatterns  = map[string]*regexp.Regexp{
		"title":    regexp.MustCompile(`(?s)/Title\s*\((.*?)\)`),
		"author":   regexp.MustCompile(`(?s)/Author\s*\((.*?)\)`),
		"subject":  regexp.MustCompile(`(?s)/Subject\s*\((.*?)\)`),
		"creator":  regexp.MustCompile(`(?s)/Creator\s*\((.*?)\)`),
		"producer": regexp.MustCompile(`(?s)/Producer\s*\((.*?)\)`),
		"created":  regexp.MustCompile(`(?s)/CreationDate\s*\((.*?)\)`),
		"modified": regexp.MustCompile(`(?s)/ModDate\s*\((.*?)\)`),
	}
)

type DocumentMetadataCollector struct {
	client     *http.Client
	waybackURL string
}

func NewDocumentMetadataCollector() *DocumentMetadataCollector {
	return &DocumentMetadataCollector{
		client:     newSafePublicHTTPClient(20 * time.Second),
		waybackURL: waybackCDXURL,
	}
}

func (c *DocumentMetadataCollector) Name() string { return "document_metadata" }

func (c *DocumentMetadataCollector) Supports(targetType models.TargetType) bool {
	return targetType == models.TargetDomain
}

type documentCandidate struct {
	URL    string
	Source string
}

func (c *DocumentMetadataCollector) Collect(ctx context.Context, target models.Target) models.ModuleResult {
	checkedAt := time.Now()
	result := models.ModuleResult{Source: c.Name(), FetchedAt: checkedAt}
	domain := strings.TrimSuffix(normalizeHost(extractDomain(target.Value)), ".")
	if !allowedPublicDNSName(domain) {
		result.Error = "domínio não é elegível para coleta de documentos"
		return result
	}
	report := models.DocumentMetadataReport{Domain: domain, CheckedAt: checkedAt}
	candidates, discoveryErrors := c.discover(ctx, target.Value, domain)
	report.CandidateCount = len(candidates)
	report.ObservedErrors = append(report.ObservedErrors, discoveryErrors...)
	if len(candidates) > documentCandidateLimit {
		report.SkippedCount += len(candidates) - documentCandidateLimit
		candidates = candidates[:documentCandidateLimit]
	}
	for _, candidate := range candidates {
		document, err := c.inspect(ctx, candidate)
		if err != nil {
			report.SkippedCount++
			if len(report.ObservedErrors) < 6 {
				report.ObservedErrors = append(report.ObservedErrors, path.Base(candidate.URL)+": "+compactError(err))
			}
			continue
		}
		report.Documents = append(report.Documents, document)
	}
	sort.SliceStable(report.Documents, func(i, j int) bool { return report.Documents[i].URL < report.Documents[j].URL })
	result.Data = report
	result.URL = "https://" + domain + "/"
	return result
}

func (c *DocumentMetadataCollector) discover(ctx context.Context, rawTarget, domain string) ([]documentCandidate, []string) {
	seen := make(map[string]documentCandidate)
	add := func(rawURL, source string) {
		parsed, err := url.Parse(strings.TrimSpace(html.UnescapeString(rawURL)))
		if err != nil || !documentURLAllowed(parsed, domain) {
			return
		}
		parsed.Fragment = ""
		seen[parsed.String()] = documentCandidate{URL: parsed.String(), Source: source}
	}
	if parsed, err := url.Parse(rawTarget); err == nil && parsed.IsAbs() {
		add(parsed.String(), "entrada direta")
	}

	var errors []string
	sitemapURL := "https://" + domain + "/sitemap.xml"
	body, err := c.get(ctx, sitemapURL, 1<<20, "application/xml,text/xml")
	if err != nil {
		sitemapURL = "http://" + domain + "/sitemap.xml"
		body, err = c.get(ctx, sitemapURL, 1<<20, "application/xml,text/xml")
	}
	if err == nil {
		var sitemap struct {
			Locations []string `xml:"url>loc"`
		}
		if xml.Unmarshal(body, &sitemap) == nil {
			for _, location := range sitemap.Locations {
				add(location, "sitemap.xml")
			}
		}
	}

	query := url.Values{}
	query.Set("url", domain+"/*")
	query.Set("output", "json")
	query.Set("fl", "original")
	query.Add("filter", "statuscode:200")
	query.Set("collapse", "urlkey")
	query.Set("limit", "120")
	archiveBody, archiveErr := c.get(ctx, c.waybackURL+"?"+query.Encode(), 2<<20, "application/json")
	if archiveErr != nil {
		errors = append(errors, "Wayback Machine: "+compactError(archiveErr))
	} else {
		var rows [][]string
		if json.Unmarshal(archiveBody, &rows) == nil {
			for _, row := range rows[1:] {
				if len(row) > 0 {
					add(row[0], "Wayback Machine")
				}
			}
		}
	}

	items := make([]documentCandidate, 0, len(seen))
	for _, candidate := range seen {
		items = append(items, candidate)
	}
	sort.SliceStable(items, func(i, j int) bool {
		if items[i].Source == items[j].Source {
			return items[i].URL < items[j].URL
		}
		return items[i].Source < items[j].Source
	})
	return items, errors
}

func documentURLAllowed(parsed *url.URL, domain string) bool {
	if parsed == nil || (parsed.Scheme != "http" && parsed.Scheme != "https") {
		return false
	}
	host := strings.ToLower(strings.TrimSuffix(parsed.Hostname(), "."))
	if host != domain && !strings.HasSuffix(host, "."+domain) {
		return false
	}
	switch strings.ToLower(path.Ext(parsed.Path)) {
	case ".pdf", ".docx", ".pptx":
		return true
	default:
		return false
	}
}

func (c *DocumentMetadataCollector) inspect(ctx context.Context, candidate documentCandidate) (models.PublicDocument, error) {
	body, response, err := c.download(ctx, candidate.URL)
	if err != nil {
		return models.PublicDocument{}, err
	}
	parsed, _ := url.Parse(candidate.URL)
	format := strings.TrimPrefix(strings.ToLower(path.Ext(parsed.Path)), ".")
	if format == "" {
		return models.PublicDocument{}, fmt.Errorf("formato não reconhecido")
	}
	hash := sha256.Sum256(body)
	document := models.PublicDocument{
		URL: candidate.URL, Filename: path.Base(parsed.Path), Format: format,
		MIMEType: response.Header.Get("Content-Type"), Size: int64(len(body)),
		SHA256: hex.EncodeToString(hash[:]), Source: candidate.Source,
	}
	var searchable string
	switch format {
	case "pdf":
		searchable = string(body)
		applyPDFMetadata(&document, searchable)
	case "docx", "pptx":
		searchable, err = applyOfficeMetadata(&document, body)
		if err != nil {
			return models.PublicDocument{}, err
		}
	}
	document.Emails, document.Domains, document.Links = documentIndicators(searchable)
	return document, nil
}

func (c *DocumentMetadataCollector) download(ctx context.Context, rawURL string) ([]byte, *http.Response, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, nil, err
	}
	request.Header.Set("User-Agent", "Heisenberg-Data/1.0 public-document-metadata")
	request.Header.Set("Accept", "application/pdf,application/vnd.openxmlformats-officedocument.wordprocessingml.document,application/vnd.openxmlformats-officedocument.presentationml.presentation")
	response, err := c.client.Do(request)
	if err != nil {
		return nil, nil, err
	}
	defer response.Body.Close()
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return nil, nil, fmt.Errorf("HTTP %d", response.StatusCode)
	}
	if response.ContentLength > documentDownloadLimit {
		return nil, nil, fmt.Errorf("arquivo excede 8 MB")
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, documentDownloadLimit+1))
	if err != nil {
		return nil, nil, err
	}
	if len(body) > documentDownloadLimit {
		return nil, nil, fmt.Errorf("arquivo excede 8 MB")
	}
	return body, response, nil
}

func (c *DocumentMetadataCollector) get(ctx context.Context, rawURL string, limit int64, accept string) ([]byte, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	request.Header.Set("User-Agent", "Heisenberg-Data/1.0 public-document-discovery")
	request.Header.Set("Accept", accept)
	response, err := c.client.Do(request)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d", response.StatusCode)
	}
	return io.ReadAll(io.LimitReader(response.Body, limit))
}

func applyPDFMetadata(document *models.PublicDocument, raw string) {
	value := func(key string) string {
		match := pdfMetadataPatterns[key].FindStringSubmatch(raw)
		if len(match) < 2 {
			return ""
		}
		return cleanDocumentText(strings.NewReplacer(`\(`, "(", `\)`, ")", `\\`, `\`).Replace(match[1]))
	}
	document.Title, document.Author, document.Subject = value("title"), value("author"), value("subject")
	document.Creator, document.Producer = value("creator"), value("producer")
	document.CreatedAt, document.ModifiedAt = value("created"), value("modified")
}

func applyOfficeMetadata(document *models.PublicDocument, body []byte) (string, error) {
	reader, err := zip.NewReader(bytes.NewReader(body), int64(len(body)))
	if err != nil {
		return "", fmt.Errorf("pacote Office inválido")
	}
	var searchable strings.Builder
	for _, file := range reader.File {
		name := strings.ToLower(file.Name)
		if name != "docprops/core.xml" && !strings.HasSuffix(name, ".xml") {
			continue
		}
		stream, openErr := file.Open()
		if openErr != nil {
			continue
		}
		content, readErr := io.ReadAll(io.LimitReader(stream, documentTextLimit-int64(searchable.Len())))
		stream.Close()
		if readErr != nil {
			continue
		}
		text := string(content)
		searchable.WriteString(" ")
		searchable.WriteString(text)
		if name == "docprops/core.xml" {
			document.Title = officeTag(text, "title")
			document.Author = officeTag(text, "creator")
			document.Subject = officeTag(text, "subject")
			document.Creator = officeTag(text, "lastModifiedBy")
			document.CreatedAt = officeTag(text, "created")
			document.ModifiedAt = officeTag(text, "modified")
		}
		if searchable.Len() >= documentTextLimit {
			break
		}
	}
	return cleanDocumentText(searchable.String()), nil
}

func officeTag(raw, localName string) string {
	pattern := regexp.MustCompile(`(?is)<(?:[a-z0-9]+:)?` + regexp.QuoteMeta(localName) + `[^>]*>(.*?)</(?:[a-z0-9]+:)?` + regexp.QuoteMeta(localName) + `>`)
	match := pattern.FindStringSubmatch(raw)
	if len(match) < 2 {
		return ""
	}
	return cleanDocumentText(match[1])
}

func cleanDocumentText(value string) string {
	value = html.UnescapeString(domainTagPattern.ReplaceAllString(value, " "))
	return strings.Join(strings.Fields(value), " ")
}

func documentIndicators(raw string) ([]string, []string, []string) {
	emails := uniqueSortedLimited(documentEmailPattern.FindAllString(raw, 40), 20)
	links := uniqueSortedLimited(documentURLPattern.FindAllString(raw, 60), 30)
	domains := make([]string, 0, len(emails)+len(links))
	for _, email := range emails {
		if parts := strings.SplitN(email, "@", 2); len(parts) == 2 {
			domains = append(domains, strings.ToLower(parts[1]))
		}
	}
	for _, rawURL := range links {
		if parsed, err := url.Parse(rawURL); err == nil && parsed.Hostname() != "" {
			domains = append(domains, strings.ToLower(parsed.Hostname()))
		}
	}
	return emails, uniqueSortedLimited(domains, 30), links
}

func uniqueSortedLimited(values []string, limit int) []string {
	seen := make(map[string]string)
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value == "" {
			continue
		}
		key := strings.ToLower(value)
		if _, exists := seen[key]; !exists {
			seen[key] = value
		}
	}
	keys := make([]string, 0, len(seen))
	for key := range seen {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	if len(keys) > limit {
		keys = keys[:limit]
	}
	output := make([]string, 0, len(keys))
	for _, key := range keys {
		output = append(output, seen[key])
	}
	return output
}
