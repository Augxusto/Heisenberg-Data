package orchestrator

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/ovrride404/osint-orchestrator/internal/models"
)

const (
	domainPageLimit = 1 << 20
	publicFileLimit = 256 << 10
)

var (
	domainTitlePattern     = regexp.MustCompile(`(?is)<title[^>]*>(.*?)</title>`)
	domainGeneratorPattern = regexp.MustCompile(`(?is)<meta[^>]+name=["']generator["'][^>]+content=["']([^"']+)["']`)
	domainTagPattern       = regexp.MustCompile(`(?s)<[^>]*>`)
)

// DomainWebCollector observa somente metadados publicados pelo próprio site.
// O transporte recusa endereços privados para impedir que redirecionamentos
// transformem a consulta pública em acesso à rede local do servidor.
type DomainWebCollector struct {
	client *http.Client
}

func NewDomainWebCollector() *DomainWebCollector {
	return &DomainWebCollector{client: newSafePublicHTTPClient(12 * time.Second)}
}

func newSafePublicHTTPClient(timeout time.Duration) *http.Client {
	transport := &http.Transport{
		Proxy:                 http.ProxyFromEnvironment,
		DialContext:           safePublicDial,
		TLSHandshakeTimeout:   7 * time.Second,
		ResponseHeaderTimeout: 8 * time.Second,
		ForceAttemptHTTP2:     true,
	}
	return &http.Client{
		Transport: transport,
		Timeout:   12 * time.Second,
		CheckRedirect: func(request *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return fmt.Errorf("limite de redirecionamentos atingido")
			}
			if request.URL.Scheme != "http" && request.URL.Scheme != "https" {
				return fmt.Errorf("redirecionamento para protocolo não permitido")
			}
			return nil
		},
	}
}

func (c *DomainWebCollector) Name() string { return "domain_web" }

func (c *DomainWebCollector) Supports(targetType models.TargetType) bool {
	return targetType == models.TargetDomain
}

func (c *DomainWebCollector) Collect(ctx context.Context, target models.Target) models.ModuleResult {
	checkedAt := time.Now()
	result := models.ModuleResult{Source: c.Name(), FetchedAt: checkedAt}
	domain := strings.TrimSuffix(normalizeHost(extractDomain(target.Value)), ".")
	if !allowedPublicDNSName(domain) {
		result.Error = "domínio não é elegível para consulta web pública"
		return result
	}
	report := models.DomainWebReport{Domain: domain, CheckedAt: checkedAt}
	body, response, err := c.fetch(ctx, "https://"+domain+"/", domainPageLimit)
	if err != nil {
		body, response, err = c.fetch(ctx, "http://"+domain+"/", domainPageLimit)
	}
	if err != nil {
		report.ObservedError = compactError(err)
		result.Data = report
		return result
	}

	report.Reachable = true
	report.FinalURL = response.Request.URL.String()
	report.HTTPStatus = response.StatusCode
	report.Title = cleanHTMLText(firstMatch(domainTitlePattern, string(body)))
	report.Generator = cleanHTMLText(firstMatch(domainGeneratorPattern, string(body)))
	report.Headers = selectedHeaders(response.Header)
	report.TLS = tlsReport(response.TLS)

	base := response.Request.URL.Scheme + "://" + response.Request.URL.Host
	report.SecurityTXT = c.fetchPublicFile(ctx, base+"/.well-known/security.txt", "security")
	report.RobotsTXT = c.fetchPublicFile(ctx, base+"/robots.txt", "robots")
	report.Sitemap = c.fetchPublicFile(ctx, base+"/sitemap.xml", "sitemap")
	result.URL = report.FinalURL
	result.Data = report
	return result
}

func (c *DomainWebCollector) fetch(ctx context.Context, rawURL string, limit int64) ([]byte, *http.Response, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, nil, err
	}
	request.Header.Set("User-Agent", "Heisenberg-Data/1.0 public-domain-audit")
	request.Header.Set("Accept", "text/html,text/plain,application/xml;q=0.8,*/*;q=0.2")
	response, err := c.client.Do(request)
	if err != nil {
		return nil, nil, err
	}
	defer response.Body.Close()
	body, err := io.ReadAll(io.LimitReader(response.Body, limit))
	return body, response, err
}

func (c *DomainWebCollector) fetchPublicFile(ctx context.Context, rawURL, kind string) models.DomainPublicFile {
	item := models.DomainPublicFile{URL: rawURL}
	body, response, err := c.fetch(ctx, rawURL, publicFileLimit)
	if err != nil {
		return item
	}
	item.Status = response.StatusCode
	item.Present = response.StatusCode >= 200 && response.StatusCode < 300
	if !item.Present {
		return item
	}
	text := string(body)
	switch kind {
	case "security":
		for _, line := range strings.Split(text, "\n") {
			line = strings.TrimSpace(line)
			lower := strings.ToLower(line)
			if strings.HasPrefix(lower, "contact:") || strings.HasPrefix(lower, "policy:") || strings.HasPrefix(lower, "expires:") {
				item.Values = append(item.Values, line)
			}
		}
	case "robots":
		for _, line := range strings.Split(text, "\n") {
			line = strings.TrimSpace(line)
			if strings.HasPrefix(strings.ToLower(line), "sitemap:") {
				item.Values = append(item.Values, line)
			}
		}
	case "sitemap":
		item.Values = []string{"arquivo XML publicado"}
	}
	if len(item.Values) > 12 {
		item.Values = item.Values[:12]
	}
	return item
}

func safePublicDial(ctx context.Context, network, address string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	addresses, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil {
		return nil, err
	}
	dialer := &net.Dialer{Timeout: 7 * time.Second, KeepAlive: 20 * time.Second}
	for _, address := range addresses {
		if !isPublicIP(address.IP) {
			continue
		}
		connection, dialErr := dialer.DialContext(ctx, network, net.JoinHostPort(address.IP.String(), port))
		if dialErr == nil {
			return connection, nil
		}
	}
	return nil, fmt.Errorf("host sem endereço IP público elegível")
}

func isPublicIP(ip net.IP) bool {
	if ip == nil || ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified() || ip.IsMulticast() {
		return false
	}
	if ipv4 := ip.To4(); ipv4 != nil && ipv4[0] == 100 && ipv4[1]&0xc0 == 0x40 {
		return false
	}
	return true
}

func selectedHeaders(header http.Header) map[string]string {
	keys := []string{"Content-Type", "Server", "Strict-Transport-Security", "Content-Security-Policy", "X-Content-Type-Options", "Referrer-Policy", "Permissions-Policy", "X-Powered-By"}
	result := make(map[string]string)
	for _, key := range keys {
		if value := strings.TrimSpace(header.Get(key)); value != "" {
			if len(value) > 1200 {
				value = value[:1200] + "… [truncado]"
			}
			result[key] = value
		}
	}
	return result
}

func tlsReport(state *tls.ConnectionState) models.DomainTLSReport {
	if state == nil || len(state.PeerCertificates) == 0 {
		return models.DomainTLSReport{}
	}
	certificate := state.PeerCertificates[0]
	return models.DomainTLSReport{
		Observed: true, Version: tlsVersionName(state.Version), Issuer: certificate.Issuer.CommonName,
		Subject: certificate.Subject.CommonName, ValidFrom: certificate.NotBefore, ValidTo: certificate.NotAfter,
		DNSNames: append([]string(nil), certificate.DNSNames...),
	}
}

func tlsVersionName(version uint16) string {
	switch version {
	case tls.VersionTLS13:
		return "TLS 1.3"
	case tls.VersionTLS12:
		return "TLS 1.2"
	case tls.VersionTLS11:
		return "TLS 1.1"
	case tls.VersionTLS10:
		return "TLS 1.0"
	default:
		return "TLS"
	}
}

func firstMatch(pattern *regexp.Regexp, value string) string {
	matches := pattern.FindStringSubmatch(value)
	if len(matches) < 2 {
		return ""
	}
	return matches[1]
}

func cleanHTMLText(value string) string {
	value = domainTagPattern.ReplaceAllString(value, " ")
	return strings.Join(strings.Fields(value), " ")
}

func compactError(err error) string {
	if err == nil {
		return ""
	}
	message := err.Error()
	if len(message) > 240 {
		return message[:240]
	}
	return message
}
