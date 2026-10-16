package orchestrator

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/ovrride404/osint-orchestrator/internal/models"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (fn roundTripFunc) RoundTrip(request *http.Request) (*http.Response, error) { return fn(request) }

func TestDomainWebCollectorReportsSiteTLSAndPublicFiles(t *testing.T) {
	certificate := &x509.Certificate{
		Issuer: pkix.Name{CommonName: "Example CA"}, Subject: pkix.Name{CommonName: "example.com"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour), DNSNames: []string{"example.com"},
	}
	client := &http.Client{Transport: roundTripFunc(func(request *http.Request) (*http.Response, error) {
		body, status := "", http.StatusOK
		switch request.URL.Path {
		case "/":
			body = `<html><head><title> Example Site </title><meta name="generator" content="Hugo"></head></html>`
		case "/.well-known/security.txt":
			body = "Contact: mailto:security@example.com\nPolicy: https://example.com/policy"
		case "/robots.txt":
			body = "Sitemap: https://example.com/sitemap.xml"
		case "/sitemap.xml":
			body = "<urlset></urlset>"
		default:
			status = http.StatusNotFound
		}
		return &http.Response{
			StatusCode: status, Header: http.Header{"Strict-Transport-Security": []string{"max-age=31536000"}},
			Body: io.NopCloser(strings.NewReader(body)), Request: request,
			TLS: &tls.ConnectionState{Version: tls.VersionTLS13, PeerCertificates: []*x509.Certificate{certificate}},
		}, nil
	})}
	collector := &DomainWebCollector{client: client}
	result := collector.Collect(context.Background(), models.Target{Type: models.TargetDomain, Value: "example.com"})
	report, ok := result.Data.(models.DomainWebReport)
	if !ok || !report.Reachable || report.Title != "Example Site" || report.Generator != "Hugo" || !report.TLS.Observed || !report.SecurityTXT.Present || !report.RobotsTXT.Present || !report.Sitemap.Present {
		t.Fatalf("dossiê web inesperado: %#v", result.Data)
	}
}

func TestDomainWebCollectorRejectsPrivateAddresses(t *testing.T) {
	private := []string{"127.0.0.1", "10.0.0.1", "192.168.1.1", "100.64.0.1", "::1", "fc00::1"}
	for _, raw := range private {
		if isPublicIP(net.ParseIP(raw)) {
			t.Fatalf("IP privado aceito: %s", raw)
		}
	}
	if !isPublicIP(net.ParseIP("1.1.1.1")) {
		t.Fatal("IP público deveria ser aceito")
	}
}

func TestSelectedHeadersLimitsOversizedPolicies(t *testing.T) {
	headers := selectedHeaders(http.Header{"Content-Security-Policy": []string{strings.Repeat("a", 1600)}})
	if len(headers["Content-Security-Policy"]) >= 1600 || !strings.Contains(headers["Content-Security-Policy"], "truncado") {
		t.Fatal("cabeçalho extenso deveria ser limitado para o relatório")
	}
}
