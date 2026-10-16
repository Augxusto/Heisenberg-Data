package orchestrator

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/ovrride404/osint-orchestrator/internal/models"
)

func TestDomainRDAPCollectorKeepsOnlyRegistrationMetadata(t *testing.T) {
	client := &http.Client{Transport: roundTripFunc(func(request *http.Request) (*http.Response, error) {
		body := `{"services":[[["com"],["https://rdap.example/"]]]}`
		if strings.Contains(request.URL.Path, "/domain/") {
			body = `{
                "objectClassName":"domain","handle":"EXAMPLE-COM","status":["active"],
                "nameservers":[{"ldhName":"NS1.EXAMPLE.NET"}],
                "events":[{"eventAction":"registration","eventDate":"1995-08-14T04:00:00Z"}],
                "secureDNS":{"delegationSigned":true},
                "entities":[{"handle":"999","roles":["registrar"],"vcardArray":["vcard",[["fn",{},"text","Example Registrar"]]]},
                            {"handle":"PERSONAL","roles":["registrant"],"vcardArray":["vcard",[["fn",{},"text","Nome que não deve entrar"]]]}]
            }`
		}
		return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body)), Request: request}, nil
	})}
	collector := &DomainRDAPCollector{client: client, bootstrapURL: "https://bootstrap.example/dns.json"}
	result := collector.Collect(context.Background(), models.Target{Type: models.TargetDomain, Value: "example.com"})
	report, ok := result.Data.(models.DomainRegistrationReport)
	if !ok || !report.Found || report.Registrar != "Example Registrar" || report.RegistrarHandle != "999" || !report.DelegationSigned || len(report.Events) != 1 {
		t.Fatalf("relatório RDAP inesperado: %#v", result.Data)
	}
	if strings.Contains(strings.ToLower(report.Registrar), "nome que") {
		t.Fatal("dado pessoal de registrante não deveria ser mantido")
	}
}

func TestRDAPBaseURLReportsUnknownTLD(t *testing.T) {
	client := &http.Client{Transport: roundTripFunc(func(request *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(`{"services":[]}`)), Request: request}, nil
	})}
	collector := &DomainRDAPCollector{client: client, bootstrapURL: "https://bootstrap.example/dns.json"}
	if _, err := collector.rdapBaseURL(context.Background(), "example.unknown"); err == nil {
		t.Fatal("TLD sem serviço deveria retornar erro")
	}
}

func TestDomainRDAPCollectorFallsBackFromSubdomain(t *testing.T) {
	client := &http.Client{Transport: roundTripFunc(func(request *http.Request) (*http.Response, error) {
		status := http.StatusOK
		body := `{"services":[[["com"],["https://rdap.example/"]]]}`
		if strings.Contains(request.URL.Path, "/domain/sub.example.com") {
			status = http.StatusNotFound
			body = `{}`
		} else if strings.Contains(request.URL.Path, "/domain/example.com") {
			body = `{"objectClassName":"domain","handle":"EXAMPLE-COM"}`
		}
		return &http.Response{StatusCode: status, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body)), Request: request}, nil
	})}
	collector := &DomainRDAPCollector{client: client, bootstrapURL: "https://bootstrap.example/dns.json"}
	result := collector.Collect(context.Background(), models.Target{Type: models.TargetDomain, Value: "sub.example.com"})
	report := result.Data.(models.DomainRegistrationReport)
	if !report.Found || report.RegisteredDomain != "example.com" {
		t.Fatalf("fallback RDAP inesperado: %#v", report)
	}
}
