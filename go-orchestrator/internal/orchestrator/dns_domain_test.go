package orchestrator

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/ovrride404/osint-orchestrator/internal/models"
)

type fakeDomainResolver struct {
	hosts   []string
	hostErr error
	cname   string
}

func TestDNSDomainCollectorBuildsEmailSecurityPosture(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		name := r.URL.Query().Get("name")
		record := r.URL.Query().Get("type")
		response := map[string]any{"Status": 0, "AD": false, "Answer": []map[string]any{}}
		answer := func(recordType int, data string) {
			response["Answer"] = []map[string]any{{"type": recordType, "data": data}, {"type": 46, "data": "assinatura que deve ser ignorada"}}
		}
		switch {
		case record == "MX":
			answer(15, "10 mx.example.net.")
		case record == "NS":
			answer(2, "ns1.example.net.")
		case record == "TXT" && name == "example.com":
			answer(16, `"v=spf1 -all"`)
		case record == "TXT" && name == "_dmarc.example.com":
			answer(16, `"v=DMARC1; p=reject"`)
		case record == "DNSKEY":
			response["AD"] = true
			answer(48, "257 3 13 key")
		}
		w.Header().Set("Content-Type", "application/dns-json")
		json.NewEncoder(w).Encode(response)
	}))
	defer server.Close()

	collector := &DNSDomainCollector{
		resolver: fakeDomainResolver{hosts: []string{"203.0.113.10"}},
		client:   server.Client(), dohURL: server.URL,
	}
	result := collector.Collect(context.Background(), models.Target{Type: models.TargetDomain, Value: "example.com"})
	report, ok := result.Data.(models.DomainDNSReport)
	if !ok || len(report.MX) != 1 || len(report.SPF) != 1 || len(report.DMARC) != 1 || report.DNSSECStatus != "validado" {
		t.Fatalf("postura DNS inesperada: %#v", result.Data)
	}
}

func (r fakeDomainResolver) LookupHost(context.Context, string) ([]string, error) {
	return r.hosts, r.hostErr
}

func (r fakeDomainResolver) LookupCNAME(context.Context, string) (string, error) {
	return r.cname, nil
}

func TestDNSDomainCollectorConfirmsWildcardHostedDomain(t *testing.T) {
	collector := &DNSDomainCollector{resolver: fakeDomainResolver{
		hosts: []string{"76.76.21.21"}, cname: "cname.vercel-dns.com.",
	}}
	result := collector.Collect(context.Background(), models.Target{Type: models.TargetDomain, Value: "https://project.vercel.app/path"})
	report, ok := result.Data.(models.DomainDNSReport)
	if result.Error != "" || !ok || !report.Resolved || report.Domain != "project.vercel.app" || report.CNAME != "cname.vercel-dns.com" {
		t.Fatalf("resultado DNS inesperado: %#v", result)
	}
}

func TestDNSDomainCollectorRejectsUnresolvedAndPrivateNames(t *testing.T) {
	collector := &DNSDomainCollector{resolver: fakeDomainResolver{hostErr: errors.New("not found")}}
	if result := collector.Collect(context.Background(), models.Target{Type: models.TargetDomain, Value: "missing.example.com"}); result.Error == "" {
		t.Fatal("domínio não resolvido deveria retornar erro")
	}
	if allowedPublicDNSName("service.internal") || allowedPublicDNSName("127.0.0.1") {
		t.Fatal("nome privado ou IP literal não deveria ser consultado")
	}
}

func TestDNSDomainCollectorConfirmsGitHubPagesDomain(t *testing.T) {
	collector := &DNSDomainCollector{resolver: fakeDomainResolver{
		hosts: []string{"185.199.108.153"}, cname: "user.github.io.",
	}}
	result := collector.Collect(context.Background(), models.Target{Type: models.TargetDomain, Value: "user.github.io"})
	report, ok := result.Data.(models.DomainDNSReport)
	if result.Error != "" || !ok || !report.Resolved || report.Domain != "user.github.io" || report.CNAME != "" {
		t.Fatalf("resultado DNS inesperado para GitHub Pages: %#v", result)
	}
}
