package orchestrator

import (
	"context"
	"errors"
	"testing"

	"github.com/ovrride/osint-orchestrator/internal/models"
)

type fakeDomainResolver struct {
	hosts   []string
	hostErr error
	cname   string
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
