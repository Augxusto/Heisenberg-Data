package orchestrator

import (
	"context"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/ovrride/osint-orchestrator/internal/models"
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
}

func NewDNSDomainCollector() *DNSDomainCollector {
	return &DNSDomainCollector{resolver: net.DefaultResolver}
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

	report := models.DomainDNSReport{Domain: domain, Resolved: true, CheckedAt: checkedAt}
	if cname, cnameErr := c.resolver.LookupCNAME(ctx, domain); cnameErr == nil {
		cname = strings.TrimSuffix(normalizeHost(cname), ".")
		if cname != "" && cname != domain && allowedPublicDNSName(cname) {
			report.CNAME = cname
		}
	}
	result.Data = report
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
