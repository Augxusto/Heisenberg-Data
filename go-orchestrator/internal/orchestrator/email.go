package orchestrator

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/mail"
	"sort"
	"strings"
	"time"

	"github.com/ovrride404/osint-orchestrator/internal/models"
)

const (
	emailDomainCorporate  = "corporate"
	emailDomainFree       = "free_provider"
	emailDomainDisposable = "disposable"
	emailDomainRelay      = "privacy_relay"
)

var freeEmailDomains = map[string]struct{}{
	"gmail.com": {}, "googlemail.com": {}, "outlook.com": {}, "hotmail.com": {},
	"live.com": {}, "yahoo.com": {}, "yahoo.com.br": {}, "icloud.com": {},
	"me.com": {}, "proton.me": {}, "protonmail.com": {}, "aol.com": {},
	"gmx.com": {}, "gmx.net": {}, "zoho.com": {}, "uol.com.br": {}, "bol.com.br": {},
}

var disposableEmailDomains = map[string]struct{}{
	"10minutemail.com": {}, "guerrillamail.com": {}, "guerrillamailblock.com": {},
	"mailinator.com": {}, "maildrop.cc": {}, "temp-mail.org": {}, "tempmail.com": {},
	"trashmail.com": {}, "yopmail.com": {}, "sharklasers.com": {}, "dispostable.com": {},
}

var privacyRelayDomains = map[string]struct{}{
	"duck.com": {}, "mozmail.com": {},
}

var functionalLocalParts = map[string]struct{}{
	"admin": {}, "billing": {}, "contato": {}, "contact": {}, "financeiro": {},
	"hello": {}, "info": {}, "legal": {}, "marketing": {}, "noreply": {},
	"no-reply": {}, "privacy": {}, "rh": {}, "sales": {}, "security": {},
	"suporte": {}, "support": {}, "vendas": {}, "webmaster": {},
}

type mailResolver interface {
	LookupMX(context.Context, string) ([]*net.MX, error)
	LookupIPAddr(context.Context, string) ([]net.IPAddr, error)
}

type EmailAnalysisCollector struct {
	resolver mailResolver
}

func NewEmailAnalysisCollector() *EmailAnalysisCollector {
	return &EmailAnalysisCollector{resolver: net.DefaultResolver}
}

func (c *EmailAnalysisCollector) Name() string { return "email_analysis" }

func (c *EmailAnalysisCollector) Supports(targetType models.TargetType) bool {
	return targetType == models.TargetEmail
}

func (c *EmailAnalysisCollector) Collect(ctx context.Context, target models.Target) models.ModuleResult {
	result := models.ModuleResult{Source: c.Name(), FetchedAt: time.Now()}
	analysis, err := AnalyzeEmail(ctx, target.Value, c.resolver)
	if err != nil {
		result.Error = err.Error()
		return result
	}
	result.Data = analysis
	return result
}

func AnalyzeEmail(ctx context.Context, value string, resolver mailResolver) (models.EmailAnalysis, error) {
	analysis, err := normalizeEmail(value)
	if err != nil {
		return models.EmailAnalysis{}, err
	}

	mxRecords, err := resolver.LookupMX(ctx, analysis.Domain)
	shouldTryAddressFallback := false
	if err == nil {
		seen := make(map[string]struct{})
		for _, record := range mxRecords {
			host := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(record.Host)), ".")
			if strings.TrimSpace(record.Host) == "." {
				analysis.MXStatus = "null_mx"
				analysis.CheckedAt = time.Now()
				return analysis, nil
			}
			if host == "" {
				continue
			}
			if _, exists := seen[host]; exists {
				continue
			}
			seen[host] = struct{}{}
			analysis.MXHosts = append(analysis.MXHosts, host)
		}
		sort.Strings(analysis.MXHosts)
		shouldTryAddressFallback = len(analysis.MXHosts) == 0
	} else {
		var dnsError *net.DNSError
		if errors.As(err, &dnsError) && dnsError.IsNotFound {
			shouldTryAddressFallback = true
		} else {
			analysis.MXStatus = "error"
		}
	}
	if shouldTryAddressFallback {
		addresses, lookupErr := resolver.LookupIPAddr(ctx, analysis.Domain)
		if lookupErr == nil {
			seen := make(map[string]struct{})
			for _, address := range addresses {
				value := address.IP.String()
				if value == "<nil>" || value == "" {
					continue
				}
				if _, exists := seen[value]; exists {
					continue
				}
				seen[value] = struct{}{}
				analysis.FallbackAddresses = append(analysis.FallbackAddresses, value)
			}
			sort.Strings(analysis.FallbackAddresses)
			if len(analysis.FallbackAddresses) > 0 {
				analysis.MXStatus = "address_fallback"
			}
		} else {
			var dnsError *net.DNSError
			if !errors.As(lookupErr, &dnsError) || !dnsError.IsNotFound {
				analysis.MXStatus = "error"
			}
		}
	}
	analysis.ReceivesEmail = len(analysis.MXHosts) > 0 || len(analysis.FallbackAddresses) > 0
	if len(analysis.MXHosts) > 0 {
		analysis.MXStatus = "found"
	} else if len(analysis.FallbackAddresses) > 0 {
		analysis.MXStatus = "address_fallback"
	} else if analysis.MXStatus == "" {
		analysis.MXStatus = "not_found"
	}
	analysis.CheckedAt = time.Now()
	return analysis, nil
}

func normalizeEmail(value string) (models.EmailAnalysis, error) {
	original := strings.TrimSpace(value)
	address, err := mail.ParseAddress(original)
	if err != nil || address.Address != original {
		return models.EmailAnalysis{}, fmt.Errorf("email inválido")
	}
	normalizedAddress := strings.ToLower(address.Address)
	separator := strings.LastIndex(normalizedAddress, "@")
	if separator <= 0 || separator == len(normalizedAddress)-1 {
		return models.EmailAnalysis{}, fmt.Errorf("email inválido")
	}

	local, domain := normalizedAddress[:separator], strings.TrimSuffix(normalizedAddress[separator+1:], ".")
	comparisonLocal, comparisonDomain := local, domain
	if domain == "gmail.com" || domain == "googlemail.com" {
		comparisonDomain = "gmail.com"
		comparisonLocal = strings.SplitN(comparisonLocal, "+", 2)[0]
		comparisonLocal = strings.ReplaceAll(comparisonLocal, ".", "")
	}

	domainType := emailDomainCorporate
	pivot := "domain"
	if _, disposable := disposableEmailDomains[domain]; disposable {
		domainType = emailDomainDisposable
		pivot = "username"
	} else if _, free := freeEmailDomains[domain]; free {
		domainType = emailDomainFree
		pivot = "username"
	} else if isPrivacyRelayDomain(domain) {
		domainType = emailDomainRelay
		pivot = "none"
	}

	username := comparisonLocal
	if strings.ContainsAny(username, "+=%") {
		username = ""
	}
	functionalLocal := strings.SplitN(comparisonLocal, "+", 2)[0]
	if _, functional := functionalLocalParts[functionalLocal]; functional {
		username = ""
		if pivot == "username" {
			pivot = "none"
		}
	}
	if domainType == emailDomainRelay {
		username = ""
	}

	return models.EmailAnalysis{
		Original:          original,
		Normalized:        local + "@" + domain,
		ComparisonKey:     comparisonLocal + "@" + comparisonDomain,
		LocalPart:         local,
		Domain:            domain,
		DomainType:        domainType,
		UsernameCandidate: username,
		SuggestedPivot:    pivot,
	}, nil
}

func isPrivacyRelayDomain(domain string) bool {
	if _, exact := privacyRelayDomains[domain]; exact {
		return true
	}
	return strings.HasSuffix(domain, ".mozmail.com")
}
