package orchestrator

import (
	"context"
	"errors"
	"net"
	"reflect"
	"testing"
)

type fakeMXResolver struct {
	records    []*net.MX
	err        error
	addresses  []net.IPAddr
	addressErr error
}

func (r fakeMXResolver) LookupMX(context.Context, string) ([]*net.MX, error) {
	return r.records, r.err
}

func (r fakeMXResolver) LookupIPAddr(context.Context, string) ([]net.IPAddr, error) {
	return r.addresses, r.addressErr
}

func TestNormalizeEmailPreservesOriginalAndCanonicalizesGmailComparison(t *testing.T) {
	analysis, err := normalizeEmail(" User.Name+tag@GoogleMail.com ")
	if err != nil {
		t.Fatal(err)
	}
	if analysis.Original != "User.Name+tag@GoogleMail.com" {
		t.Fatalf("original = %q", analysis.Original)
	}
	if analysis.Normalized != "user.name+tag@googlemail.com" {
		t.Fatalf("normalizado = %q", analysis.Normalized)
	}
	if analysis.ComparisonKey != "username@gmail.com" {
		t.Fatalf("chave de comparação = %q", analysis.ComparisonKey)
	}
	if analysis.UsernameCandidate != "username" || analysis.DomainType != emailDomainFree {
		t.Fatalf("classificação inesperada: %+v", analysis)
	}
}

func TestNormalizeEmailDoesNotAlterDotsOrTagsForOtherProviders(t *testing.T) {
	analysis, err := normalizeEmail("first.last+sales@example.com")
	if err != nil {
		t.Fatal(err)
	}
	if analysis.ComparisonKey != "first.last+sales@example.com" {
		t.Fatalf("chave de comparação = %q", analysis.ComparisonKey)
	}
	if analysis.UsernameCandidate != "" || analysis.DomainType != emailDomainCorporate || analysis.SuggestedPivot != "domain" {
		t.Fatalf("classificação inesperada: %+v", analysis)
	}
}

func TestAnalyzeEmailChecksAndSortsMXRecords(t *testing.T) {
	analysis, err := AnalyzeEmail(context.Background(), "person@example.com", fakeMXResolver{records: []*net.MX{
		{Host: "mx2.example.com.", Pref: 20},
		{Host: "mx1.example.com.", Pref: 10},
	}})
	if err != nil {
		t.Fatal(err)
	}
	if !analysis.ReceivesEmail || !reflect.DeepEqual(analysis.MXHosts, []string{"mx1.example.com", "mx2.example.com"}) {
		t.Fatalf("MX inesperado: %+v", analysis)
	}
}

func TestAnalyzeEmailTreatsMissingMXAndAddressAsNotReceiving(t *testing.T) {
	analysis, err := AnalyzeEmail(context.Background(), "person@example.com", fakeMXResolver{
		err:        &net.DNSError{Err: "no such host", IsNotFound: true},
		addressErr: &net.DNSError{Err: "no such host", IsNotFound: true},
	})
	if err != nil {
		t.Fatal(err)
	}
	if analysis.ReceivesEmail || analysis.MXStatus != "not_found" {
		t.Fatalf("domínio inexistente foi marcado como receptor: %+v", analysis)
	}
}

func TestAnalyzeEmailUsesAddressFallbackWhenMXIsMissing(t *testing.T) {
	analysis, err := AnalyzeEmail(context.Background(), "person@example.com", fakeMXResolver{
		err: &net.DNSError{Err: "no such host", IsNotFound: true},
		addresses: []net.IPAddr{
			{IP: net.ParseIP("203.0.113.20")},
			{IP: net.ParseIP("2001:db8::20")},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !analysis.ReceivesEmail || analysis.MXStatus != "address_fallback" {
		t.Fatalf("fallback A/AAAA não reconhecido: %+v", analysis)
	}
	if !reflect.DeepEqual(analysis.FallbackAddresses, []string{"2001:db8::20", "203.0.113.20"}) {
		t.Fatalf("endereços = %+v", analysis.FallbackAddresses)
	}
}

func TestAnalyzeEmailDoesNotUseAddressFallbackForNullMX(t *testing.T) {
	analysis, err := AnalyzeEmail(context.Background(), "person@example.com", fakeMXResolver{
		records:   []*net.MX{{Host: ".", Pref: 0}},
		addresses: []net.IPAddr{{IP: net.ParseIP("203.0.113.20")}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if analysis.ReceivesEmail || analysis.MXStatus != "null_mx" || len(analysis.FallbackAddresses) != 0 {
		t.Fatalf("null MX deveria impedir fallback: %+v", analysis)
	}
}

func TestAnalyzeEmailKeepsTransientDNSErrorDistinctFromMissingMX(t *testing.T) {
	analysis, err := AnalyzeEmail(context.Background(), "person@example.com", fakeMXResolver{err: errors.New("timeout")})
	if err != nil {
		t.Fatal(err)
	}
	if analysis.MXStatus != "error" || analysis.ReceivesEmail {
		t.Fatalf("estado inesperado: %+v", analysis)
	}
}

func TestDisposableDomainClassification(t *testing.T) {
	analysis, err := normalizeEmail("person@mailinator.com")
	if err != nil {
		t.Fatal(err)
	}
	if analysis.DomainType != emailDomainDisposable || analysis.SuggestedPivot != "username" {
		t.Fatalf("classificação inesperada: %+v", analysis)
	}
}

func TestPrivacyRelayDoesNotCreateIdentityPivot(t *testing.T) {
	for _, address := range []string{"random@duck.com", "shopping@custom.mozmail.com"} {
		analysis, err := normalizeEmail(address)
		if err != nil {
			t.Fatal(err)
		}
		if analysis.DomainType != emailDomainRelay || analysis.SuggestedPivot != "none" || analysis.UsernameCandidate != "" {
			t.Fatalf("relay %q classificado incorretamente: %+v", address, analysis)
		}
	}
}

func TestFunctionalMailboxDoesNotBecomeUsername(t *testing.T) {
	free, err := normalizeEmail("support@gmail.com")
	if err != nil {
		t.Fatal(err)
	}
	if free.UsernameCandidate != "" || free.SuggestedPivot != "none" {
		t.Fatalf("conta funcional gratuita gerou pivô: %+v", free)
	}

	corporate, err := normalizeEmail("contato@example.com")
	if err != nil {
		t.Fatal(err)
	}
	if corporate.UsernameCandidate != "" || corporate.SuggestedPivot != "domain" {
		t.Fatalf("conta funcional corporativa perdeu pivô de domínio: %+v", corporate)
	}
}
