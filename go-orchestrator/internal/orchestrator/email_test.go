package orchestrator

import (
	"context"
	"errors"
	"net"
	"reflect"
	"testing"
)

type fakeMXResolver struct {
	records []*net.MX
	err     error
}

func (r fakeMXResolver) LookupMX(context.Context, string) ([]*net.MX, error) {
	return r.records, r.err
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

func TestAnalyzeEmailTreatsMissingOrNullMXAsNotReceiving(t *testing.T) {
	for _, resolver := range []fakeMXResolver{
		{err: &net.DNSError{Err: "no such host", IsNotFound: true}},
		{records: []*net.MX{{Host: ".", Pref: 0}}},
	} {
		analysis, err := AnalyzeEmail(context.Background(), "person@example.com", resolver)
		if err != nil {
			t.Fatal(err)
		}
		if analysis.ReceivesEmail {
			t.Fatalf("domínio sem MX foi marcado como receptor: %+v", analysis)
		}
		if analysis.MXStatus != "not_found" {
			t.Fatalf("status MX = %q", analysis.MXStatus)
		}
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
