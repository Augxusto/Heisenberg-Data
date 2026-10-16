package orchestrator

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/ovrride404/osint-orchestrator/internal/models"
)

func TestDomainNetworkCollectorLinksIPPrefixAndASN(t *testing.T) {
	client := &http.Client{Transport: roundTripFunc(func(request *http.Request) (*http.Response, error) {
		body := `{"status":"ok","data":{"asns":["13335"],"prefix":"1.1.1.0/24"}}`
		if strings.Contains(request.URL.Path, "as-overview") {
			body = `{"status":"ok","data":{"holder":"CLOUDFLARENET - Cloudflare, Inc.","announced":true,"block":{"name":"ARIN","desc":"Administered by ARIN"}}}`
		}
		return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body)), Request: request}, nil
	})}
	collector := &DomainNetworkCollector{
		resolver: fakeDomainResolver{hosts: []string{"1.1.1.1", "10.0.0.1"}},
		client:   client, baseURL: "https://stat.example/data",
	}
	result := collector.Collect(context.Background(), models.Target{Type: models.TargetDomain, Value: "example.com"})
	report, ok := result.Data.(models.DomainInfrastructureReport)
	if !ok || len(report.Addresses) != 1 || report.Addresses[0].Prefix != "1.1.1.0/24" || len(report.ASNs) != 1 || report.ASNs[0].Number != 13335 || report.ASNs[0].Holder == "" {
		t.Fatalf("infraestrutura inesperada: %#v", result.Data)
	}
}

func TestLimitPublicAddressesDeduplicatesAndCaps(t *testing.T) {
	values := limitPublicAddresses([]string{"1.1.1.1", "1.1.1.1", "10.0.0.1", "8.8.8.8"}, 1)
	if len(values) != 1 || values[0] != "1.1.1.1" {
		t.Fatalf("limite público inesperado: %#v", values)
	}
}
