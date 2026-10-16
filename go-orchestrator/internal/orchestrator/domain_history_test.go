package orchestrator

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/ovrride404/osint-orchestrator/internal/models"
)

func TestDomainHistoryCollectorAggregatesArchivesAndRejectsForeignHosts(t *testing.T) {
	client := &http.Client{Transport: roundTripFunc(func(request *http.Request) (*http.Response, error) {
		body := `[["timestamp","original","mimetype","statuscode"],["20010101000000","http://example.com/old","text/html","200"],["20020101000000","https://evil.test/","text/html","200"]]`
		if strings.Contains(request.URL.Path, "collinfo") {
			body = `[{"id":"CC-MAIN-2026-39","cdx-api":"https://index.example/CC-MAIN-2026-39-index"}]`
		} else if strings.Contains(request.URL.Host, "index.example") {
			body = "{\"url\":\"https://blog.example.com/post\",\"timestamp\":\"20260901000000\",\"mime\":\"text/html\",\"status\":\"200\"}\n"
		}
		return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body)), Request: request}, nil
	})}
	collector := &DomainHistoryCollector{client: client, waybackURL: "https://wayback.example/cdx", commonInfoURL: "https://index.example/collinfo.json", commonIndexCap: 1, waybackQueryCap: 1}
	result := collector.Collect(context.Background(), models.Target{Type: models.TargetDomain, Value: "example.com"})
	report, ok := result.Data.(models.DomainHistoryReport)
	if !ok || len(report.URLs) != 2 || len(report.HistoricalHosts) != 1 || report.HistoricalHosts[0] != "blog.example.com" {
		t.Fatalf("histórico inesperado: %#v", result.Data)
	}
	if report.FirstSeen.Year() != 2001 || report.LastSeen.Year() != 2026 || report.SourceCounts["Wayback Machine"] != 2 {
		t.Fatalf("datas ou contagens inesperadas: %#v", report)
	}
}

func TestHistoricalURLAllowedScopesToDomain(t *testing.T) {
	for _, value := range []string{"https://example.com/", "http://www.example.com/a", "https://deep.dev.example.com/x"} {
		if !historicalURLAllowed(value, "example.com") {
			t.Fatalf("deveria aceitar %s", value)
		}
	}
	for _, value := range []string{"https://example.com.evil.test/", "ftp://example.com/a", "https://user@example.com/"} {
		if historicalURLAllowed(value, "example.com") {
			t.Fatalf("não deveria aceitar %s", value)
		}
	}
}
