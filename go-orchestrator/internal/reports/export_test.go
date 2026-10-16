package reports

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/ovrride404/osint-orchestrator/internal/models"
)

func exportFixture() Document {
	now := time.Date(2026, 10, 16, 12, 0, 0, 0, time.UTC)
	return Document{
		SchemaVersion: "1.0", View: ViewTechnical, Title: "Relatório técnico",
		GeneratedAt:   now,
		Investigation: Investigation{ID: "job-1", Target: "example.com", TargetType: models.TargetDomain, Status: models.StatusDone, CreatedAt: now.Add(-time.Minute), UpdatedAt: now},
		Findings:      []Finding{{Type: "domain", Value: "example.com", State: models.EvidenceObserved, Confidence: .8, Sources: []string{"dns"}, ObservedAt: now}},
		DomainDNS:     &models.DomainDNSReport{Domain: "example.com", IPv4: []string{"93.184.216.34"}},
		Warnings:      []string{"revise os dados"},
	}
}

func TestRenderCSVNeutralizesSpreadsheetFormula(t *testing.T) {
	document := exportFixture()
	document.Findings[0].Value = "=HYPERLINK(\"https://example.com\")"
	var output bytes.Buffer
	if err := RenderCSV(document, &output); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(output.String(), "'=HYPERLINK") {
		t.Fatalf("valor perigoso não foi neutralizado: %s", output.String())
	}
}

func TestRenderSTIXProducesBundle(t *testing.T) {
	var output bytes.Buffer
	if err := RenderSTIX(exportFixture(), &output); err != nil {
		t.Fatal(err)
	}
	var bundle map[string]any
	if err := json.Unmarshal(output.Bytes(), &bundle); err != nil {
		t.Fatal(err)
	}
	if bundle["type"] != "bundle" || !strings.Contains(output.String(), "domain-name") {
		t.Fatalf("bundle STIX inesperado: %s", output.String())
	}
}

func TestRenderArchiveContainsManifestAndExports(t *testing.T) {
	var output bytes.Buffer
	if err := RenderArchive(exportFixture(), &output); err != nil {
		t.Fatal(err)
	}
	archive, err := zip.NewReader(bytes.NewReader(output.Bytes()), int64(output.Len()))
	if err != nil {
		t.Fatal(err)
	}
	names := make(map[string]bool)
	for _, file := range archive.File {
		names[file.Name] = true
	}
	for _, expected := range []string{"report.json", "report.md", "evidence.csv", "relations.csv", "stix-bundle.json", "manifest.sha256"} {
		if !names[expected] {
			t.Fatalf("arquivo ausente no pacote: %s", expected)
		}
	}
}
