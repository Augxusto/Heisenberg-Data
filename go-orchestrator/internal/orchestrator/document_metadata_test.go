package orchestrator

import (
	"archive/zip"
	"bytes"
	"net/url"
	"testing"

	"github.com/ovrride404/osint-orchestrator/internal/models"
)

func TestDocumentURLAllowedRestrictsFormatAndHost(t *testing.T) {
	allowed, _ := parseTestURL("https://docs.example.com/public/report.pdf")
	foreign, _ := parseTestURL("https://outside.test/report.pdf")
	executable, _ := parseTestURL("https://example.com/tool.exe")
	if !documentURLAllowed(allowed, "example.com") {
		t.Fatal("documento público do subdomínio deveria ser aceito")
	}
	if documentURLAllowed(foreign, "example.com") || documentURLAllowed(executable, "example.com") {
		t.Fatal("host externo ou formato executável não deve ser aceito")
	}
}

func TestApplyPDFMetadataAndIndicators(t *testing.T) {
	raw := `%PDF-1.7 /Title (Relatório público) /Author (Equipe OSINT) /Creator (LibreOffice) /CreationDate (D:20260102120000) contato@example.com https://example.com/politica`
	document := models.PublicDocument{}
	applyPDFMetadata(&document, raw)
	emails, domains, links := documentIndicators(raw)
	if document.Title != "Relatório público" || document.Author != "Equipe OSINT" || document.Creator != "LibreOffice" {
		t.Fatalf("metadados PDF inesperados: %#v", document)
	}
	if len(emails) != 1 || emails[0] != "contato@example.com" || len(domains) != 1 || domains[0] != "example.com" || len(links) != 1 {
		t.Fatalf("indicadores inesperados: %#v %#v %#v", emails, domains, links)
	}
}

func TestApplyOfficeMetadataReadsCoreProperties(t *testing.T) {
	var buffer bytes.Buffer
	writer := zip.NewWriter(&buffer)
	core, _ := writer.Create("docProps/core.xml")
	core.Write([]byte(`<cp:coreProperties xmlns:cp="x" xmlns:dc="y"><dc:title>Plano público</dc:title><dc:creator>Analista</dc:creator><cp:lastModifiedBy>Equipe</cp:lastModifiedBy></cp:coreProperties>`))
	body, _ := writer.Create("word/document.xml")
	body.Write([]byte(`<w:document xmlns:w="x"><w:t>contato@example.org https://example.org/info</w:t></w:document>`))
	writer.Close()

	document := models.PublicDocument{}
	searchable, err := applyOfficeMetadata(&document, buffer.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	if document.Title != "Plano público" || document.Author != "Analista" || document.Creator != "Equipe" {
		t.Fatalf("propriedades Office inesperadas: %#v", document)
	}
	emails, domains, _ := documentIndicators(searchable)
	if len(emails) != 1 || len(domains) != 1 || domains[0] != "example.org" {
		t.Fatalf("indicadores Office inesperados: %#v %#v", emails, domains)
	}
}

func parseTestURL(value string) (*url.URL, error) {
	return url.Parse(value)
}
