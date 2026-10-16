package reports

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"
)

func RenderCSV(document Document, writer io.Writer) error {
	csvWriter := csv.NewWriter(writer)
	if err := csvWriter.Write([]string{"tipo", "valor", "estado", "confiança", "fontes", "observado_em", "passaporte_id", "sha256", "válido_até"}); err != nil {
		return err
	}
	for _, finding := range document.Findings {
		passportID, contentHash, freshUntil := "", "", ""
		if len(finding.Passports) > 0 {
			passportID = finding.Passports[0].ID
			contentHash = finding.Passports[0].ContentSHA256
			freshUntil = finding.Passports[0].FreshUntil.UTC().Format(time.RFC3339)
		}
		row := []string{
			finding.Type, finding.Value, string(finding.State), fmt.Sprintf("%.2f", finding.Confidence),
			strings.Join(finding.Sources, " | "), finding.ObservedAt.UTC().Format(time.RFC3339),
			passportID, contentHash, freshUntil,
		}
		for index := range row {
			row[index] = safeCSVCell(row[index])
		}
		if err := csvWriter.Write(row); err != nil {
			return err
		}
	}
	csvWriter.Flush()
	return csvWriter.Error()
}

func RenderRelationsCSV(document Document, writer io.Writer) error {
	type relation struct{ from, relation, to, source string }
	seen := make(map[string]relation)
	add := func(from, relationName, to, source string) {
		from, to = strings.TrimSpace(from), strings.TrimSpace(to)
		if from == "" || to == "" {
			return
		}
		item := relation{from: from, relation: relationName, to: to, source: source}
		seen[from+"\x00"+relationName+"\x00"+to+"\x00"+source] = item
	}
	if dns := document.DomainDNS; dns != nil {
		for _, address := range append(append([]string(nil), dns.IPv4...), dns.IPv6...) {
			add(dns.Domain, "resolve_para", address, "DNS")
		}
		if dns.CNAME != "" {
			add(dns.Domain, "aponta_via_cname", dns.CNAME, "DNS")
		}
	}
	if network := document.DomainNetwork; network != nil {
		for _, address := range network.Addresses {
			add(address.Address, "anunciado_no_prefixo", address.Prefix, "RIPEstat")
			for _, number := range address.ASNs {
				add(address.Address, "anunciado_por", fmt.Sprintf("AS%d", number), "RIPEstat")
			}
		}
	}
	if analysis := document.EmailAnalysis; analysis != nil {
		for _, profile := range document.EmailProfiles {
			add(analysis.Normalized, "associado_a_conta", profile.ProfileURL, profile.Source)
		}
	}
	if github := document.GitHub; github != nil && github.ProfileURL != "" {
		for _, organization := range github.Organizations {
			add(github.ProfileURL, "participa_de", organization.URL, "GitHub")
		}
		for _, repository := range github.Repositories {
			add(github.ProfileURL, "mantém_repositório", repository.URL, "GitHub")
		}
	}
	if packages := document.Packages; packages != nil {
		for _, item := range packages.Packages {
			add(document.Investigation.Target, "publicou_pacote", item.URL, item.Registry)
			add(item.URL, "repositório_declarado", item.RepositoryURL, item.Registry)
		}
	}
	if documents := document.Documents; documents != nil {
		for _, item := range documents.Documents {
			for _, email := range item.Emails {
				add(item.URL, "menciona_email", email, "metadados de documento")
			}
			for _, domain := range item.Domains {
				add(item.URL, "menciona_domínio", domain, "metadados de documento")
			}
		}
	}
	for _, finding := range document.Findings {
		for _, correlation := range finding.Correlations {
			for _, related := range correlation.RelatedValues {
				add(finding.Value, correlation.Kind, related, strings.Join(finding.Sources, " | "))
			}
		}
	}

	rows := make([]relation, 0, len(seen))
	for _, item := range seen {
		rows = append(rows, item)
	}
	sort.SliceStable(rows, func(i, j int) bool {
		if rows[i].from == rows[j].from {
			if rows[i].relation == rows[j].relation {
				return rows[i].to < rows[j].to
			}
			return rows[i].relation < rows[j].relation
		}
		return rows[i].from < rows[j].from
	})
	csvWriter := csv.NewWriter(writer)
	if err := csvWriter.Write([]string{"origem", "relação", "destino", "fonte"}); err != nil {
		return err
	}
	for _, item := range rows {
		row := []string{item.from, item.relation, item.to, item.source}
		for index := range row {
			row[index] = safeCSVCell(row[index])
		}
		if err := csvWriter.Write(row); err != nil {
			return err
		}
	}
	csvWriter.Flush()
	return csvWriter.Error()
}

func RenderMarkdown(document Document, writer io.Writer) error {
	var body strings.Builder
	body.WriteString("# " + document.Title + "\n\n")
	body.WriteString("- Alvo: `" + markdownInline(document.Investigation.Target) + "`\n")
	body.WriteString("- Tipo: " + string(document.Investigation.TargetType) + "\n")
	body.WriteString("- Gerado em: " + document.GeneratedAt.UTC().Format(time.RFC3339) + "\n")
	body.WriteString(fmt.Sprintf("- Achados: %d · fontes: %d · falhas: %d\n\n", document.Summary.FindingCount, document.Summary.SourceCount, document.Summary.ErrorCount))
	body.WriteString("## Achados\n\n")
	if len(document.Findings) == 0 {
		body.WriteString("Nenhum achado normalizado.\n\n")
	}
	for _, finding := range document.Findings {
		body.WriteString(fmt.Sprintf("- **%s:** `%s` — %s, %.0f%% — %s\n", finding.Type, markdownInline(finding.Value), finding.State, finding.Confidence*100, strings.Join(finding.Sources, ", ")))
	}
	if documents := document.Documents; documents != nil {
		body.WriteString("\n## Documentos públicos\n\n")
		for _, item := range documents.Documents {
			body.WriteString("### " + firstNonEmpty(item.Title, item.Filename) + "\n\n")
			body.WriteString("- URL: " + item.URL + "\n")
			body.WriteString("- Formato: " + strings.ToUpper(item.Format) + "\n")
			body.WriteString("- Autor declarado: " + firstNonEmpty(item.Author, "não informado") + "\n")
			body.WriteString("- SHA-256: `" + item.SHA256 + "`\n")
		}
	}
	body.WriteString("\n## Linha do tempo\n\n")
	for _, event := range document.Timeline {
		body.WriteString("- " + event.At.UTC().Format(time.RFC3339) + " — " + event.Description + "\n")
	}
	body.WriteString("\n## Avisos\n\n")
	for _, warning := range document.Warnings {
		body.WriteString("- " + warning + "\n")
	}
	_, err := io.WriteString(writer, body.String())
	return err
}

func RenderSTIX(document Document, writer io.Writer) error {
	type stixBundle struct {
		Type    string           `json:"type"`
		ID      string           `json:"id"`
		Objects []map[string]any `json:"objects"`
	}
	now := document.GeneratedAt.UTC().Format(time.RFC3339)
	producerID := "identity--" + uuid.NewSHA1(uuid.NameSpaceOID, []byte("heisenberg-data")).String()
	objects := []map[string]any{{
		"type": "identity", "spec_version": "2.1", "id": producerID,
		"created": now, "modified": now, "name": "Heisenberg Data", "identity_class": "system",
	}}
	var refs []string
	for _, finding := range document.Findings {
		kind, property := stixFindingType(finding.Type, finding.Value)
		identifier := kind + "--" + uuid.NewSHA1(uuid.NameSpaceOID, []byte(document.Investigation.ID+"\x00"+finding.Type+"\x00"+finding.Value)).String()
		object := map[string]any{"type": kind, "spec_version": "2.1", "id": identifier, property: finding.Value}
		if strings.HasPrefix(kind, "x-") {
			object["created"] = now
			object["modified"] = now
			object["created_by_ref"] = producerID
			object["x_heisenberg_state"] = finding.State
			object["x_heisenberg_confidence"] = finding.Confidence
		}
		objects = append(objects, object)
		refs = append(refs, identifier)
	}
	if len(refs) > 0 {
		observedID := "observed-data--" + uuid.NewSHA1(uuid.NameSpaceOID, []byte(document.Investigation.ID+"\x00observed")).String()
		objects = append(objects, map[string]any{
			"type": "observed-data", "spec_version": "2.1", "id": observedID,
			"created": now, "modified": now, "created_by_ref": producerID,
			"first_observed":  document.Investigation.CreatedAt.UTC().Format(time.RFC3339),
			"last_observed":   document.Investigation.UpdatedAt.UTC().Format(time.RFC3339),
			"number_observed": 1, "object_refs": refs,
		})
	}
	encoder := json.NewEncoder(writer)
	encoder.SetIndent("", "  ")
	return encoder.Encode(stixBundle{Type: "bundle", ID: "bundle--" + uuid.New().String(), Objects: objects})
}

func RenderArchive(document Document, writer io.Writer) error {
	files := make(map[string][]byte)
	jsonBody, err := json.MarshalIndent(document, "", "  ")
	if err != nil {
		return err
	}
	files["report.json"] = append(jsonBody, '\n')
	render := func(name string, fn func(Document, io.Writer) error) error {
		var buffer bytes.Buffer
		if err := fn(document, &buffer); err != nil {
			return err
		}
		files[name] = buffer.Bytes()
		return nil
	}
	if err := render("report.md", RenderMarkdown); err != nil {
		return err
	}
	if err := render("evidence.csv", RenderCSV); err != nil {
		return err
	}
	if err := render("relations.csv", RenderRelationsCSV); err != nil {
		return err
	}
	if err := render("stix-bundle.json", RenderSTIX); err != nil {
		return err
	}

	names := make([]string, 0, len(files))
	for name := range files {
		names = append(names, name)
	}
	sort.Strings(names)
	var manifest strings.Builder
	for _, name := range names {
		digest := sha256.Sum256(files[name])
		manifest.WriteString(hex.EncodeToString(digest[:]) + "  " + name + "\n")
	}
	files["manifest.sha256"] = []byte(manifest.String())

	archive := zip.NewWriter(writer)
	names = append(names, "manifest.sha256")
	for _, name := range names {
		entry, createErr := archive.Create(name)
		if createErr != nil {
			return createErr
		}
		if _, writeErr := entry.Write(files[name]); writeErr != nil {
			return writeErr
		}
	}
	return archive.Close()
}

func safeCSVCell(value string) string {
	trimmed := strings.TrimLeft(value, " \t\r\n")
	if trimmed != "" && strings.ContainsRune("=+-@", rune(trimmed[0])) {
		return "'" + value
	}
	return value
}

func markdownInline(value string) string {
	return strings.ReplaceAll(strings.ReplaceAll(value, "`", "'"), "\n", " ")
}

func stixFindingType(findingType, value string) (string, string) {
	switch findingType {
	case "domain", "subdomain", "email_domain":
		return "domain-name", "value"
	case "email":
		return "email-addr", "value"
	case "profile_url", "url":
		return "url", "value"
	case "ip":
		if parsed := net.ParseIP(value); parsed != nil && strings.Contains(value, ":") {
			return "ipv6-addr", "value"
		}
		return "ipv4-addr", "value"
	case "username":
		return "user-account", "account_login"
	default:
		return "x-heisenberg-observation", "x_heisenberg_value"
	}
}
