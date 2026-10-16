package reports

import (
	"fmt"
	"io"
	"sort"
	"strings"
	"time"

	"github.com/ovrride404/osint-orchestrator/internal/models"
	"github.com/phpdave11/gofpdf"
)

const (
	pageMargin = 16.0
	lineHeight = 5.0
)

type pdfRenderer struct {
	pdf      *gofpdf.Fpdf
	text     func(string) string
	document Document
}

// RenderPDF escreve uma representação humana do mesmo documento usado na
// exportação JSON. O renderer nunca recebe os payloads brutos dos collectors.
func RenderPDF(document Document, output io.Writer) error {
	pdf := gofpdf.New("P", "mm", "A4", "")
	pdf.SetMargins(pageMargin, 38, pageMargin)
	pdf.SetAutoPageBreak(true, 18)
	renderer := &pdfRenderer{
		pdf: pdf, text: pdf.UnicodeTranslatorFromDescriptor(""), document: document,
	}
	renderer.configureHeaderAndFooter()
	pdf.AddPage()
	renderer.render()
	return pdf.Output(output)
}

func (r *pdfRenderer) configureHeaderAndFooter() {
	r.pdf.SetHeaderFunc(func() {
		r.pdf.SetFillColor(12, 25, 45)
		r.pdf.Rect(0, 0, 210, 31, "F")
		r.pdf.SetXY(pageMargin, 8)
		r.pdf.SetTextColor(91, 214, 168)
		r.pdf.SetFont("Helvetica", "B", 10)
		r.pdf.CellFormat(0, 5, r.t("HEISENBERG DATA"), "", 1, "L", false, 0, "")
		r.pdf.SetX(pageMargin)
		r.pdf.SetTextColor(255, 255, 255)
		r.pdf.SetFont("Helvetica", "B", 17)
		r.pdf.CellFormat(145, 8, r.t(r.document.Title), "", 0, "L", false, 0, "")
		r.pdf.SetFillColor(32, 56, 79)
		r.pdf.SetFont("Helvetica", "B", 8)
		r.pdf.CellFormat(30, 8, r.t(pdfViewLabel(r.document.View)), "", 1, "C", true, 0, "")
		r.pdf.SetXY(pageMargin, 38)
	})
	r.pdf.SetFooterFunc(func() {
		r.pdf.SetY(-13)
		r.pdf.SetDrawColor(213, 220, 228)
		r.pdf.Line(pageMargin, r.pdf.GetY(), 194, r.pdf.GetY())
		r.pdf.SetY(-10)
		r.pdf.SetTextColor(91, 103, 116)
		r.pdf.SetFont("Helvetica", "", 7)
		generated := "Gerado em " + formatTime(r.document.GeneratedAt)
		r.pdf.CellFormat(150, 5, r.t(generated), "", 0, "L", false, 0, "")
		r.pdf.CellFormat(28, 5, r.t(fmt.Sprintf("Página %d", r.pdf.PageNo())), "", 0, "R", false, 0, "")
	})
}

func (r *pdfRenderer) render() {
	if r.document.View != ViewTechnical {
		r.renderVisual()
		return
	}
	r.renderTechnical()
}

func (r *pdfRenderer) renderTechnical() {
	r.lead()
	r.metrics()
	r.section("Escopo e cautelas")
	for _, warning := range r.document.Warnings {
		r.notice(warning)
	}
	r.specializedAnalysis()
	r.traceability()
	r.findings()
	if r.document.View == ViewTechnical {
		r.pivots()
		r.candidates()
		r.evidence()
		r.modules()
	}
	r.timeline()
	r.sources()
}

func (r *pdfRenderer) traceability() {
	if len(r.document.Coverage) == 0 && len(r.document.Findings) == 0 && len(r.document.Evidence) == 0 {
		return
	}
	r.section("Rastreabilidade e cobertura")
	confirmed, noResult, unavailable, unconfirmed := 0, 0, 0, 0
	for _, source := range r.document.Coverage {
		switch source.State {
		case models.SourceConfirmed:
			confirmed++
		case models.SourceNoResult:
			noResult++
		case models.SourceUnavailable:
			unavailable++
		default:
			unconfirmed++
		}
	}
	r.keyValue("Fontes consultadas", fmt.Sprintf("%d", len(r.document.Coverage)))
	r.keyValue("Cobertura", fmt.Sprintf("%d com resultado · %d sem resultado · %d indisponíveis · %d inconclusivas", confirmed, noResult, unavailable, unconfirmed))
	for _, source := range r.document.Coverage {
		detail := string(source.State)
		if source.DurationMS > 0 {
			detail += fmt.Sprintf(" · %d ms", source.DurationMS)
		}
		if source.ResultCount > 0 {
			detail += fmt.Sprintf(" · %d resultado(s)", source.ResultCount)
		}
		r.keyValue(firstNonEmpty(source.Label, source.ID), detail)
	}

	passports := make([]models.EvidencePassport, 0)
	for _, finding := range r.document.Findings {
		passports = append(passports, finding.Passports...)
	}
	for _, evidence := range r.document.Evidence {
		if evidence.Passport != nil {
			passports = append(passports, *evidence.Passport)
		}
	}
	if len(passports) == 0 {
		return
	}
	r.keyValue("Passaportes emitidos", fmt.Sprintf("%d", len(passports)))
	for _, passport := range passports {
		r.keep(23)
		r.keyValue(passport.ID, passport.EntityType+" · "+passport.EntityValue)
		r.keyValue("Origem", passport.Source)
		r.keyValue("SHA-256", passport.ContentSHA256)
		r.keyValue("Observado / revisar após", formatTime(passport.ObservedAt)+" · "+formatTime(passport.FreshUntil))
	}
}

func (r *pdfRenderer) renderVisual() {
	r.visualLead()
	r.visualConclusion()
	r.metrics()
	r.visualSpecializedAnalysis()
	r.visualFindings()
	r.visualCandidates()
	r.keep(35)
	r.section("Como interpretar")
	for index, warning := range r.document.Warnings {
		if index >= 3 {
			break
		}
		r.notice(warning)
	}
	r.visualSources()
}

func (r *pdfRenderer) visualLead() {
	r.pdf.SetTextColor(25, 39, 55)
	r.pdf.SetFont("Helvetica", "B", 14)
	r.pdf.CellFormat(0, 8, r.t("Visão geral"), "", 1, "L", false, 0, "")
	r.pdf.SetTextColor(72, 88, 103)
	r.pdf.SetFont("Helvetica", "", 9)
	r.pdf.MultiCell(0, 5, r.t("Este documento resume os resultados em linguagem simples. Ele não substitui a análise técnica nem confirma automaticamente uma identidade."), "", "L", false)
	r.pdf.Ln(3)
	r.keyValue("Consultado", r.document.Investigation.Target)
	r.keyValue("Tipo de busca", friendlyTargetType(string(r.document.Investigation.TargetType)))
	r.keyValue("Modo", investigationModeLabel(r.document.Investigation.Mode))
	r.keyValue("Concluído em", formatTime(r.document.Investigation.UpdatedAt))
	if r.document.Guided != nil && len(r.document.Guided.AppliedFilters) > 0 {
		r.keyValue("Filtros guiados", guidedFiltersLabel(r.document.Guided.AppliedFilters))
	}
}

func (r *pdfRenderer) visualConclusion() {
	title := "Nenhum achado confirmado"
	detail := "As fontes consultadas não produziram sinais suficientes para destacar neste resumo."
	fillR, fillG, fillB := 238, 243, 247
	textR, textG, textB := 55, 70, 82

	if r.document.CPFReport != nil && r.document.CPFReport.Valid {
		title = "CPF com dígitos verificadores válidos"
		detail = "A validação foi apenas matemática. A existência, a situação cadastral e a identidade do titular não foram confirmadas."
		fillR, fillG, fillB = 232, 246, 239
		textR, textG, textB = 26, 100, 72
	} else if r.document.CNPJReport != nil && r.document.CNPJReport.Status == "found" {
		title = "Cadastro empresarial localizado"
		detail = "Foram encontrados dados cadastrais públicos da empresa. Confira a data e a fonte antes de tomar decisões."
		fillR, fillG, fillB = 232, 246, 239
		textR, textG, textB = 26, 100, 72
	} else if r.document.BreachReport != nil && r.document.BreachReport.Count > 0 {
		title = "Exposição histórica encontrada"
		detail = "O email aparece em registros públicos de incidentes passados. Isso não significa que a conta esteja comprometida atualmente."
		fillR, fillG, fillB = 255, 244, 224
		textR, textG, textB = 132, 82, 20
	} else if r.document.Summary.FindingCount > 0 {
		title = "Sinais públicos encontrados"
		detail = "Os itens abaixo são possíveis relações encontradas em fontes públicas e precisam de revisão humana."
		fillR, fillG, fillB = 232, 246, 239
		textR, textG, textB = 26, 100, 72
	}

	r.keep(29)
	r.pdf.Ln(3)
	x, y := pageMargin, r.pdf.GetY()
	r.pdf.SetFillColor(fillR, fillG, fillB)
	r.pdf.SetDrawColor(fillR-10, fillG-10, fillB-10)
	r.pdf.Rect(x, y, 178, 25, "DF")
	r.pdf.SetXY(x+5, y+4)
	r.pdf.SetTextColor(textR, textG, textB)
	r.pdf.SetFont("Helvetica", "B", 11)
	r.pdf.CellFormat(168, 6, r.t(title), "", 1, "L", false, 0, "")
	r.pdf.SetX(x + 5)
	r.pdf.SetFont("Helvetica", "", 8)
	r.pdf.MultiCell(168, 4, r.t(detail), "", "L", false)
	r.pdf.SetY(y + 28)
}

func (r *pdfRenderer) visualSpecializedAnalysis() {
	if github := r.document.GitHub; github != nil && github.Found {
		r.section("GitHub")
		r.keyValue("Perfil", firstNonEmpty(github.Name, "@"+github.Username))
		r.keyValue("Conta", github.ProfileURL)
		r.keyValue("Desde", github.CreatedAt)
		r.keyValue("Repositórios públicos", fmt.Sprintf("%d", github.PublicRepos))
		r.keyValue("Organizações públicas", fmt.Sprintf("%d", len(github.Organizations)))
		r.keyValue("Commits verificados na amostra", fmt.Sprintf("%d", github.VerifiedCommits))
	}
	if dns := r.document.DomainDNS; dns != nil {
		r.section("Domínio")
		r.keyValue("Endereço", dns.Domain)
		r.keyValue("DNS", yesNo(dns.Resolved))
		r.keyValue("DNSSEC", dns.DNSSECStatus)
		if web := r.document.DomainWeb; web != nil {
			r.keyValue("Site", firstNonEmpty(web.FinalURL, "não acessível"))
			r.keyValue("HTTPS", yesNo(web.TLS.Observed))
		}
		if registration := r.document.DomainRDAP; registration != nil && registration.Found {
			r.keyValue("Registrar", firstNonEmpty(registration.Registrar, registration.RegistrarHandle))
		}
		if network := r.document.DomainNetwork; network != nil && len(network.ASNs) > 0 {
			r.keyValue("Rede", domainASNLabels(network.ASNs))
		}
		if history := r.document.DomainHistory; history != nil && len(history.URLs) > 0 {
			r.keyValue("Histórico público", fmt.Sprintf("%d URLs · %s a %s", len(history.URLs), formatTime(history.FirstSeen), formatTime(history.LastSeen)))
		}
		if documents := r.document.Documents; documents != nil && len(documents.Documents) > 0 {
			r.keyValue("Documentos públicos", fmt.Sprintf("%d arquivo(s) analisado(s)", len(documents.Documents)))
			for index, document := range documents.Documents {
				if index >= 4 {
					break
				}
				r.bullet(firstNonEmpty(document.Title, document.Filename) + " · " + strings.ToUpper(document.Format))
			}
		}
	}
	if cpf := r.document.CPFReport; cpf != nil {
		r.section("O que foi verificado")
		r.keyValue("CPF exibido", cpf.MaskedCPF)
		r.keyValue("Verificação", "Formato e dígitos verificadores")
		r.keyValue("Consulta em base externa", "Não realizada")
	}
	if company := r.document.CNPJReport; company != nil {
		r.section("Empresa")
		r.keyValue("Nome", firstNonEmpty(company.TradeName, company.LegalName))
		r.keyValue("CNPJ", company.FormattedCNPJ)
		r.keyValue("Situação cadastral", company.RegistrationStatus)
		r.keyValue("Atividade principal", company.PrimaryActivity.Description)
		r.keyValue("Site ou domínio", company.InstitutionalDomain)
	}
	if analysis := r.document.EmailAnalysis; analysis != nil {
		r.section("Email")
		r.keyValue("Endereço analisado", analysis.Normalized)
		r.keyValue("Domínio", analysis.Domain)
		r.keyValue("Pode receber mensagens", yesNo(analysis.ReceivesEmail))
	}
	if breach := r.document.BreachReport; breach != nil {
		r.keyValue("Incidentes públicos conhecidos", fmt.Sprintf("%d", breach.Count))
		for index, item := range breach.Breaches {
			if index >= 5 {
				break
			}
			r.bullet(firstNonEmpty(item.Title, item.Name) + " - " + item.BreachDate)
		}
	}
}

func (r *pdfRenderer) visualFindings() {
	r.section("Principais resultados")
	if len(r.document.Findings) == 0 {
		r.empty("Nenhum resultado adicional foi encontrado.")
		return
	}
	for _, finding := range r.document.Findings {
		r.keep(17)
		r.pdf.SetTextColor(28, 42, 56)
		r.pdf.SetFont("Helvetica", "B", 9)
		r.pdf.MultiCell(0, 5, r.t(finding.Value), "", "L", false)
		r.pdf.SetTextColor(77, 91, 104)
		r.pdf.SetFont("Helvetica", "", 8)
		line := friendlyFindingType(finding.Type) + " - confiança " + finding.ConfidenceLabel
		r.pdf.MultiCell(0, 4, r.t(line), "", "L", false)
		if finding.ConfidenceWarning != "" {
			r.inlineWarning(finding.ConfidenceWarning)
		}
		r.pdf.Ln(2)
	}
}

func (r *pdfRenderer) visualCandidates() {
	if len(r.document.Candidates) == 0 {
		return
	}
	r.section("Possíveis correspondências")
	for _, candidate := range r.document.Candidates {
		r.keyValue(candidate.DisplayName, fmt.Sprintf("%.0f%% compatível · %s", candidate.Score*100, candidateAssessmentLabel(candidate.Assessment)))
		if candidate.AssessmentReason != "" {
			r.pdf.SetTextColor(72, 88, 103)
			r.pdf.SetFont("Helvetica", "", 8)
			r.pdf.MultiCell(0, 4, r.t(candidate.AssessmentReason), "", "L", false)
		}
		if len(candidate.Contradictions) > 0 {
			r.inlineWarning("Há informações contraditórias; revise antes de concluir.")
		}
	}
}

func (r *pdfRenderer) visualSources() {
	r.section("Origem das informações")
	if len(r.document.Sources) == 0 {
		r.empty("Nenhum link público foi registrado.")
		return
	}
	r.pdf.SetTextColor(72, 88, 103)
	r.pdf.SetFont("Helvetica", "", 8)
	r.pdf.MultiCell(0, 5, r.t(fmt.Sprintf("Foram registradas %d fontes públicas. As principais são:", len(r.document.Sources))), "", "L", false)
	for index, source := range r.document.Sources {
		if index >= 6 {
			break
		}
		r.bullet(source.Name)
	}
}

func friendlyTargetType(value string) string {
	labels := map[string]string{
		"cpf": "CPF", "cnpj": "CNPJ", "email": "Email", "person": "Pessoa",
		"username": "Nome de usuário", "identifier": "Identificador", "domain": "Domínio ou site",
	}
	if label := labels[value]; label != "" {
		return label
	}
	return value
}

func friendlyFindingType(value string) string {
	labels := map[string]string{
		"profile_url": "Perfil público", "username": "Nome de usuário", "username_candidate": "Possível nome de usuário",
		"domain": "Domínio observado no DNS", "cname": "Destino CNAME", "subdomain": "Endereço relacionado ao domínio", "email": "Email", "breach": "Exposição histórica",
		"ip_address": "Endereço IP", "mail_server": "Servidor de email", "name_server": "Servidor DNS", "website_url": "Site observado",
		"network_prefix": "Prefixo de rede", "asn": "Sistema autônomo",
	}
	if label := labels[value]; label != "" {
		return label
	}
	return "Informação pública"
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return value
		}
	}
	return "não informado"
}

func pdfViewLabel(view View) string {
	if view == ViewTechnical {
		return "TÉCNICO"
	}
	return "VISUAL"
}

func (r *pdfRenderer) pivots() {
	r.section("Controle de pivôs")
	r.keyValue("Profundidade", fmt.Sprintf("%d de %d", r.document.Pivots.DeepestLevel, r.document.Pivots.MaxDepth))
	r.keyValue("Orçamento", fmt.Sprintf("%d de %d alvos", r.document.Pivots.Scheduled, r.document.Pivots.TargetBudget))
	r.keyValue("Concluídos", fmt.Sprintf("%d", r.document.Pivots.Completed))
	skipped := r.document.Pivots.SkippedDuplicate + r.document.Pivots.SkippedBudget + r.document.Pivots.SkippedDepth
	if skipped > 0 {
		r.inlineWarning(fmt.Sprintf("%d alvos derivados foram descartados por duplicidade ou limite.", skipped))
	}
}

func (r *pdfRenderer) lead() {
	r.pdf.SetTextColor(25, 39, 55)
	r.pdf.SetFont("Helvetica", "B", 12)
	r.pdf.CellFormat(0, 7, r.t("Investigação"), "", 1, "L", false, 0, "")
	r.keyValue("Alvo", r.document.Investigation.Target)
	r.keyValue("Tipo", string(r.document.Investigation.TargetType))
	r.keyValue("Modo", investigationModeLabel(r.document.Investigation.Mode))
	if r.document.Guided != nil && len(r.document.Guided.AppliedFilters) > 0 {
		r.keyValue("Filtros guiados", guidedFiltersLabel(r.document.Guided.AppliedFilters))
	}
	r.keyValue("Status", string(r.document.Investigation.Status))
	r.keyValue("ID", r.document.Investigation.ID)
	r.pdf.Ln(2)
}

func (r *pdfRenderer) metrics() {
	items := []struct {
		label string
		value int
	}{
		{"Achados", r.document.Summary.FindingCount},
		{"Evidências", r.document.Summary.EvidenceCount},
		{"Fontes", r.document.Summary.SourceCount},
		{"Candidatos", r.document.Summary.CandidateCount},
		{"Vazamentos", r.document.Summary.BreachCount},
		{"Erros de fonte", r.document.Summary.ErrorCount},
	}
	startY := r.pdf.GetY()
	for index, item := range items {
		x := pageMargin + float64(index%3)*59.5
		y := startY + float64(index/3)*19
		r.pdf.SetXY(x, y)
		r.pdf.SetFillColor(241, 245, 249)
		r.pdf.SetDrawColor(220, 227, 235)
		r.pdf.Rect(x, y, 55.5, 16, "DF")
		r.pdf.SetXY(x+3, y+2)
		r.pdf.SetTextColor(16, 92, 77)
		r.pdf.SetFont("Helvetica", "B", 13)
		r.pdf.CellFormat(18, 6, fmt.Sprintf("%d", item.value), "", 0, "L", false, 0, "")
		r.pdf.SetTextColor(82, 96, 109)
		r.pdf.SetFont("Helvetica", "", 8)
		r.pdf.SetXY(x+3, y+9)
		r.pdf.CellFormat(49, 4, r.t(item.label), "", 0, "L", false, 0, "")
	}
	r.pdf.SetXY(pageMargin, startY+38)
}

func (r *pdfRenderer) specializedAnalysis() {
	if github := r.document.GitHub; github != nil {
		r.section("Inteligência pública do GitHub")
		r.keyValue("Perfil localizado", yesNo(github.Found))
		if github.Found {
			r.keyValue("Username", github.Username)
			r.keyValue("Nome público", github.Name)
			r.keyValue("Perfil", github.ProfileURL)
			r.keyValue("Conta criada", github.CreatedAt)
			r.keyValue("Conta atualizada", github.UpdatedAt)
			r.keyValue("Empresa / local", strings.Trim(strings.Join([]string{github.Company, github.Location}, " · "), " ·"))
			r.keyValue("Organizações públicas", githubOrganizationNames(github.Organizations))
			r.keyValue("Linguagens na amostra", githubLanguageSummary(github.Languages))
			r.keyValue("Chaves públicas", fmt.Sprintf("%d identificador(es)", len(github.Keys)))
			r.keyValue("Assinaturas na amostra", fmt.Sprintf("%d verificadas · %d não verificadas", github.VerifiedCommits, github.UnverifiedCommits))
			for index, repository := range github.Repositories {
				if index >= 10 {
					break
				}
				r.keyValue("Repositório", repository.FullName+" · "+repository.Language)
			}
			if len(github.ObservedErrors) > 0 {
				r.inlineWarning("Coleta parcial: " + strings.Join(github.ObservedErrors, " | "))
			}
			r.inlineWarning("Esses sinais públicos não confirmam por si só a identidade civil do titular.")
		}
	}
	if packages := r.document.Packages; packages != nil {
		r.section("Pacotes públicos")
		r.keyValue("Username consultado", packages.Username)
		for _, registry := range packages.Registries {
			r.keyValue(registry.Registry, fmt.Sprintf("%d pacote(s) · %s", registry.Count, registry.Status))
		}
		for _, pkg := range packages.Packages {
			label := pkg.Registry + " · " + pkg.Name
			detail := pkg.Version
			if pkg.Description != "" {
				detail += " · " + pkg.Description
			}
			r.keyValue(label, strings.Trim(detail, " ·"))
			if pkg.URL != "" {
				r.keyValue("Fonte", pkg.URL)
			}
		}
		if len(packages.ObservedErrors) > 0 {
			r.inlineWarning("Coleta parcial: " + strings.Join(packages.ObservedErrors, " | "))
		}
		r.inlineWarning("A associação ao mantenedor é um sinal de conta técnica e não confirma identidade civil.")
	}
	if stackOverflow := r.document.StackOverflow; stackOverflow != nil {
		r.section("Presença técnica no Stack Overflow")
		r.keyValue("Consulta", stackOverflow.Query)
		r.keyValue("Status", stackOverflow.Status)
		for _, profile := range stackOverflow.Profiles {
			r.keyValue("Perfil candidato", profile.DisplayName+" · "+profile.ProfileURL)
			r.keyValue("Correspondência", profile.MatchReason+fmt.Sprintf(" · %.0f%%", profile.Confidence*100))
			r.keyValue("Reputação / medalhas", fmt.Sprintf("%d · %d ouro · %d prata · %d bronze", profile.Reputation, profile.BadgesGold, profile.BadgesSilver, profile.BadgesBronze))
			if profile.WebsiteURL != "" {
				r.keyValue("Link declarado", profile.WebsiteURL)
			}
		}
		r.inlineWarning("Nome de exibição idêntico é apenas um candidato; um link público coincidente é um sinal mais forte, mas não confirma identidade civil.")
	}
	if dns := r.document.DomainDNS; dns != nil {
		r.section("Dossiê técnico do domínio")
		r.keyValue("Domínio", dns.Domain)
		r.keyValue("IPv4", strings.Join(dns.IPv4, ", "))
		r.keyValue("IPv6", strings.Join(dns.IPv6, ", "))
		r.keyValue("CNAME", dns.CNAME)
		r.keyValue("DNS autoritativo", strings.Join(dns.NameServers, ", "))
		r.keyValue("DNSSEC", dns.DNSSECStatus)
		r.keyValue("SPF", strings.Join(dns.SPF, " | "))
		r.keyValue("DMARC", strings.Join(dns.DMARC, " | "))
		if web := r.document.DomainWeb; web != nil {
			r.keyValue("URL final", web.FinalURL)
			r.keyValue("HTTP", fmt.Sprintf("%d", web.HTTPStatus))
			r.keyValue("Título", web.Title)
			if web.TLS.Observed {
				r.keyValue("TLS", web.TLS.Version+" · "+web.TLS.Issuer)
				r.keyValue("Certificado válido até", formatTime(web.TLS.ValidTo))
			}
			r.keyValue("security.txt", yesNo(web.SecurityTXT.Present))
			r.keyValue("robots.txt", yesNo(web.RobotsTXT.Present))
			r.keyValue("sitemap.xml", yesNo(web.Sitemap.Present))
		}
		if registration := r.document.DomainRDAP; registration != nil {
			r.keyValue("RDAP localizado", yesNo(registration.Found))
			r.keyValue("Domínio registrado", registration.RegisteredDomain)
			r.keyValue("Registrar", firstNonEmpty(registration.Registrar, registration.RegistrarHandle))
			r.keyValue("Status RDAP", strings.Join(registration.Statuses, ", "))
			r.keyValue("Delegação assinada", yesNo(registration.DelegationSigned))
			for _, event := range registration.Events {
				r.keyValue("RDAP · "+event.Action, formatTime(event.Date))
			}
		}
		if network := r.document.DomainNetwork; network != nil {
			for _, address := range network.Addresses {
				r.keyValue(address.Address, address.Prefix+" · "+domainASNNumbers(address.ASNs))
			}
			for _, asn := range network.ASNs {
				r.keyValue(fmt.Sprintf("AS%d", asn.Number), firstNonEmpty(asn.Holder, asn.Description))
			}
		}
		if history := r.document.DomainHistory; history != nil {
			r.section("Histórico público do domínio")
			r.keyValue("Primeira na amostra", formatTime(history.FirstSeen))
			r.keyValue("Última na amostra", formatTime(history.LastSeen))
			r.keyValue("URLs indexadas", fmt.Sprintf("%d", len(history.URLs)))
			r.keyValue("Hosts históricos", strings.Join(history.HistoricalHosts, ", "))
			for index, item := range history.URLs {
				if index >= 20 {
					break
				}
				r.keyValue(formatTime(item.LastSeen), item.URL+" · "+strings.Join(item.Sources, ", "))
			}
			if len(history.ObservedErrors) > 0 {
				r.inlineWarning("Falhas parciais: " + strings.Join(history.ObservedErrors, " | "))
			}
			r.inlineWarning("Uma observação no índice de arquivo não confirma que a URL ainda esteja ativa.")
		}
		if documents := r.document.Documents; documents != nil {
			r.section("Metadados de documentos públicos")
			r.keyValue("Candidatos observados", fmt.Sprintf("%d", documents.CandidateCount))
			r.keyValue("Arquivos analisados", fmt.Sprintf("%d", len(documents.Documents)))
			for _, document := range documents.Documents {
				r.keep(34)
				r.keyValue("Arquivo", firstNonEmpty(document.Title, document.Filename))
				r.keyValue("URL", document.URL)
				r.keyValue("Formato / tamanho", strings.ToUpper(document.Format)+" · "+fmt.Sprintf("%d bytes", document.Size))
				r.keyValue("Autor declarado", document.Author)
				r.keyValue("Criador / produtor", strings.Trim(strings.Join([]string{document.Creator, document.Producer}, " · "), " ·"))
				r.keyValue("Criado / modificado", strings.Trim(strings.Join([]string{document.CreatedAt, document.ModifiedAt}, " · "), " ·"))
				r.keyValue("Emails públicos", strings.Join(document.Emails, ", "))
				r.keyValue("Domínios citados", strings.Join(document.Domains, ", "))
				r.keyValue("SHA-256", document.SHA256)
			}
			if len(documents.ObservedErrors) > 0 {
				r.inlineWarning("Falhas parciais: " + strings.Join(documents.ObservedErrors, " | "))
			}
			r.inlineWarning("Campos de autoria e datas são declarados pelo arquivo e não comprovam autoria real.")
		}
	}
	if cpf := r.document.CPFReport; cpf != nil {
		r.section("Validação local de CPF")
		r.keyValue("CPF", cpf.MaskedCPF)
		r.keyValue("Dígitos verificadores", yesNo(cpf.Valid))
		r.keyValue("Consulta externa", yesNo(cpf.NetworkUse))
		r.inlineWarning("A validade matemática não confirma existência, situação cadastral ou identidade.")
	}
	if analysis := r.document.EmailAnalysis; analysis != nil {
		r.section("Análise do email")
		r.keyValue("Normalizado", analysis.Normalized)
		r.keyValue("Domínio", analysis.Domain+" ("+analysis.DomainType+")")
		r.keyValue("Recebe email", yesNo(analysis.ReceivesEmail)+" - DNS: "+analysis.MXStatus)
		r.keyValue("Pivô sugerido", analysis.SuggestedPivot)
	}
	if len(r.document.EmailProfiles) > 0 {
		r.section("Associações públicas do email")
		for _, profile := range r.document.EmailProfiles {
			label := profile.DisplayName
			if label == "" {
				label = profile.Username
			}
			if label == "" {
				label = profile.ProfileURL
			}
			r.pdf.SetTextColor(24, 39, 56)
			r.pdf.SetFont("Helvetica", "B", 9)
			r.pdf.MultiCell(0, lineHeight, r.t(label), "", "L", false)
			scores := fmt.Sprintf("%s | email-conta %.0f%% | conta-pessoa %.0f%%", profile.Source, profile.EmailAccountScore*100, profile.AccountPersonScore*100)
			r.pdf.SetTextColor(72, 88, 103)
			r.pdf.SetFont("Helvetica", "", 8)
			r.pdf.MultiCell(0, 4, r.t(scores), "", "L", false)
			r.pdf.Ln(1)
		}
	}
	if breach := r.document.BreachReport; breach != nil {
		r.section("Exposição histórica conhecida")
		r.keyValue("Fonte", breach.Source)
		r.keyValue("Estado", string(breach.Status))
		for _, item := range breach.Breaches {
			r.bullet(item.Title + " - " + item.BreachDate)
		}
	}
	if company := r.document.CNPJReport; company != nil {
		r.section("Dados públicos da empresa")
		r.keyValue("CNPJ", company.FormattedCNPJ)
		r.keyValue("Razão social", company.LegalName)
		r.keyValue("Nome fantasia", company.TradeName)
		r.keyValue("Situação", company.RegistrationStatus)
		r.keyValue("Atividade principal", company.PrimaryActivity.Description)
		r.keyValue("Domínio institucional", company.InstitutionalDomain)
		if r.document.View == ViewTechnical && len(company.Provenance) > 0 {
			fields := make([]string, 0, len(company.Provenance))
			for field := range company.Provenance {
				fields = append(fields, field)
			}
			sort.Strings(fields)
			r.pdf.SetTextColor(72, 88, 103)
			r.pdf.SetFont("Helvetica", "", 7)
			for _, field := range fields {
				item := company.Provenance[field]
				r.pdf.MultiCell(0, 4, r.t(fmt.Sprintf("%s: %s, observado em %s", field, item.Source, formatTime(item.ObservedAt))), "", "L", false)
			}
		}
	}
}

func domainASNNumbers(values []uint32) string {
	items := make([]string, 0, len(values))
	for _, value := range values {
		items = append(items, fmt.Sprintf("AS%d", value))
	}
	return strings.Join(items, ", ")
}

func githubOrganizationNames(values []models.GitHubOrganization) string {
	items := make([]string, 0, len(values))
	for _, value := range values {
		if value.Login != "" {
			items = append(items, value.Login)
		}
	}
	return strings.Join(items, ", ")
}

func githubLanguageSummary(values map[string]int) string {
	type languageCount struct {
		name  string
		count int
	}
	items := make([]languageCount, 0, len(values))
	for name, count := range values {
		items = append(items, languageCount{name: name, count: count})
	}
	sort.SliceStable(items, func(i, j int) bool {
		return items[i].count > items[j].count || (items[i].count == items[j].count && items[i].name < items[j].name)
	})
	parts := make([]string, 0, len(items))
	for _, item := range items {
		parts = append(parts, fmt.Sprintf("%s (%d)", item.name, item.count))
	}
	return strings.Join(parts, ", ")
}

func domainASNLabels(values []models.DomainASN) string {
	items := make([]string, 0, len(values))
	for _, value := range values {
		label := fmt.Sprintf("AS%d", value.Number)
		if value.Holder != "" {
			label += " · " + value.Holder
		}
		items = append(items, label)
	}
	return strings.Join(items, "; ")
}

func (r *pdfRenderer) findings() {
	r.section("Achados")
	if len(r.document.Findings) == 0 {
		r.empty("Nenhum achado normalizado foi produzido.")
		return
	}
	for _, finding := range r.document.Findings {
		r.keep(19)
		r.pdf.SetTextColor(24, 39, 56)
		r.pdf.SetFont("Helvetica", "B", 9)
		r.pdf.MultiCell(0, lineHeight, r.t(finding.Value), "", "L", false)
		r.pdf.SetTextColor(72, 88, 103)
		r.pdf.SetFont("Helvetica", "", 8)
		meta := fmt.Sprintf("%s | estado %s | confiança %s (%.0f%%) | fontes: %s", finding.Type, finding.State, finding.ConfidenceLabel, finding.Confidence*100, strings.Join(finding.Sources, ", "))
		r.pdf.MultiCell(0, 4, r.t(meta), "", "L", false)
		if finding.ConfidenceWarning != "" {
			r.inlineWarning(finding.ConfidenceWarning)
		}
		r.pdf.Ln(2)
	}
}

func (r *pdfRenderer) candidates() {
	r.section("Candidatos correlacionados")
	if len(r.document.Candidates) == 0 {
		r.empty("Nenhum candidato foi correlacionado.")
		return
	}
	for _, candidate := range r.document.Candidates {
		r.keep(24)
		r.pdf.SetTextColor(24, 39, 56)
		r.pdf.SetFont("Helvetica", "B", 9)
		r.pdf.CellFormat(0, 5, r.t(fmt.Sprintf("%s - compatibilidade %.0f%%", candidate.DisplayName, candidate.Score*100)), "", 1, "L", false, 0, "")
		r.keyValue("Avaliação", candidateAssessmentLabel(candidate.Assessment)+" · "+candidate.AssessmentReason)
		r.keyValue("Regra de score", candidate.ScoreVersion)
		for _, reason := range candidate.ScoreReasons {
			r.keyValue(reason.Label, fmt.Sprintf("%+.0f · %s", reason.Points, reason.Detail))
		}
		if len(candidate.Contradictions) > 0 {
			r.inlineWarning("Contradições: " + strings.Join(candidate.Contradictions, "; "))
		}
	}
}

func candidateAssessmentLabel(value string) string {
	switch value {
	case "supported_match":
		return "correspondência sustentada"
	case "possible_match":
		return "correspondência possível"
	default:
		return "indeterminado"
	}
}

func investigationModeLabel(mode models.InvestigationMode) string {
	if mode == models.ModeGuided {
		return "investigação guiada"
	}
	return "busca direta"
}

func guidedFiltersLabel(filters map[string][]string) string {
	keys := make([]string, 0, len(filters))
	for key := range filters {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, key := range keys {
		parts = append(parts, key+": "+strings.Join(filters[key], ", "))
	}
	return strings.Join(parts, " · ")
}

func (r *pdfRenderer) evidence() {
	r.section("Evidências")
	if len(r.document.Evidence) == 0 {
		r.empty("Nenhuma evidência adicional foi registrada.")
		return
	}
	for _, evidence := range r.document.Evidence {
		r.keep(16)
		r.pdf.SetTextColor(24, 39, 56)
		r.pdf.SetFont("Helvetica", "B", 9)
		title := evidence.Title
		if title == "" {
			title = evidence.URL
		}
		r.pdf.MultiCell(0, lineHeight, r.t(title), "", "L", false)
		r.pdf.SetTextColor(72, 88, 103)
		r.pdf.SetFont("Helvetica", "", 8)
		r.pdf.MultiCell(0, 4, r.t(fmt.Sprintf("%s | estado %s | confiabilidade %.0f%%", evidence.Source, evidence.State, evidence.Reliability*100)), "", "L", false)
		if evidence.Snippet != "" {
			r.pdf.MultiCell(0, 4, r.t(evidence.Snippet), "", "L", false)
		}
		r.pdf.Ln(2)
	}
}

func (r *pdfRenderer) modules() {
	r.section("Estado das fontes")
	if len(r.document.Modules) == 0 {
		r.empty("Nenhum módulo foi registrado.")
		return
	}
	for _, module := range r.document.Modules {
		line := module.Source + " - " + module.Status
		if module.Error != "" {
			line += ": " + module.Error
		}
		r.bullet(line)
	}
}

func (r *pdfRenderer) timeline() {
	r.section("Linha do tempo")
	if len(r.document.Timeline) == 0 {
		r.empty("Nenhuma data pública foi observada para este alvo.")
		return
	}
	for _, event := range r.document.Timeline {
		prefix := formatTimelineEventTime(event)
		if event.Source != "" {
			prefix += " | " + event.Source
		}
		r.bullet(prefix + " - " + event.Description)
	}
}

func formatTimelineEventTime(event TimelineEvent) string {
	if event.Meaning == "declared" || event.Meaning == "observed" || event.Meaning == "validity" {
		return event.At.Local().Format("02/01/2006")
	}
	return formatTime(event.At)
}

func (r *pdfRenderer) sources() {
	r.section("Fontes e links")
	if len(r.document.Sources) == 0 {
		r.empty("Nenhum link público foi registrado.")
		return
	}
	for _, source := range r.document.Sources {
		r.keep(14)
		r.pdf.SetTextColor(24, 39, 56)
		r.pdf.SetFont("Helvetica", "B", 8)
		r.pdf.CellFormat(0, 4, r.t(source.Name), "", 1, "L", false, 0, "")
		r.pdf.SetTextColor(25, 103, 153)
		r.pdf.SetFont("Helvetica", "U", 7)
		r.pdf.MultiCell(0, 4, r.t(source.URL), "", "L", false)
		r.pdf.SetFont("Helvetica", "", 7)
		r.pdf.CellFormat(0, 4, r.t("Abrir fonte"), "", 1, "L", false, 0, source.URL)
		r.pdf.Ln(1)
	}
}

func (r *pdfRenderer) section(title string) {
	r.keep(13)
	r.pdf.Ln(3)
	r.pdf.SetFillColor(226, 247, 239)
	r.pdf.SetTextColor(13, 91, 72)
	r.pdf.SetFont("Helvetica", "B", 10)
	r.pdf.CellFormat(0, 8, r.t(title), "", 1, "L", true, 0, "")
	r.pdf.Ln(2)
}

func (r *pdfRenderer) keyValue(label, value string) {
	if strings.TrimSpace(value) == "" {
		return
	}
	r.pdf.SetTextColor(74, 88, 103)
	r.pdf.SetFont("Helvetica", "B", 8)
	r.pdf.CellFormat(37, lineHeight, r.t(label), "", 0, "L", false, 0, "")
	r.pdf.SetTextColor(25, 39, 55)
	r.pdf.SetFont("Helvetica", "", 8)
	r.pdf.MultiCell(0, lineHeight, r.t(value), "", "L", false)
}

func (r *pdfRenderer) notice(message string) {
	r.keep(12)
	r.pdf.SetFillColor(255, 247, 225)
	r.pdf.SetTextColor(112, 76, 18)
	r.pdf.SetFont("Helvetica", "", 8)
	r.pdf.MultiCell(0, lineHeight, r.t("ATENÇÃO: "+message), "", "L", true)
	r.pdf.Ln(2)
}

func (r *pdfRenderer) inlineWarning(message string) {
	r.pdf.SetTextColor(145, 83, 18)
	r.pdf.SetFont("Helvetica", "I", 7)
	r.pdf.MultiCell(0, 4, r.t("Limitação: "+message), "", "L", false)
}

func (r *pdfRenderer) bullet(message string) {
	r.pdf.SetTextColor(35, 49, 64)
	r.pdf.SetFont("Helvetica", "", 8)
	r.pdf.MultiCell(0, lineHeight, r.t("- "+message), "", "L", false)
}

func (r *pdfRenderer) empty(message string) {
	r.pdf.SetTextColor(92, 104, 116)
	r.pdf.SetFont("Helvetica", "I", 8)
	r.pdf.MultiCell(0, lineHeight, r.t(message), "", "L", false)
}

func (r *pdfRenderer) keep(height float64) {
	_, pageHeight := r.pdf.GetPageSize()
	if r.pdf.GetY()+height > pageHeight-18 {
		r.pdf.AddPage()
	}
}

func (r *pdfRenderer) t(value string) string {
	return r.text(strings.TrimSpace(value))
}

func formatTime(value time.Time) string {
	if value.IsZero() {
		return "não informado"
	}
	return value.Local().Format("02/01/2006 15:04:05")
}

func yesNo(value bool) string {
	if value {
		return "sim"
	}
	return "não"
}
