package orchestrator

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/ovrride404/osint-orchestrator/internal/models"
)

const defaultBrasilAPICNPJURL = "https://brasilapi.com.br/api/cnpj/v1"

type BrasilAPICNPJCollector struct {
	baseURL string
	client  *http.Client
}

func NewBrasilAPICNPJCollector() *BrasilAPICNPJCollector {
	return &BrasilAPICNPJCollector{
		baseURL: defaultBrasilAPICNPJURL,
		client:  &http.Client{Timeout: 20 * time.Second},
	}
}

func (c *BrasilAPICNPJCollector) Name() string { return "brasilapi_cnpj" }

func (c *BrasilAPICNPJCollector) Supports(targetType models.TargetType) bool {
	return targetType == models.TargetCNPJ
}

func (c *BrasilAPICNPJCollector) Collect(ctx context.Context, target models.Target) models.ModuleResult {
	result := models.ModuleResult{Source: c.Name(), FetchedAt: time.Now()}
	normalized, err := NormalizeCNPJ(target.Value)
	if err != nil {
		result.Error = err.Error()
		return result
	}
	report := models.CNPJReport{
		Status: models.CNPJStatusError, Source: c.Name(), CheckedAt: time.Now(),
		CNPJ: normalized, FormattedCNPJ: FormatCNPJ(normalized),
	}
	endpoint, err := url.JoinPath(strings.TrimRight(c.baseURL, "/"), normalized)
	if err != nil {
		result.Error = "endpoint de CNPJ inválido"
		result.Data = report
		return result
	}
	result.URL = endpoint
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		result.Error = err.Error()
		result.Data = report
		return result
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "Heisenberg-Data/1.0")
	resp, err := c.client.Do(req)
	if err != nil {
		result.Error = "BrasilAPI indisponível"
		report.Message = "Não foi possível consultar os dados empresariais."
		result.Data = report
		return result
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		report.Status = models.CNPJStatusNotFound
		report.Message = "CNPJ válido, mas não localizado na fonte consultada."
		result.Data = report
		return result
	}
	if resp.StatusCode == http.StatusTooManyRequests {
		result.Error = "limite da BrasilAPI atingido"
		report.Message = "O limite da fonte foi atingido. Tente novamente mais tarde."
		result.Data = report
		return result
	}
	if resp.StatusCode != http.StatusOK {
		result.Error = fmt.Sprintf("BrasilAPI retornou status %d", resp.StatusCode)
		report.Message = "A fonte não conseguiu concluir a consulta."
		result.Data = report
		return result
	}

	var payload brasilAPICNPJResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, 2<<20)).Decode(&payload); err != nil {
		result.Error = "resposta inválida da BrasilAPI"
		report.Message = "A fonte retornou dados em formato inesperado."
		result.Data = report
		return result
	}
	report.Status = models.CNPJStatusFound
	report.LegalName = strings.TrimSpace(payload.LegalName)
	report.TradeName = strings.TrimSpace(payload.TradeName)
	report.RegistrationStatus = strings.TrimSpace(payload.RegistrationStatus)
	report.StatusDate = dateOnly(payload.StatusDate)
	report.OpeningDate = dateOnly(payload.OpeningDate)
	report.BranchType = strings.TrimSpace(payload.BranchType)
	report.LegalNature = strings.TrimSpace(payload.LegalNature)
	report.CompanySize = strings.TrimSpace(payload.CompanySize)
	report.ShareCapital = payload.ShareCapital
	if email, normalizeErr := normalizeEmail(payload.Email); normalizeErr == nil && email.DomainType == emailDomainCorporate {
		report.InstitutionalDomain = email.Domain
	}
	report.PrimaryActivity = models.CNPJActivity{Code: payload.PrimaryActivityCode, Description: strings.TrimSpace(payload.PrimaryActivityDescription)}
	for _, activity := range payload.SecondaryActivities {
		report.SecondaryActivities = append(report.SecondaryActivities, models.CNPJActivity{
			Code: activity.Code, Description: strings.TrimSpace(activity.Description),
		})
	}
	report.Address = models.CNPJAddress{
		Street: strings.TrimSpace(strings.TrimSpace(payload.StreetType) + " " + strings.TrimSpace(payload.Street)),
		Number: strings.TrimSpace(payload.Number), Complement: strings.TrimSpace(payload.Complement),
		Neighborhood: strings.TrimSpace(payload.Neighborhood), City: strings.TrimSpace(payload.City),
		State: strings.TrimSpace(payload.State), PostalCode: strings.TrimSpace(payload.PostalCode),
	}
	report.Message = "Dados cadastrais públicos localizados."
	report.Provenance = buildCNPJProvenance(report, result.URL)
	result.Data = report
	return result
}

func buildCNPJProvenance(report models.CNPJReport, sourceURL string) map[string]models.FieldProvenance {
	provenance := make(map[string]models.FieldProvenance)
	add := func(field string, present bool) {
		if present {
			provenance[field] = models.FieldProvenance{Source: report.Source, URL: sourceURL, ObservedAt: report.CheckedAt}
		}
	}
	add("cnpj", report.CNPJ != "")
	add("legal_name", report.LegalName != "")
	add("trade_name", report.TradeName != "")
	add("registration_status", report.RegistrationStatus != "")
	add("status_date", report.StatusDate != "")
	add("opening_date", report.OpeningDate != "")
	add("branch_type", report.BranchType != "")
	add("legal_nature", report.LegalNature != "")
	add("company_size", report.CompanySize != "")
	add("institutional_domain", report.InstitutionalDomain != "")
	add("share_capital", report.ShareCapital != 0)
	add("primary_activity", report.PrimaryActivity.Code != 0 || report.PrimaryActivity.Description != "")
	add("secondary_activities", len(report.SecondaryActivities) > 0)
	add("address", report.Address.Street != "" || report.Address.City != "" || report.Address.PostalCode != "")
	return provenance
}

type brasilAPICNPJResponse struct {
	CNPJ                       string  `json:"cnpj"`
	LegalName                  string  `json:"razao_social"`
	TradeName                  string  `json:"nome_fantasia"`
	RegistrationStatus         string  `json:"descricao_situacao_cadastral"`
	StatusDate                 string  `json:"data_situacao_cadastral"`
	OpeningDate                string  `json:"data_inicio_atividade"`
	BranchType                 string  `json:"descricao_identificador_matriz_filial"`
	LegalNature                string  `json:"natureza_juridica"`
	CompanySize                string  `json:"porte"`
	ShareCapital               float64 `json:"capital_social"`
	Email                      string  `json:"email"`
	PrimaryActivityCode        int     `json:"cnae_fiscal"`
	PrimaryActivityDescription string  `json:"cnae_fiscal_descricao"`
	StreetType                 string  `json:"descricao_tipo_de_logradouro"`
	Street                     string  `json:"logradouro"`
	Number                     string  `json:"numero"`
	Complement                 string  `json:"complemento"`
	Neighborhood               string  `json:"bairro"`
	City                       string  `json:"municipio"`
	State                      string  `json:"uf"`
	PostalCode                 string  `json:"cep"`
	SecondaryActivities        []struct {
		Code        int    `json:"codigo"`
		Description string `json:"descricao"`
	} `json:"cnaes_secundarios"`
}
