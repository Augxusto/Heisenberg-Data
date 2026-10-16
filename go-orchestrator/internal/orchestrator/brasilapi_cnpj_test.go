package orchestrator

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/ovrride404/osint-orchestrator/internal/models"
)

func TestBrasilAPICNPJCollectorMapsPublicBusinessData(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/19131243000197" {
			t.Fatalf("path = %q", r.URL.Path)
		}
		fmt.Fprint(w, `{
			"cnpj":"19131243000197","razao_social":"OPEN KNOWLEDGE BRASIL",
			"nome_fantasia":"REDE PELO CONHECIMENTO LIVRE","descricao_situacao_cadastral":"ATIVA",
			"data_situacao_cadastral":"2013-10-03","data_inicio_atividade":"2013-10-03",
			"descricao_identificador_matriz_filial":"MATRIZ","natureza_juridica":"Associação Privada",
			"porte":"DEMAIS","capital_social":1000,"cnae_fiscal":9430800,
			"cnae_fiscal_descricao":"Atividades de associações","descricao_tipo_de_logradouro":"AVENIDA",
			"logradouro":"PAULISTA","numero":"37","bairro":"BELA VISTA","municipio":"SAO PAULO",
			"uf":"SP","cep":"01311902","email":"public-contact@example.com",
			"qsa":[{"nome_socio":"Should Not Be Stored","cnpj_cpf_do_socio":"***000000**"}],
			"cnaes_secundarios":[{"codigo":6204000,"descricao":"Consultoria em tecnologia"}]
		}`)
	}))
	defer server.Close()
	collector := NewBrasilAPICNPJCollector()
	collector.baseURL = server.URL
	collector.client = server.Client()

	result := collector.Collect(context.Background(), models.Target{Type: models.TargetCNPJ, Value: "19.131.243/0001-97"})
	if result.Error != "" {
		t.Fatal(result.Error)
	}
	report, ok := result.Data.(models.CNPJReport)
	if !ok || report.Status != models.CNPJStatusFound {
		t.Fatalf("relatório = %#v", result.Data)
	}
	if report.LegalName != "OPEN KNOWLEDGE BRASIL" || report.Address.City != "SAO PAULO" || len(report.SecondaryActivities) != 1 {
		t.Fatalf("relatório inesperado: %+v", report)
	}
	if report.InstitutionalDomain != "example.com" {
		t.Fatalf("domínio institucional = %q", report.InstitutionalDomain)
	}
	for _, field := range []string{"cnpj", "legal_name", "registration_status", "primary_activity", "address", "institutional_domain"} {
		provenance, exists := report.Provenance[field]
		if !exists || provenance.Source != "brasilapi_cnpj" || provenance.URL == "" || provenance.ObservedAt.IsZero() {
			t.Fatalf("proveniência de %s = %+v", field, provenance)
		}
	}
}

func TestBrasilAPICNPJCollectorTreatsNotFoundAsValidEmptyReport(t *testing.T) {
	server := httptest.NewServer(http.NotFoundHandler())
	defer server.Close()
	collector := NewBrasilAPICNPJCollector()
	collector.baseURL = server.URL
	collector.client = server.Client()
	result := collector.Collect(context.Background(), models.Target{Type: models.TargetCNPJ, Value: "19131243000197"})
	report, ok := result.Data.(models.CNPJReport)
	if result.Error != "" || !ok || report.Status != models.CNPJStatusNotFound {
		t.Fatalf("resultado inesperado: %#v", result)
	}
}

func TestBrasilAPICNPJCollectorDoesNotDeriveFreeEmailProvider(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, `{"cnpj":"19131243000197","razao_social":"Example","email":"company@gmail.com"}`)
	}))
	defer server.Close()
	collector := NewBrasilAPICNPJCollector()
	collector.baseURL = server.URL
	collector.client = server.Client()
	result := collector.Collect(context.Background(), models.Target{Type: models.TargetCNPJ, Value: "19131243000197"})
	report := result.Data.(models.CNPJReport)
	if report.InstitutionalDomain != "" {
		t.Fatalf("provedor gratuito virou domínio institucional: %q", report.InstitutionalDomain)
	}
}
