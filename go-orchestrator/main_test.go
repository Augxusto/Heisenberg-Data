package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/ovrride404/osint-orchestrator/internal/middleware"
	"github.com/ovrride404/osint-orchestrator/internal/models"
	"github.com/ovrride404/osint-orchestrator/internal/orchestrator"
	"github.com/ovrride404/osint-orchestrator/internal/reports"
)

func TestPollingDoesNotConsumeInvestigationRateLimit(t *testing.T) {
	handler := newMux(
		orchestrator.New(),
		middleware.NewRateLimiter(2, time.Minute),
	)

	start := func() int {
		req := httptest.NewRequest(http.MethodPost, "/investigate", strings.NewReader(`{"target":"@test-user"}`))
		req.RemoteAddr = "192.0.2.1:1234"
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, req)
		return response.Code
	}

	if status := start(); status != http.StatusAccepted {
		t.Fatalf("primeira investigação retornou %d", status)
	}
	for range 20 {
		req := httptest.NewRequest(http.MethodGet, "/investigate/inexistente/status", nil)
		req.RemoteAddr = "192.0.2.1:1234"
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, req)
		if response.Code != http.StatusNotFound {
			t.Fatalf("polling retornou %d; esperado 404", response.Code)
		}
	}
	if status := start(); status != http.StatusAccepted {
		t.Fatalf("polling consumiu a cota; segunda investigação retornou %d", status)
	}
	if status := start(); status != http.StatusTooManyRequests {
		t.Fatalf("terceira investigação retornou %d; esperado 429", status)
	}
}

func TestSourceStatusEndpointReturnsRegisteredSources(t *testing.T) {
	orch := orchestrator.New(orchestrator.NewCPFValidationCollector())
	handler := newMux(orch, middleware.NewRateLimiter(2, time.Minute))
	request := httptest.NewRequest(http.MethodGet, "/sources/status", nil)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("status das fontes retornou %d: %s", response.Code, response.Body.String())
	}
	var summary models.SourceHealthSummary
	if err := json.NewDecoder(response.Body).Decode(&summary); err != nil {
		t.Fatal(err)
	}
	if summary.Total != 1 || len(summary.Sources) != 1 {
		t.Fatalf("resumo inesperado: %+v", summary)
	}
	if summary.Sources[0].ID != "cpf_local_validation" || summary.Sources[0].State != models.SourceUnchecked {
		t.Fatalf("fonte inesperada: %+v", summary.Sources[0])
	}
}

func TestBuildTargetCreatesPersonWithContext(t *testing.T) {
	target, err := buildTarget(models.InvestigateRequest{
		Target: "João Augusto da Silva", TargetType: "name",
		Context: &models.PersonTarget{City: "São Paulo", Organization: "Acme"},
		Mode:    models.ModeGuided,
	})
	if err != nil {
		t.Fatal(err)
	}
	if target.Type != models.TargetPerson || target.Person == nil || target.Person.FullName != "João Augusto da Silva" || target.Mode != models.ModeGuided {
		t.Fatalf("alvo de pessoa inválido: %#v", target)
	}
}

func TestBuildTargetRejectsGuidedModeForNonPerson(t *testing.T) {
	_, err := buildTarget(models.InvestigateRequest{Target: "example.com", TargetType: "domain", Mode: models.ModeGuided})
	if err == nil {
		t.Fatal("guided mode should be limited to person searches")
	}
}

func TestBuildTargetRecognizesEmail(t *testing.T) {
	target, err := buildTarget(models.InvestigateRequest{Target: "person@example.com", TargetType: "email"})
	if err != nil {
		t.Fatal(err)
	}
	if target.Type != models.TargetEmail || target.Value != "person@example.com" {
		t.Fatalf("alvo de email inválido: %#v", target)
	}
}

func TestBuildTargetRejectsDisplayNameAsEmail(t *testing.T) {
	_, err := buildTarget(models.InvestigateRequest{Target: "Person <person@example.com>", TargetType: "email"})
	if err == nil {
		t.Fatal("email com display name deveria ser rejeitado")
	}
}

func TestBuildTargetNormalizesNumericAndAlphanumericCNPJ(t *testing.T) {
	for input, expected := range map[string]string{
		"19.131.243/0001-97": "19131243000197",
		"12.ABC.345/01DE-35": "12ABC34501DE35",
	} {
		target, err := buildTarget(models.InvestigateRequest{Target: input, TargetType: "cnpj"})
		if err != nil {
			t.Fatal(err)
		}
		if target.Type != models.TargetCNPJ || target.Value != expected {
			t.Fatalf("alvo = %+v", target)
		}
	}
}

func TestBuildTargetRejectsInvalidCNPJCheckDigits(t *testing.T) {
	if _, err := buildTarget(models.InvestigateRequest{Target: "19.131.243/0001-98", TargetType: "cnpj"}); err == nil {
		t.Fatal("CNPJ com DV inválido deveria ser rejeitado")
	}
}

func TestBuildTargetRequiresCPFConsentAndMasksValue(t *testing.T) {
	request := models.InvestigateRequest{Target: "529.982.247-25", TargetType: "cpf"}
	if _, err := buildTarget(request); err == nil {
		t.Fatal("CPF sem autorização deveria ser rejeitado")
	}
	request.CPFAuthorized = true
	target, err := buildTarget(request)
	if err != nil {
		t.Fatal(err)
	}
	if target.Type != models.TargetCPF || target.Value != "***.***.***-25" || target.SensitiveValue != "52998224725" {
		t.Fatalf("alvo de CPF inesperado: %#v", target)
	}
}

func TestCPFInvestigationEndToEndNeverReturnsFullNumber(t *testing.T) {
	orch := orchestrator.New(orchestrator.NewCPFValidationCollector())
	handler := newMux(orch, middleware.NewRateLimiter(2, time.Minute))
	body := `{"target":"529.982.247-25","target_type":"cpf","cpf_authorized":true}`
	request := httptest.NewRequest(http.MethodPost, "/investigate", strings.NewReader(body))
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusAccepted {
		t.Fatalf("criação retornou %d: %s", response.Code, response.Body.String())
	}
	var created map[string]string
	if err := json.NewDecoder(response.Body).Decode(&created); err != nil {
		t.Fatal(err)
	}
	jobID := created["job_id"]
	deadline := time.Now().Add(2 * time.Second)
	for {
		request = httptest.NewRequest(http.MethodGet, "/investigate/"+jobID+"/report", nil)
		response = httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		if response.Code != http.StatusOK {
			t.Fatalf("relatório retornou %d", response.Code)
		}
		if strings.Contains(response.Body.String(), "52998224725") || strings.Contains(response.Body.String(), "529.982.247-25") {
			t.Fatalf("CPF completo vazou no relatório: %s", response.Body.String())
		}
		var job models.Job
		if err := json.Unmarshal(response.Body.Bytes(), &job); err != nil {
			t.Fatal(err)
		}
		if job.Status == models.StatusDone {
			if job.Target != "***.***.***-25" || job.CPFReport == nil || !job.CPFReport.Valid || job.CPFReport.NetworkUse {
				t.Fatalf("relatório de CPF inesperado: %#v", job)
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("investigação de CPF não terminou")
		}
		time.Sleep(time.Millisecond)
	}

	request = httptest.NewRequest(http.MethodGet, "/investigate/"+jobID+"/export/json?view=technical", nil)
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK || strings.Contains(response.Body.String(), "52998224725") {
		t.Fatalf("exportação insegura (%d): %s", response.Code, response.Body.String())
	}

	request = httptest.NewRequest(http.MethodDelete, "/investigate/"+jobID, nil)
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusNoContent {
		t.Fatalf("exclusão retornou %d", response.Code)
	}
}

func TestInvestigateRejectsOversizedPersonContext(t *testing.T) {
	handler := newMux(orchestrator.New(), middleware.NewRateLimiter(2, time.Minute))
	body, _ := json.Marshal(models.InvestigateRequest{
		Target: "João Silva", TargetType: "name",
		Context: &models.PersonTarget{Usernames: []string{"a", "b", "c", "d", "e", "f"}},
	})
	req := httptest.NewRequest(http.MethodPost, "/investigate", strings.NewReader(string(body)))
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, req)
	if response.Code != http.StatusBadRequest {
		t.Fatalf("contexto excessivo retornou %d; esperado 400", response.Code)
	}
}

func TestCORSAllowsConfiguredLocalOriginsOnly(t *testing.T) {
	t.Setenv("CORS_ALLOW_ORIGIN", "http://localhost:5500,http://127.0.0.1:5500,null")
	handler := withCORS(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	for _, origin := range []string{"http://localhost:5500", "http://127.0.0.1:5500", "null"} {
		req := httptest.NewRequest(http.MethodOptions, "/investigate", nil)
		req.Header.Set("Origin", origin)
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, req)
		if got := response.Header().Get("Access-Control-Allow-Origin"); got != origin {
			t.Fatalf("origem %q deveria ser permitida; recebido %q", origin, got)
		}
		if got := response.Header().Get("Access-Control-Expose-Headers"); got != "Content-Disposition" {
			t.Fatalf("nome do arquivo exportado não foi exposto ao frontend: %q", got)
		}
	}

	req := httptest.NewRequest(http.MethodOptions, "/investigate", nil)
	req.Header.Set("Origin", "https://malicioso.example")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, req)
	if got := response.Header().Get("Access-Control-Allow-Origin"); got != "" {
		t.Fatalf("origem não configurada foi permitida: %q", got)
	}
}

func TestProductionRequiresSecureAPIKeyAndExplicitCORS(t *testing.T) {
	t.Setenv("APP_ENV", "production")
	t.Setenv("CORS_ALLOW_ORIGIN", "*")
	if err := validateProductionConfig(""); err == nil {
		t.Fatal("produção deveria rejeitar API key ausente")
	}
	if err := validateProductionConfig("troque-por-sua-chave"); err == nil {
		t.Fatal("produção deveria rejeitar a chave de exemplo")
	}

	t.Setenv("CORS_ALLOW_ORIGIN", "https://app.example.com")
	if err := validateProductionConfig("uma-chave-segura-com-32-caracteres"); err != nil {
		t.Fatalf("configuração segura foi rejeitada: %v", err)
	}
}

func TestJSONExportReturnsVersionedTechnicalReport(t *testing.T) {
	orch := orchestrator.New()
	job := orch.StartJob(models.Target{Type: models.TargetUsername, Value: "@test-user"})
	deadline := time.Now().Add(2 * time.Second)
	for {
		current, ok := orch.GetJob(job.ID)
		if ok && (current.Status == models.StatusDone || current.Status == models.StatusFailed) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("investigação não foi finalizada")
		}
		time.Sleep(time.Millisecond)
	}

	handler := newMux(orch, middleware.NewRateLimiter(2, time.Minute))
	req := httptest.NewRequest(http.MethodGet, "/investigate/"+job.ID+"/export/json?view=technical", nil)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, req)
	if response.Code != http.StatusOK {
		t.Fatalf("exportação retornou %d: %s", response.Code, response.Body.String())
	}
	if disposition := response.Header().Get("Content-Disposition"); !strings.Contains(disposition, ".json") {
		t.Fatalf("Content-Disposition = %q", disposition)
	}
	var document reports.Document
	if err := json.NewDecoder(response.Body).Decode(&document); err != nil {
		t.Fatal(err)
	}
	if document.SchemaVersion != "1.0" || document.View != reports.ViewTechnical || document.Investigation.ID != job.ID {
		t.Fatalf("relatório inesperado: %+v", document)
	}
}

func TestPDFExportReturnsAttachment(t *testing.T) {
	orch := orchestrator.New()
	job := orch.StartJob(models.Target{Type: models.TargetUsername, Value: "@test-user"})
	deadline := time.Now().Add(2 * time.Second)
	for {
		current, ok := orch.GetJob(job.ID)
		if ok && (current.Status == models.StatusDone || current.Status == models.StatusFailed) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("investigação não foi finalizada")
		}
		time.Sleep(time.Millisecond)
	}

	handler := newMux(orch, middleware.NewRateLimiter(2, time.Minute))
	req := httptest.NewRequest(http.MethodGet, "/investigate/"+job.ID+"/export/pdf?view=summary", nil)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, req)
	if response.Code != http.StatusOK {
		t.Fatalf("exportação retornou %d: %s", response.Code, response.Body.String())
	}
	if response.Header().Get("Content-Type") != "application/pdf" || !strings.Contains(response.Header().Get("Content-Disposition"), ".pdf") {
		t.Fatalf("headers inesperados: %+v", response.Header())
	}
	if !strings.HasPrefix(response.Body.String(), "%PDF-") {
		t.Fatal("resposta não contém um PDF")
	}
}

func TestDeleteInvestigationRemovesReport(t *testing.T) {
	orch := orchestrator.New()
	job := orch.StartJob(models.Target{Type: models.TargetDomain, Value: "example.com"})
	deadline := time.Now().Add(time.Second)
	for {
		current, ok := orch.GetJob(job.ID)
		if ok && current.Status == models.StatusDone {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("job não terminou")
		}
		time.Sleep(time.Millisecond)
	}

	handler := newMux(orch, middleware.NewRateLimiter(2, time.Minute))
	request := httptest.NewRequest(http.MethodDelete, "/investigate/"+job.ID, nil)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusNoContent {
		t.Fatalf("exclusão retornou %d: %s", response.Code, response.Body.String())
	}

	request = httptest.NewRequest(http.MethodGet, "/investigate/"+job.ID+"/report", nil)
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusNotFound {
		t.Fatalf("relatório excluído retornou %d", response.Code)
	}
}
