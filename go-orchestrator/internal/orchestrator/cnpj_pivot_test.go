package orchestrator

import (
	"testing"
	"time"

	"github.com/ovrride404/osint-orchestrator/internal/models"
)

func TestCNPJInstitutionalDomainRunsCertificateTransparencyPivot(t *testing.T) {
	cnpj := &recordingCollector{name: "brasilapi_cnpj", targetType: models.TargetCNPJ, result: models.CNPJReport{
		Status: models.CNPJStatusFound, InstitutionalDomain: "example.com",
	}}
	domain := &recordingCollector{name: "certspotter", targetType: models.TargetDomain, result: []string{"portal.example.com"}}
	orchestrator := NewWithConfig(Config{MaxConcurrentJobs: 1, JobTTL: time.Hour, JobTimeout: time.Second}, cnpj, domain)
	created := orchestrator.StartJob(models.Target{Type: models.TargetCNPJ, Value: "19131243000197"})
	job := waitForCompletedJob(t, orchestrator, created.ID)

	if len(domain.targets) != 1 || domain.targets[0].Value != "example.com" {
		t.Fatalf("pivôs de domínio = %+v", domain.targets)
	}
	if job.Progress.Total != 2 || job.Progress.Checked != 2 {
		t.Fatalf("progresso = %+v", job.Progress)
	}
}
