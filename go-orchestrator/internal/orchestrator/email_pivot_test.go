package orchestrator

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/ovrride404/osint-orchestrator/internal/models"
)

type recordingCollector struct {
	name       string
	targetType models.TargetType
	result     any
	mu         sync.Mutex
	targets    []models.Target
}

func (c *recordingCollector) Name() string { return c.name }
func (c *recordingCollector) Supports(targetType models.TargetType) bool {
	return targetType == c.targetType
}
func (c *recordingCollector) Collect(_ context.Context, target models.Target) models.ModuleResult {
	c.mu.Lock()
	c.targets = append(c.targets, target)
	c.mu.Unlock()
	return models.ModuleResult{Source: c.name, Data: c.result, FetchedAt: time.Now()}
}

func TestEmailCorporatePivotRunsDomainCollectorsOnce(t *testing.T) {
	email := &recordingCollector{name: "analysis", targetType: models.TargetEmail, result: models.EmailAnalysis{
		Domain: "example.com", DomainType: emailDomainCorporate, MXStatus: "found", SuggestedPivot: "domain",
	}}
	domain := &recordingCollector{name: "crtsh", targetType: models.TargetDomain, result: []string{"www.example.com"}}
	orchestrator := NewWithConfig(Config{MaxConcurrentJobs: 1, JobTTL: time.Hour, JobTimeout: time.Second}, email, domain)
	created := orchestrator.StartJob(models.Target{Type: models.TargetEmail, Value: "person@example.com"})
	job := waitForCompletedJob(t, orchestrator, created.ID)

	if len(domain.targets) != 1 || domain.targets[0].Value != "example.com" {
		t.Fatalf("pivôs de domínio = %+v", domain.targets)
	}
	if job.Progress.Total != 2 || job.Progress.Checked != 2 {
		t.Fatalf("progresso = %+v", job.Progress)
	}
}

func TestEmailFreeProviderPivotUsesUsernameCandidate(t *testing.T) {
	analysis := models.EmailAnalysis{
		Domain: "gmail.com", DomainType: emailDomainFree, MXStatus: "found",
		UsernameCandidate: "person", SuggestedPivot: "username",
	}
	targets := buildEmailPivotTargets(analysis)
	if len(targets) != 1 || targets[0].Type != models.TargetUsername || targets[0].Value != "person" {
		t.Fatalf("pivôs = %+v", targets)
	}
}

func TestEmailPivotStopsWhenMXIsMissing(t *testing.T) {
	analysis := models.EmailAnalysis{
		Domain: "example.com", MXStatus: "not_found", SuggestedPivot: "domain",
	}
	if targets := buildEmailPivotTargets(analysis); len(targets) != 0 {
		t.Fatalf("pivôs inesperados = %+v", targets)
	}
}

func TestEmailPivotAcceptsAddressFallback(t *testing.T) {
	analysis := models.EmailAnalysis{
		Domain: "example.com", DomainType: emailDomainCorporate, MXStatus: "address_fallback",
		ReceivesEmail: true, SuggestedPivot: "domain",
	}
	targets := buildEmailPivotTargets(analysis)
	if len(targets) != 1 || targets[0].Type != models.TargetDomain || targets[0].Value != "example.com" {
		t.Fatalf("pivô por fallback A/AAAA = %+v", targets)
	}
}

func waitForCompletedJob(t *testing.T, orchestrator *Orchestrator, id string) *models.Job {
	t.Helper()
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		job, ok := orchestrator.GetJob(id)
		if ok && (job.Status == models.StatusDone || job.Status == models.StatusFailed) {
			return job
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatal("job não terminou")
	return nil
}
