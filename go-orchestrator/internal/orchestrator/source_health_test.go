package orchestrator

import (
	"context"
	"testing"
	"time"

	"github.com/ovrride404/osint-orchestrator/internal/models"
)

type healthTestCollector struct {
	name   string
	result models.ModuleResult
}

func (c healthTestCollector) Name() string { return c.name }
func (c healthTestCollector) Supports(targetType models.TargetType) bool {
	return targetType == models.TargetDomain
}
func (c healthTestCollector) Collect(_ context.Context, _ models.Target) models.ModuleResult {
	return c.result
}

func TestSourceHealthStartsUncheckedAndRecordsSuccessfulEmptyResult(t *testing.T) {
	collector := healthTestCollector{name: "example_source", result: models.ModuleResult{
		Source: "example_source", Data: []models.Finding{}, FetchedAt: time.Now(),
	}}
	orch := New(collector)
	initial := orch.SourceHealth()
	if initial.Total != 1 || initial.Checked != 0 || initial.Sources[0].State != models.SourceUnchecked {
		t.Fatalf("unexpected initial health: %+v", initial)
	}

	job := orch.StartJob(models.Target{Type: models.TargetDomain, Value: "example.com"})
	waitForJob(t, orch, job.ID)
	health := orch.SourceHealth()
	if health.Checked != 1 || health.Online != 1 || health.Unavailable != 0 {
		t.Fatalf("unexpected health summary: %+v", health)
	}
	if health.Sources[0].State != models.SourceNoResult || health.Sources[0].Checks != 1 {
		t.Fatalf("unexpected source health: %+v", health.Sources[0])
	}
}

func TestSourceHealthRecordsUnavailableCollectorWithoutTargetData(t *testing.T) {
	collector := healthTestCollector{name: "offline_source", result: models.ModuleResult{
		Source: "offline_source", FetchedAt: time.Now(), Error: "timeout",
	}}
	orch := New(collector)
	job := orch.StartJob(models.Target{Type: models.TargetDomain, Value: "example.com"})
	waitForJob(t, orch, job.ID)
	health := orch.SourceHealth()
	if health.Unavailable != 1 || health.Online != 0 {
		t.Fatalf("unexpected health summary: %+v", health)
	}
	if health.Sources[0].Message != "timeout" || health.Sources[0].ConsecutiveFailures != 1 {
		t.Fatalf("unexpected unavailable source: %+v", health.Sources[0])
	}
}

func waitForJob(t *testing.T, orch *Orchestrator, id string) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		job, ok := orch.GetJob(id)
		if ok && (job.Status == models.StatusDone || job.Status == models.StatusFailed) {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("job did not finish")
}
