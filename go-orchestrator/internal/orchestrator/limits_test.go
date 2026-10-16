package orchestrator

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ovrride404/osint-orchestrator/internal/models"
)

type blockingCollector struct {
	started chan<- struct{}
	release <-chan struct{}
	active  *atomic.Int32
	peak    *atomic.Int32
}

func (c blockingCollector) Name() string { return "blocking" }

func (c blockingCollector) Supports(models.TargetType) bool { return true }

func (c blockingCollector) Collect(context.Context, models.Target) models.ModuleResult {
	active := c.active.Add(1)
	defer c.active.Add(-1)
	for {
		peak := c.peak.Load()
		if active <= peak || c.peak.CompareAndSwap(peak, active) {
			break
		}
	}
	c.started <- struct{}{}
	<-c.release
	return models.ModuleResult{Source: c.Name(), FetchedAt: time.Now()}
}

func TestMaxConcurrentJobsKeepsExcessJobsPending(t *testing.T) {
	started := make(chan struct{}, 3)
	release := make(chan struct{})
	var active atomic.Int32
	var peak atomic.Int32
	orchestrator := NewWithConfig(Config{
		MaxConcurrentJobs: 1,
		JobTTL:            time.Hour,
		JobTimeout:        time.Second,
	}, blockingCollector{started: started, release: release, active: &active, peak: &peak})

	jobs := []*models.Job{
		orchestrator.StartJob(models.Target{Type: models.TargetDomain, Value: "one.example"}),
		orchestrator.StartJob(models.Target{Type: models.TargetDomain, Value: "two.example"}),
		orchestrator.StartJob(models.Target{Type: models.TargetDomain, Value: "three.example"}),
	}

	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("primeiro job não iniciou")
	}
	select {
	case <-started:
		t.Fatal("um segundo job iniciou antes da liberação da vaga")
	case <-time.After(20 * time.Millisecond):
	}

	pending := 0
	for _, created := range jobs {
		job, ok := orchestrator.GetJob(created.ID)
		if !ok {
			t.Fatalf("job %s não encontrado", created.ID)
		}
		if job.Status == models.StatusPending {
			pending++
		}
	}
	if pending != 2 {
		t.Fatalf("jobs pendentes = %d; esperado 2", pending)
	}

	close(release)
	allDone := false
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		allDone = true
		for _, created := range jobs {
			job, ok := orchestrator.GetJob(created.ID)
			allDone = allDone && ok && job.Status == models.StatusDone
		}
		if allDone {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if !allDone {
		t.Fatal("os jobs enfileirados não terminaram")
	}
	if peak.Load() != 1 {
		t.Fatalf("pico de jobs concorrentes = %d; esperado 1", peak.Load())
	}
}

func TestCompletedJobsExpireAfterTTL(t *testing.T) {
	orchestrator := NewWithConfig(Config{
		MaxConcurrentJobs: 1,
		JobTTL:            10 * time.Millisecond,
		JobTimeout:        time.Second,
	})
	created := orchestrator.StartJob(models.Target{Type: models.TargetDomain, Value: "example.com"})

	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		job, ok := orchestrator.GetJob(created.ID)
		if ok && job.Status == models.StatusDone {
			break
		}
		time.Sleep(time.Millisecond)
	}
	time.Sleep(15 * time.Millisecond)
	if _, ok := orchestrator.GetJob(created.ID); ok {
		t.Fatal("job concluído deveria ter expirado")
	}
}

func TestCleanupDoesNotRemoveRunningJobs(t *testing.T) {
	orchestrator := NewWithConfig(Config{
		MaxConcurrentJobs: 1,
		JobTTL:            time.Millisecond,
		JobTimeout:        time.Second,
	})
	orchestrator.jobs["running"] = &models.Job{
		ID:        "running",
		Status:    models.StatusRunning,
		UpdatedAt: time.Now().Add(-time.Hour),
	}

	orchestrator.mu.Lock()
	orchestrator.cleanupExpiredLocked(time.Now())
	orchestrator.mu.Unlock()
	if _, ok := orchestrator.GetJob("running"); !ok {
		t.Fatal("job em execução não pode ser removido pelo TTL")
	}
}
