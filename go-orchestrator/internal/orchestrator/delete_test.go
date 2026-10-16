package orchestrator

import (
	"context"
	"testing"
	"time"

	"github.com/ovrride404/osint-orchestrator/internal/models"
)

type cancellationCollector struct {
	started  chan<- struct{}
	canceled chan<- struct{}
}

func (c cancellationCollector) Name() string                    { return "cancellation" }
func (c cancellationCollector) Supports(models.TargetType) bool { return true }
func (c cancellationCollector) Collect(ctx context.Context, _ models.Target) models.ModuleResult {
	c.started <- struct{}{}
	<-ctx.Done()
	c.canceled <- struct{}{}
	return models.ModuleResult{Source: c.Name(), Error: ctx.Err().Error(), FetchedAt: time.Now()}
}

func TestDeleteJobCancelsRunningCollectors(t *testing.T) {
	started := make(chan struct{}, 1)
	canceled := make(chan struct{}, 1)
	orch := New(cancellationCollector{started: started, canceled: canceled})
	job := orch.StartJob(models.Target{Type: models.TargetDomain, Value: "example.com"})
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("collector não iniciou")
	}

	if !orch.DeleteJob(job.ID) {
		t.Fatal("job existente não foi excluído")
	}
	if _, exists := orch.GetJob(job.ID); exists {
		t.Fatal("job excluído ainda está disponível")
	}
	select {
	case <-canceled:
	case <-time.After(time.Second):
		t.Fatal("collector não foi cancelado")
	}
	if orch.DeleteJob(job.ID) {
		t.Fatal("segunda exclusão deveria retornar false")
	}
}
