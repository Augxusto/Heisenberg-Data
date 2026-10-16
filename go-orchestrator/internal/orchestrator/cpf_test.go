package orchestrator

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/ovrride404/osint-orchestrator/internal/models"
)

func TestNormalizeCPFValidatesAndMasks(t *testing.T) {
	normalized, err := NormalizeCPF("529.982.247-25")
	if err != nil || normalized != "52998224725" {
		t.Fatalf("CPF válido rejeitado: %q, %v", normalized, err)
	}
	if masked := MaskCPF(normalized); masked != "***.***.***-25" {
		t.Fatalf("máscara inesperada: %q", masked)
	}
}

func TestCPFJobDiscardsSensitiveTargetAfterCompletion(t *testing.T) {
	orch := New(NewCPFValidationCollector())
	job := orch.StartJob(models.Target{Type: models.TargetCPF, Value: "***.***.***-25", SensitiveValue: "52998224725"})
	deadline := time.Now().Add(time.Second)
	for {
		current, ok := orch.GetJob(job.ID)
		if ok && current.Status == models.StatusDone {
			encoded, err := json.Marshal(current)
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(string(encoded), "52998224725") {
				t.Fatalf("CPF completo persistiu no job: %s", encoded)
			}
			orch.mu.RLock()
			_, retained := orch.activeTargets[job.ID]
			orch.mu.RUnlock()
			if retained {
				t.Fatal("alvo sensível permaneceu na memória após conclusão")
			}
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("job não terminou")
		}
		time.Sleep(time.Millisecond)
	}
}

func TestNormalizeCPFRejectsInvalidValues(t *testing.T) {
	for _, value := range []string{"529.982.247-24", "111.111.111-11", "123", "529A98224725"} {
		if _, err := NormalizeCPF(value); err == nil {
			t.Errorf("CPF inválido aceito: %q", value)
		}
	}
}

func TestCPFCollectorKeepsOnlyMaskedLocalResult(t *testing.T) {
	collector := NewCPFValidationCollector()
	result := collector.Collect(context.Background(), models.Target{
		Type: models.TargetCPF, Value: "***.***.***-25", SensitiveValue: "52998224725",
	})
	report, ok := result.Data.(models.CPFReport)
	if result.Error != "" || !ok || !report.Valid || report.NetworkUse || report.MaskedCPF != "***.***.***-25" {
		t.Fatalf("resultado inesperado: %#v", result)
	}
}
