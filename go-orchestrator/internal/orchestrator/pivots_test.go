package orchestrator

import (
	"testing"

	"github.com/ovrride404/osint-orchestrator/internal/models"
)

func TestPivotControllerDeduplicatesCanonicalTargets(t *testing.T) {
	controller := newPivotController(models.Target{Type: models.TargetEmail, Value: "person@example.com"}, 2, 6)
	tasks := controller.schedule(0, []models.Target{
		{Type: models.TargetDomain, Value: "https://Example.COM/path"},
		{Type: models.TargetDomain, Value: "example.com."},
		{Type: models.TargetUsername, Value: "@Person"},
		{Type: models.TargetUsername, Value: "person"},
	})
	if len(tasks) != 2 {
		t.Fatalf("tarefas = %+v", tasks)
	}
	if controller.progress.SkippedDuplicate != 2 || controller.progress.Scheduled != 2 {
		t.Fatalf("progresso = %+v", controller.progress)
	}
}

func TestPivotControllerEnforcesBudgetAndDepth(t *testing.T) {
	controller := newPivotController(models.Target{Type: models.TargetEmail, Value: "person@example.com"}, 2, 2)
	tasks := controller.schedule(0, []models.Target{
		{Type: models.TargetDomain, Value: "one.example"},
		{Type: models.TargetDomain, Value: "two.example"},
		{Type: models.TargetDomain, Value: "three.example"},
	})
	if len(tasks) != 2 || controller.progress.SkippedBudget != 1 {
		t.Fatalf("orçamento não aplicado: tarefas=%+v progresso=%+v", tasks, controller.progress)
	}

	deeper := controller.schedule(2, []models.Target{{Type: models.TargetDomain, Value: "deep.example"}})
	if len(deeper) != 0 || controller.progress.SkippedDepth != 1 {
		t.Fatalf("profundidade não aplicada: tarefas=%+v progresso=%+v", deeper, controller.progress)
	}
}

func TestPivotTargetKeyRejectsEmptyAndNormalizesPerson(t *testing.T) {
	if key := pivotTargetKey(models.Target{Type: models.TargetDomain}); key != "" {
		t.Fatalf("alvo vazio gerou chave %q", key)
	}
	key := pivotTargetKey(models.Target{
		Type: models.TargetPerson, Value: "ignorado",
		Person: &models.PersonTarget{FullName: "  Maria   da Silva  "},
	})
	if key != "person:maria da silva" {
		t.Fatalf("chave de pessoa = %q", key)
	}
}
