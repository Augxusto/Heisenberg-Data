package orchestrator

import (
	"context"
	"net/url"
	"strings"
	"time"

	"github.com/ovrride404/osint-orchestrator/internal/models"
)

type pivotTask struct {
	target models.Target
	depth  int
}

type pivotController struct {
	progress models.PivotProgress
	seen     map[string]struct{}
}

func newPivotController(root models.Target, maxDepth, targetBudget int) *pivotController {
	controller := &pivotController{
		progress: models.PivotProgress{MaxDepth: maxDepth, TargetBudget: targetBudget},
		seen:     make(map[string]struct{}),
	}
	if key := pivotTargetKey(root); key != "" {
		controller.seen[key] = struct{}{}
	}
	return controller
}

func (c *pivotController) schedule(parentDepth int, targets []models.Target) []pivotTask {
	nextDepth := parentDepth + 1
	tasks := make([]pivotTask, 0, len(targets))
	for _, target := range targets {
		key := pivotTargetKey(target)
		if key == "" {
			continue
		}
		if _, duplicate := c.seen[key]; duplicate {
			c.progress.SkippedDuplicate++
			continue
		}
		// Marcar antes dos limites evita que o mesmo alvo descartado reapareça
		// por outra fonte e infle repetidamente os contadores.
		c.seen[key] = struct{}{}
		if nextDepth > c.progress.MaxDepth {
			c.progress.SkippedDepth++
			continue
		}
		if c.progress.Scheduled >= c.progress.TargetBudget {
			c.progress.SkippedBudget++
			continue
		}
		c.progress.Scheduled++
		if nextDepth > c.progress.DeepestLevel {
			c.progress.DeepestLevel = nextDepth
		}
		tasks = append(tasks, pivotTask{target: target, depth: nextDepth})
	}
	return tasks
}

func (c *pivotController) complete() {
	c.progress.Completed++
}

func (o *Orchestrator) collectPivots(ctx context.Context, root models.Target, rootResults []models.ModuleResult, jobID string) []models.ModuleResult {
	controller := newPivotController(root, o.maxPivotDepth, o.maxPivotTargets)
	queue := controller.schedule(0, derivePivotTargets(root, rootResults))
	o.setPivotProgress(jobID, controller.progress)

	var collected []models.ModuleResult
	for len(queue) > 0 && ctx.Err() == nil {
		task := queue[0]
		queue = queue[1:]
		results := o.collectDerived(ctx, task.target, jobID)
		collected = append(collected, results...)
		controller.complete()
		queue = append(queue, controller.schedule(task.depth, derivePivotTargets(task.target, results))...)
		o.setPivotProgress(jobID, controller.progress)
	}
	return collected
}

func derivePivotTargets(source models.Target, results []models.ModuleResult) []models.Target {
	switch source.Type {
	case models.TargetEmail:
		if analysis := extractEmailAnalysis(results); analysis != nil {
			return buildEmailPivotTargets(*analysis)
		}
	case models.TargetCNPJ:
		if report := extractCNPJReport(results); report != nil && report.Status == models.CNPJStatusFound && report.InstitutionalDomain != "" {
			return []models.Target{{Type: models.TargetDomain, Value: report.InstitutionalDomain}}
		}
	}
	return nil
}

func pivotTargetKey(target models.Target) string {
	value := strings.ToLower(strings.TrimSpace(target.Value))
	switch target.Type {
	case models.TargetUsername:
		value = strings.TrimPrefix(value, "@")
	case models.TargetDomain:
		if parsed, err := url.Parse(value); err == nil && parsed.Hostname() != "" {
			value = parsed.Hostname()
		}
		value = strings.TrimSuffix(value, ".")
	case models.TargetPerson:
		if target.Person != nil && target.Person.FullName != "" {
			value = strings.ToLower(strings.Join(strings.Fields(target.Person.FullName), " "))
		}
	}
	if value == "" || target.Type == "" {
		return ""
	}
	return string(target.Type) + ":" + value
}

func (o *Orchestrator) setPivotProgress(jobID string, progress models.PivotProgress) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if job, ok := o.jobs[jobID]; ok {
		job.Pivots = progress
		job.UpdatedAt = time.Now()
	}
}
