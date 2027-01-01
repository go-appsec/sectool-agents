package labtools

// The recon and director surfaces: the recon summary write, per-worker
// decisions, the next iteration plan, and run closure.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

// writeReconSummary implements write_recon_summary.
func (d *Deps) writeReconSummary(_ context.Context, _ activation, args json.RawMessage) (string, error) {
	var a struct {
		Markdown string `json:"markdown"`
	}
	if err := json.Unmarshal(args, &a); err != nil {
		return "", fmt.Errorf("write_recon_summary args: %w", err)
	}
	if strings.TrimSpace(a.Markdown) == "" {
		return "", errors.New("write_recon_summary needs markdown")
	}
	if d.Evidence == nil {
		return "", errors.New("write_recon_summary is not wired to evidence")
	}
	if err := d.Evidence.WriteRecon(a.Markdown); err != nil {
		return "", fmt.Errorf("write_recon_summary: %w", err)
	}
	return "recon summary written; it anchors every worker's first context block", nil
}

// decideWorker implements decide_worker.
func (d *Deps) decideWorker(_ context.Context, _ activation, args json.RawMessage) (string, error) {
	if d.Director == nil {
		return "", errors.New("decide_worker is not wired")
	}
	var a struct {
		WorkerID         int    `json:"worker_id"`
		Action           string `json:"action"`
		Instruction      string `json:"instruction"`
		Reason           string `json:"reason"`
		AutonomousBudget int    `json:"autonomous_budget"`
	}
	if err := json.Unmarshal(args, &a); err != nil {
		return "", fmt.Errorf("decide_worker args: %w", err)
	}
	switch a.Action {
	case "continue", "expand":
		if a.Instruction == "" {
			return "", fmt.Errorf("decide_worker %s needs instruction", a.Action)
		}
	case "stop":
		if a.Reason == "" {
			return "", errors.New("decide_worker stop needs reason")
		}
	default:
		return "", errors.New("decide_worker action must be continue, expand, or stop")
	}
	if a.AutonomousBudget != 0 && (a.AutonomousBudget < 1 || a.AutonomousBudget > 20) {
		return "", errors.New("decide_worker autonomous_budget must be 1-20")
	}
	d.Director.AddDecision(WorkerDecision{
		Kind: a.Action, WorkerID: a.WorkerID, Instruction: a.Instruction,
		Reason: a.Reason, AutonomousBudget: a.AutonomousBudget,
	})
	return "decision recorded", nil
}

// planWorkers implements plan_workers.
func (d *Deps) planWorkers(_ context.Context, _ activation, args json.RawMessage) (string, error) {
	if d.Director == nil {
		return "", errors.New("plan_workers is not wired")
	}
	var a struct {
		Plans []PlanEntry `json:"plans"`
	}
	if err := json.Unmarshal(args, &a); err != nil {
		return "", fmt.Errorf("plan_workers args: %w", err)
	}
	if len(a.Plans) == 0 {
		return "", errors.New("plan_workers needs at least one plan")
	}
	for _, p := range a.Plans {
		if p.WorkerID <= 0 {
			return "", errors.New("plan_workers worker_id must be positive")
		}
		if strings.TrimSpace(p.Assignment) == "" {
			return "", fmt.Errorf("plan_workers assignment required for worker %d", p.WorkerID)
		}
	}
	d.Director.SetPlan(a.Plans)
	return fmt.Sprintf("plan recorded for %d workers", len(a.Plans)), nil
}

// directionDone implements direction_done.
func (d *Deps) directionDone(_ context.Context, _ activation, args json.RawMessage) (string, error) {
	if d.Director == nil {
		return "", errors.New("direction_done is not wired")
	}
	var a struct {
		Summary string `json:"summary"`
	}
	if err := json.Unmarshal(args, &a); err != nil {
		return "", fmt.Errorf("direction_done args: %w", err)
	}
	d.Director.SetDirectionDone(a.Summary)
	return "direction phase closed", nil
}

// endRun implements end_run. The premature-done guard fires here so the
// director is told at the call, like secagent. The controller keeps a
// post-hoc check as a backstop that should never fire.
func (d *Deps) endRun(_ context.Context, _ activation, args json.RawMessage) (string, error) {
	if d.Director == nil {
		return "", errors.New("end_run is not wired")
	}
	var a struct {
		Summary string `json:"summary"`
	}
	if err := json.Unmarshal(args, &a); err != nil {
		return "", fmt.Errorf("end_run args: %w", err)
	}
	if err := d.EndRunGuard(d.Iteration(), d.FindingsCount()); err != nil {
		return "", err
	}
	d.Director.SetEndRun(a.Summary)
	return "run end recorded", nil
}
