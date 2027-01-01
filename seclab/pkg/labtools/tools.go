// Package labtools implements the in-process LLM tool surface for the lab:
// exec, logs, state, source reads, mutation requests, candidate reporting,
// and the role-specific decision tools. The controller assembles one
// roles.Registry per role activation and binds it here, so every dispatch
// passes the phase gate.
package labtools

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/go-analyze/bulk"
	"github.com/go-appsec/sectool-agents/secagent/agent"
	"github.com/go-appsec/sectool-agents/secagent/findings"
	"github.com/go-appsec/sectool-agents/seclab/pkg/box"
	"github.com/go-appsec/sectool-agents/seclab/pkg/evidence"
	"github.com/go-appsec/sectool-agents/seclab/pkg/labdef"
	"github.com/go-appsec/sectool-agents/seclab/pkg/operator"
	"github.com/go-appsec/sectool-agents/seclab/pkg/roles"
	"github.com/go-appsec/sectool-agents/seclab/pkg/runstate"
)

// OutputCap bounds every tool result returned to a model.
const OutputCap = 1024 * 1024

// divergenceRoles are the roles whose lab_exec reaches shared lab state
// outside the ledger (box and service scopes), so the restore policy
// treats their exec as divergence. Workers exec only inside their own
// vantage.
var divergenceRoles = bulk.SliceToSet([]string{roles.ReconRole, roles.VerifierRole})

// execTimeoutBounds clamps the model-controlled timeout_sec.
const (
	execTimeoutDefault = 60 * time.Second
	execTimeoutMax     = 600 * time.Second
)

// VerifierSink receives the verifier's decisions. The loop implements it on
// its decision queue.
type VerifierSink interface {
	AddFinding(f findings.FindingFiled)
	AddDismissal(candidateID, reason, followUpHint string)
	SetCleanReproduce(candidateID string) error
	SetVerificationDone(summary string)
}

// DirectorSink receives the director's decisions.
type DirectorSink interface {
	AddDecision(d WorkerDecision)
	SetPlan(entries []PlanEntry)
	SetDirectionDone(summary string)
	SetEndRun(summary string)
}

// Deps wires the handlers to run state.
type Deps struct {
	Box        box.BoxAPI
	Run        *runstate.Run
	Ledger     *runstate.Ledger
	Evidence   *evidence.Writer
	Queue      *operator.Queue
	Candidates *findings.CandidatePool
	Verifier   VerifierSink
	Director   DirectorSink

	// Writer, CandidateReviewer, and Merger wire the candidate-time dedup:
	// a reported candidate is classified against the filed findings
	// before it joins the pool. Nil reviewer adds the candidate without dedup.
	Writer            *findings.FindingWriter
	CandidateReviewer findings.CandidateDedupReviewer
	Merger            findings.MergeSubmitter

	// Project is the compose project name. ComposeFiles supplies the
	// resolved -f list for service-scope exec.
	Project      string
	ComposeFiles func() []string

	// BaselineVariant reports the captured baseline variant hash for the
	// divergence line in lab_state.
	BaselineVariant func() string

	// Recreates counts recreate events since run start.
	Recreates func() int

	// OASTMode reports the effective OAST mode for lab_state.
	OASTMode func() string

	// EndRunGuard rejects a premature end_run at the tool call. The
	// controller wires the premature-done guard so the director learns
	// about the rejection immediately, not after the phase.
	EndRunGuard func(iteration, findings int) error

	// Iteration and FindingsCount feed EndRunGuard at call time.
	Iteration     func() int
	FindingsCount func() int

	// Def is the run's lab definition. read_labdef renders it.
	Def *labdef.Definition

	execLog execRefs
}

// execRefs records each divergence role's lab_exec calls since the last
// take: file_finding cites the verifier's as the commands behind its
// repro, and the restore policy reads their presence as divergence.
// The zero value is ready to use.
type execRefs struct {
	mu     sync.Mutex
	byRole map[string][]findings.ExecRecord
}

// add records one exec for role.
func (e *execRefs) add(role string, rec findings.ExecRecord) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.byRole == nil {
		e.byRole = map[string][]findings.ExecRecord{}
	}
	e.byRole[role] = append(e.byRole[role], rec)
}

// take returns and forgets role's records.
func (e *execRefs) take(role string) []findings.ExecRecord {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := e.byRole[role]
	delete(e.byRole, role)
	return out
}

// any reports whether any of roles holds a record.
func (e *execRefs) any(roles map[string]struct{}) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	for role := range roles {
		if len(e.byRole[role]) > 0 {
			return true
		}
	}
	return false
}

// clear forgets every record.
func (e *execRefs) clear() {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.byRole = nil
}

// DivergentExec reports whether recon or the verifier ran lab_exec since
// the last ClearExecDivergence. Raw exec bypasses the ledger, so the
// auto restore policy treats it like a variant mismatch.
func (d *Deps) DivergentExec() bool { return d.execLog.any(divergenceRoles) }

// ClearExecDivergence forgets the recorded exec after a baseline restore.
func (d *Deps) ClearExecDivergence() { d.execLog.clear() }

// WorkerDecision is the director's decision for one worker via decide_worker.
type WorkerDecision struct {
	Kind             string `json:"action"` // continue | expand | stop
	WorkerID         int    `json:"worker_id"`
	Instruction      string `json:"instruction"`
	Reason           string `json:"reason"`
	AutonomousBudget int    `json:"autonomous_budget"`
}

// PlanEntry is one element of a plan_workers call.
type PlanEntry struct {
	WorkerID   int    `json:"worker_id"`
	Assignment string `json:"assignment"`
	Vantage    string `json:"vantage"`
}

// Activation is one bound role instance: the gate role, the vantage the
// role's exec is scoped to, and the worker id for attribution.
type Activation struct {
	Role     string
	Vantage  string
	WorkerID int
}

// activation is the internal dispatch view of an Activation.
type activation struct {
	role    string
	vantage string
	worker  int
	// tool is the name the model called, so aliases report themselves.
	tool string
}

// Bind resolves names into gated tool definitions for one role activation
// assembled for phase. The caller names the phase because a bind can run
// while the live phase belongs to another role (a worker rebind during
// verification). Unknown names or names outside the role's phase allowance
// fail assembly.
func (d *Deps) Bind(reg *roles.Registry, act Activation, phase roles.Phase, names []string) ([]agent.ToolDef, error) {
	role := act.Role
	if err := d.validate(); err != nil {
		return nil, err
	}
	for _, spec := range toolSpecs {
		reg.Register(spec.name, spec.description, spec.schema, func(ctx context.Context, args json.RawMessage) agent.ToolResult {
			out, err := spec.handler(d, ctx, activation{role: role, vantage: act.Vantage, worker: act.WorkerID, tool: spec.name}, args)
			if err != nil {
				// Keep the command output on a failure: "exit 1" alone hides
				// what grep no-match or curl 7 actually said.
				if strings.TrimSpace(out) != "" {
					return agent.ToolResult{Text: capOutput(out + "\n" + err.Error()), IsError: true}
				}
				return agent.ToolResult{Text: err.Error(), IsError: true}
			}
			return agent.ToolResult{Text: capOutput(out)}
		})
	}
	return reg.ToolDefs(role, phase, names)
}

// toolSpec is one in-process tool: the model-facing name, description,
// and argument schema, plus the handler binding.
type toolSpec struct {
	name        string
	description string
	schema      map[string]any
	// handler is the Deps method expression; Bind binds it to d.
	handler func(*Deps, context.Context, activation, json.RawMessage) (string, error)
}

// sprop is a string property; iprop an integer property.
func sprop(desc string) map[string]any { return map[string]any{"type": "string", "description": desc} }
func iprop(desc string) map[string]any { return map[string]any{"type": "integer", "description": desc} }
func sarray(desc string) map[string]any {
	return map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": desc}
}

// sobj is an object schema over string properties with the required
// names listed.
func sobj(props map[string]any, required ...string) map[string]any {
	m := map[string]any{"type": "object"}
	if len(props) > 0 {
		m["properties"] = props
	}
	if len(required) > 0 {
		m["required"] = required
	}
	return m
}

// mutationDescription renders the mutation tool's description with the
// live operator vocabulary, so the model never guesses an op name or
// its argument shape.
var mutationDescription = "Queue an operator mutation. The operator executes queued mutations at the next drain and returns a ticket id. " +
	"Every op takes a reason, ledgered verbatim. The tier is weakening unless given as demo. Ops:\n" + operator.Describe()

// toolSpecs is every in-process tool in registration order. The gate
// table decides which roles and phases see each name.
var toolSpecs = []toolSpec{
	{roles.ToolLabExec, "Run a command in a scope: box, vantage:<name>, or service:<name>. Commands run unrestricted inside the box and are logged as evidence.",
		sobj(map[string]any{
			"scope":       sprop("box, vantage:<name>, or service:<name>"),
			"cmd":         sprop("shell command line"),
			"timeout_sec": iprop("execution timeout in seconds, default 60, max 600"),
		}, "scope", "cmd"), (*Deps).exec},
	{roles.ToolLabLogs, "Read service or vantage container logs.",
		sobj(map[string]any{
			"scope": sprop("vantage:<name> or service:<name>"),
			"since": sprop("docker logs --since value, e.g. 10m; empty means no time filter"),
			"tail":  iprop("lines from the end, default 200"),
		}, "scope"), (*Deps).logs},
	{roles.ToolLabState, "Lab state: compose ps, ledger, variant, divergence, network mode.", sobj(nil), (*Deps).state},
	{roles.ToolLabReadSource, "Read app source under /lab/src or /lab/examples.",
		sobj(map[string]any{
			"path":   sprop("path under /lab/src or /lab/examples"),
			"offset": iprop("1-based start line"),
			"limit":  iprop("max lines, default 400, max 2000"),
		}, "path"), (*Deps).readSource},
	{roles.ToolReadLabdef, "Read the lab definition YAML.", sobj(nil), (*Deps).readLabdef},
	{roles.ToolRequestMutation, mutationDescription,
		mutationSchema(), (*Deps).requestMutation},
	{roles.ToolQueueMutation, mutationDescription,
		mutationSchema(), (*Deps).requestMutation},
	{roles.ToolReportCandidate, "Report a potential finding for verification. File before summarizing.",
		sobj(map[string]any{
			"title":             sprop("one-line title"),
			"severity":          sprop("critical, high, medium, low, info"),
			"endpoint":          sprop("METHOD /path"),
			"flow_ids":          sarray("sectool flow ids that prove the issue; required"),
			"summary":           sprop("what is wrong and why it matters"),
			"evidence_notes":    sprop("observations, payloads, responses"),
			"reproduction_hint": sprop("how the verifier reproduces it"),
		}, "title", "severity", "flow_ids", "summary"), (*Deps).reportCandidate},
	{roles.ToolRequestCleanReproduce, "Mark a candidate for a baseline restore before verification continues.",
		sobj(map[string]any{"candidate_id": sprop("candidate to reproduce from baseline")}, "candidate_id"), (*Deps).requestCleanReproduce},
	{roles.ToolFileFinding, "File a verified finding with harness attribution.",
		sobj(map[string]any{
			"title":                    sprop("finding title"),
			"severity":                 sprop("critical, high, medium, low, info"),
			"endpoint":                 sprop("METHOD /path"),
			"description":              sprop("the issue"),
			"reproduction_steps":       sprop("numbered steps"),
			"evidence":                 sprop("proof, citing flows and exec records"),
			"impact":                   sprop("concrete CIA impact"),
			"verification_notes":       sprop("how it was confirmed"),
			"supersedes_candidate_ids": sarray("candidate ids this finding resolves"),
			"follow_up_hint":           sprop("what to probe next, optional"),
			"hardening_reason":         sprop("set when the repro only works under a weakening: files a hardening note instead"),
			"flow_ids":                 sarray("sectool flow ids used in the repro"),
		}, "title", "severity"), (*Deps).fileFinding},
	{roles.ToolDismissCandidate, "Dismiss a candidate with a reason.",
		sobj(map[string]any{
			"candidate_id":   sprop("candidate to dismiss"),
			"reason":         sprop("why it is not a finding"),
			"follow_up_hint": sprop("a better angle, optional"),
		}, "candidate_id", "reason"), (*Deps).dismissCandidate},
	{roles.ToolVerificationDone, "Close verification with a 1-3 sentence summary.",
		sobj(map[string]any{"summary": sprop("what was verified, filed, dismissed")}, "summary"), (*Deps).verificationDone},
	{roles.ToolWriteReconSummary, "Write the white-box recon summary (markdown).",
		sobj(map[string]any{"markdown": sprop("the recon summary")}, "markdown"), (*Deps).writeReconSummary},
	{roles.ToolDecideWorker, "Decide one worker's next step: continue, expand, or stop.",
		sobj(map[string]any{
			"worker_id":         iprop("worker id"),
			"action":            sprop("continue, expand, or stop"),
			"instruction":       sprop("next assignment; required for continue and expand"),
			"reason":            sprop("why; required for stop"),
			"autonomous_budget": iprop("turns per activation 1-20; expand only"),
		}, "worker_id", "action"), (*Deps).decideWorker},
	{roles.ToolPlanWorkers, "Plan workers for the next iteration with vantage assignments.",
		sobj(map[string]any{
			"plans": map[string]any{
				"type": "array",
				"items": sobj(map[string]any{
					"worker_id":  iprop("existing worker id to retarget, or a new id to spawn"),
					"assignment": sprop("the worker's next assignment"),
					"vantage":    sprop("vantage name from the labdef; empty keeps the current one"),
				}, "worker_id", "assignment"),
				"description": "one entry per worker",
			},
		}, "plans"), (*Deps).planWorkers},
	{roles.ToolDirectionDone, "Close the direction phase with a summary.",
		sobj(map[string]any{"summary": sprop("iteration summary")}, "summary"), (*Deps).directionDone},
	{roles.ToolEndRun, "End the run when the assignment is exhausted.",
		sobj(map[string]any{"summary": sprop("run summary")}, "summary"), (*Deps).endRun},
}

// mutationSchema is the request_mutation / queue_mutation args schema.
func mutationSchema() map[string]any {
	return sobj(map[string]any{
		"op":     sprop("operator op name; see the op list"),
		"args":   map[string]any{"type": "object", "description": "the op's args object"},
		"reason": sprop("why; ledgered verbatim"),
		"tier":   map[string]any{"type": "string", "enum": []string{operator.TierWeakening, operator.TierDemo}, "description": "ledger tier, default weakening"},
	}, "op", "reason")
}

// validate reports missing wiring.
func (d *Deps) validate() error {
	missing := make([]string, 0, 6)
	if d.Box == nil {
		missing = append(missing, "Box")
	}
	if d.Run == nil {
		missing = append(missing, "Run")
	}
	if d.Ledger == nil {
		missing = append(missing, "Ledger")
	}
	if d.Queue == nil {
		missing = append(missing, "Queue")
	}
	if d.Candidates == nil {
		missing = append(missing, "Candidates")
	}
	if len(missing) > 0 {
		return fmt.Errorf("labtools: missing deps: %s", strings.Join(missing, ", "))
	}
	return nil
}

// capOutput truncates a tool result to OutputCap on a rune boundary,
// then appends the truncation marker.
func capOutput(out string) string {
	if len(out) <= OutputCap {
		return out
	}
	cut := OutputCap
	b := []byte(out[:cut])
	for cut > 0 && !utf8.RuneStart(b[cut-1]) {
		cut--
	}
	return out[:cut] + "\n... (output truncated at 1 MiB)"
}

// VantageNames returns the labdef's vantage keys in sorted order.
func (d *Deps) VantageNames() []string {
	if d.Def == nil {
		return nil
	}
	return slices.Sorted(maps.Keys(d.Def.Vantages))
}

// BaselineVariantIfAny returns the wired baseline variant, or the empty
// string when the hook is unset, so callers need no nil check.
func (d *Deps) BaselineVariantIfAny() string {
	if d.BaselineVariant == nil {
		return ""
	}
	return d.BaselineVariant()
}
