// Package roles defines the LLM role names, the phase enum, and the single
// phase-gate enforcement point that decides which role may call which tool
// during which phase.
package roles

import (
	"fmt"
	"slices"
	"strings"
)

// Phase is one controller phase a role may be active in.
type Phase int

// Phases in run order. OperatorDrain has no LLM role and exists so tool
// results and narration can name the substep.
const (
	PhaseRecon Phase = iota
	PhaseAutonomous
	PhaseVerification
	PhaseDirection
	PhaseOperatorDrain
)

// String returns the phase's snake_case name.
func (p Phase) String() string {
	switch p {
	case PhaseRecon:
		return "recon"
	case PhaseAutonomous:
		return "autonomous"
	case PhaseVerification:
		return "verification"
	case PhaseDirection:
		return "direction"
	case PhaseOperatorDrain:
		return "operator_drain"
	}
	return "unknown"
}

// Tool names owned by the controller. Sectool MCP tools keep their
// mcp__sectool__ prefix and are matched by pattern in the gate.
const (
	ToolLabExec               = "lab_exec"
	ToolLabLogs               = "lab_logs"
	ToolLabState              = "lab_state"
	ToolLabReadSource         = "lab_read_source"
	ToolReadLabdef            = "read_labdef"
	ToolRequestMutation       = "request_mutation"
	ToolReportCandidate       = "report_finding_candidate"
	ToolRequestCleanReproduce = "request_clean_reproduce"
	ToolFileFinding           = "file_finding"
	ToolDismissCandidate      = "dismiss_candidate"
	ToolVerificationDone      = "verification_done"
	ToolWriteReconSummary     = "write_recon_summary"
	ToolDecideWorker          = "decide_worker"
	ToolPlanWorkers           = "plan_workers"
	ToolQueueMutation         = "queue_mutation"
	ToolDirectionDone         = "direction_done"
	ToolEndRun                = "end_run"
)

// SectoolPrefix is the namespace every in-box sectool MCP tool arrives with.
const SectoolPrefix = "mcp__sectool__"

// CrawlPrefix matches the sectool crawl tools recon is restricted to.
const CrawlPrefix = SectoolPrefix + "crawl"

// rule allows role to call toolPattern (exact name or * suffix wildcard)
// during any of phases.
type rule struct {
	role   string
	tool   string
	phases []Phase
}

// gateTable is the phase gate, one rule per table cell.
// Read-only qualifiers (lab_logs "yes (read)", read_labdef "read") are
// enforced by the handlers, not here: the gate only bounds role, tool, and
// phase.
var gateTable = []rule{
	// recon: sectool restricted to crawl, box exec, summary write.
	{roleRecon, CrawlPrefix + "*", []Phase{PhaseRecon}},
	{roleRecon, ToolLabExec, []Phase{PhaseRecon}},
	{roleRecon, ToolLabLogs, []Phase{PhaseRecon}},
	{roleRecon, ToolLabState, []Phase{PhaseRecon}},
	{roleRecon, ToolLabReadSource, []Phase{PhaseRecon}},
	{roleRecon, ToolReadLabdef, []Phase{PhaseRecon}},
	{roleRecon, ToolWriteReconSummary, []Phase{PhaseRecon}},

	// worker: black-box, source reads stay with recon and the verifier.
	{roleWorker, SectoolPrefix + "*", []Phase{PhaseAutonomous}},
	{roleWorker, ToolLabExec, []Phase{PhaseAutonomous}},
	{roleWorker, ToolLabLogs, []Phase{PhaseAutonomous}},
	{roleWorker, ToolLabState, []Phase{PhaseAutonomous}},
	{roleWorker, ToolReadLabdef, []Phase{PhaseAutonomous}},
	{roleWorker, ToolRequestMutation, []Phase{PhaseAutonomous}},
	{roleWorker, ToolReportCandidate, []Phase{PhaseAutonomous}},

	// verifier.
	{roleVerifier, SectoolPrefix + "*", []Phase{PhaseVerification}},
	{roleVerifier, ToolLabExec, []Phase{PhaseVerification}},
	{roleVerifier, ToolLabLogs, []Phase{PhaseVerification}},
	{roleVerifier, ToolLabState, []Phase{PhaseVerification}},
	{roleVerifier, ToolLabReadSource, []Phase{PhaseVerification}},
	{roleVerifier, ToolReadLabdef, []Phase{PhaseVerification}},
	{roleVerifier, ToolRequestCleanReproduce, []Phase{PhaseVerification}},
	{roleVerifier, ToolFileFinding, []Phase{PhaseVerification}},
	{roleVerifier, ToolDismissCandidate, []Phase{PhaseVerification}},
	{roleVerifier, ToolVerificationDone, []Phase{PhaseVerification}},

	// director: state and labdef reads plus direction tools, no exec.
	{roleDirector, ToolLabState, []Phase{PhaseDirection}},
	{roleDirector, ToolReadLabdef, []Phase{PhaseDirection}},
	{roleDirector, ToolDecideWorker, []Phase{PhaseDirection}},
	{roleDirector, ToolPlanWorkers, []Phase{PhaseDirection}},
	{roleDirector, ToolQueueMutation, []Phase{PhaseDirection}},
	{roleDirector, ToolDirectionDone, []Phase{PhaseDirection}},
	{roleDirector, ToolEndRun, []Phase{PhaseDirection}},
}

// Role names used by the gate table and the controller.
const (
	roleRecon    = "recon"
	roleWorker   = "worker"
	roleVerifier = "verifier"
	roleDirector = "director"
)

// ReconRole, WorkerRole, VerifierRole, and DirectorRole are the exported
// role names. The labdef author has its own tool surface in pkg/author.
const (
	ReconRole    = roleRecon
	WorkerRole   = roleWorker
	VerifierRole = roleVerifier
	DirectorRole = roleDirector
)

// matchTool reports whether the rule's pattern covers name. Patterns are an
// exact name or a trailing-* prefix.
func matchTool(pattern, name string) bool {
	if suffix, ok := strings.CutSuffix(pattern, "*"); ok {
		return strings.HasPrefix(name, suffix)
	}
	return pattern == name
}

// ToolsForRole returns the in-process tool names a role may assemble
// with, derived from the gate table in its order: non-wildcard entries
// first, then any registered name matching a wildcard row for the role,
// deduplicated. Sectool MCP defs arrive with their own prefix. Passing
// them as registered names is how the controller routes them through the
// gate.
func ToolsForRole(role string, registered ...string) []string {
	var names []string
	seen := map[string]struct{}{}
	for _, r := range gateTable {
		if r.role != role || strings.Contains(r.tool, "*") {
			continue
		}
		if _, ok := seen[r.tool]; ok {
			continue
		}
		seen[r.tool] = struct{}{}
		names = append(names, r.tool)
	}
	for _, name := range registered {
		if _, ok := seen[name]; ok {
			continue
		}
		if !slices.ContainsFunc(gateTable, func(r rule) bool {
			return r.role == role && strings.Contains(r.tool, "*") && matchTool(r.tool, name)
		}) {
			continue
		}
		seen[name] = struct{}{}
		names = append(names, name)
	}
	return names
}

// Allow reports whether role may call tool during phase. A nil return means
// allowed. Otherwise the error text is the one-line reason sent back to the
// model as an is_error tool result.
func Allow(role string, phase Phase, tool string) error {
	for _, r := range gateTable {
		if r.role != role || !matchTool(r.tool, tool) {
			continue
		}
		if slices.Contains(r.phases, phase) {
			return nil
		}
		return fmt.Errorf("tool %s is not available in phase %s for role %s", tool, phase, role)
	}
	return fmt.Errorf("role %s may not call tool %s", role, tool)
}
