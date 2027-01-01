package prompts

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/go-appsec/sectool-agents/secagent/agent"
	"github.com/go-appsec/sectool-agents/secagent/findings"
)

func TestWorkerAssignment(t *testing.T) {
	t.Parallel()

	t.Run("with_vantage", func(t *testing.T) {
		out := WorkerAssignment(3, "client")
		assert.Contains(t, out, "worker-3")
		assert.Contains(t, out, "lab_exec scope must be vantage:client")
	})

	t.Run("without_vantage", func(t *testing.T) {
		out := WorkerAssignment(1, "")
		assert.Contains(t, out, "worker-1")
		assert.NotContains(t, out, "vantage:")
	})
}

func TestWorkerPrompt(t *testing.T) {
	t.Parallel()

	t.Run("recon anchored when given", func(t *testing.T) {
		out := WorkerPrompt(2, 3, "## Crawl surface\n\n/api/*")
		assert.Contains(t, out, "## Recon (scope map from the recon pass, anchored for the whole run)")
		assert.Contains(t, out, "/api/*")
		assert.Contains(t, out, "You are **worker-2** of up to **3** concurrent workers")
	})

	t.Run("no recon section when empty", func(t *testing.T) {
		out := WorkerPrompt(1, 1, "  ")
		assert.NotContains(t, out, "## Recon (")
		assert.NotContains(t, out, "Multi-worker mode")
	})
}

func TestVerifierDirective(t *testing.T) {
	t.Parallel()

	longSummary := strings.Repeat("s", 400)
	longEvidence := strings.Repeat("e", 500)
	longHint := strings.Repeat("h", 350)
	pending := []findings.FindingCandidate{
		{CandidateID: "c001", Severity: "high", Title: "XSS", Endpoint: "GET /search", WorkerID: 2,
			FlowIDs:          []string{"flow-1", "flow-2"},
			Summary:          longSummary,
			EvidenceNotes:    longEvidence,
			ReproductionHint: longHint,
			Meta: findings.CandidateMeta{Vantage: "client", Variant: "abcdef123456789",
				LedgerActive: []string{"mut-001"}}},
		{CandidateID: "c002", Severity: "low", Title: "noise", Endpoint: "GET /other", WorkerID: 1,
			Meta: findings.CandidateMeta{Vantage: "peer", Variant: "123456789012"}},
	}
	out := VerifierDirective("## Lab: demo", pending, "**Findings filed so far:**\n1. x")

	// The role text lives in the system prompt only.
	assert.NotContains(t, out, "You are the **verifier**", "the directive must not repeat the role")
	assert.True(t, strings.HasPrefix(out, "## Lab context"), out)
	assert.Contains(t, out, "## Lab: demo")
	assert.Contains(t, out, "- c001 [high] XSS — GET /search")
	assert.Contains(t, out, "worker: 2, vantage: client, variant abcdef123456")
	assert.Contains(t, out, "flows: flow-1, flow-2")
	assert.Contains(t, out, "ledger: mut-001")
	assert.Contains(t, out, "Findings filed so far")

	// A candidate with no flows renders the none sentinel.
	assert.Contains(t, out, "flows: none")

	// The free-text fields render truncated with an ellipsis. Only the
	// first candidate's lines matter: the second carries empty fields.
	lines := strings.Split(out, "\n")
	var summaryLine, evidenceLine, hintLine string
	for _, line := range lines {
		switch {
		case strings.HasPrefix(line, "  summary: ") && summaryLine == "":
			summaryLine = line
		case strings.HasPrefix(line, "  evidence: ") && evidenceLine == "":
			evidenceLine = line
		case strings.HasPrefix(line, "  reproduction hint: ") && hintLine == "":
			hintLine = line
		}
	}
	assert.True(t, strings.HasPrefix(summaryLine, "  summary: "+strings.Repeat("s", 299)+"…"), summaryLine)
	assert.True(t, strings.HasPrefix(evidenceLine, "  evidence: "+strings.Repeat("e", 399)+"…"), evidenceLine)
	assert.True(t, strings.HasPrefix(hintLine, "  reproduction hint: "+strings.Repeat("h", 299)+"…"), hintLine)
}

func TestVerifierContinue(t *testing.T) {
	t.Parallel()

	out := VerifierContinue(nil, 2, 1, 3, 6)
	assert.Contains(t, out, "substep 3/6")
	assert.Contains(t, out, "0 candidate(s) pending")
	assert.Contains(t, out, "2 finding(s) written")
	assert.Contains(t, out, "1 dismissed so far")
}

func TestVerifierPromptSections(t *testing.T) {
	t.Parallel()

	out := VerifierPrompt()
	assert.Contains(t, out, "You are the **verifier**")
	assert.Contains(t, out, "## Reproduce")
	assert.Contains(t, out, "## Decide")
	assert.Contains(t, out, "## Lab state")
	assert.NotContains(t, out, "do NOT direct", "director-facing noise is gone")
	// The prompt must not promise a scope the exec gate refuses.
	assert.NotContains(t, out, "unrestricted inside the box")
	assert.Contains(t, out, "vantage:<name> or service:<name>")
}

func TestDirectorPrompt(t *testing.T) {
	t.Parallel()

	decision := DirectorPrompt("decision")
	synthesis := DirectorPrompt("synthesis")
	assert.Contains(t, decision, "decide_worker")
	assert.NotContains(t, decision, "plan_workers", "the decision pass has no planning tool")
	assert.Contains(t, decision, "Writing instructions")
	assert.Contains(t, decision, "not a findings channel")
	assert.Contains(t, synthesis, "plan_workers")
	assert.Contains(t, synthesis, "queue_mutation")
	// An unknown kind falls back to synthesis rather than an empty prompt.
	assert.Equal(t, synthesis, DirectorPrompt(""))
}

func TestDirectorDecision(t *testing.T) {
	t.Parallel()

	activity := FormatWorkerActivity(7,
		[]agent.TurnSummary{{ToolCalls: []agent.ToolCallRecord{{Name: "lab_exec"}}, FlowIDs: []string{"f1"}}},
		"budget", "probe the admin panel")
	out := DirectorDecision("## Lab: demo", "Iteration 2 of 20. Findings filed: 1.",
		activity, "- worker 8 (vantage peer): probe the api", "- iter 1 [silent] \"old angle\" — 2 tools, 0 flows")

	// The role and the actions live in the decision system prompt only.
	assert.NotContains(t, out, "You are the **director**")
	assert.True(t, strings.HasPrefix(out, "## Lab context"), out)
	assert.Contains(t, out, "Iteration 2 of 20")
	assert.Contains(t, out, "## Worker activity")
	assert.Contains(t, out, "### Worker 7")
	assert.Contains(t, out, "lab_exec")
	assert.Contains(t, out, "probe the admin panel")
	assert.Contains(t, out, "## Other alive workers")
	assert.Contains(t, out, "worker 8 (vantage peer)")
	assert.Contains(t, out, "## Recent history")
	assert.Contains(t, out, "iter 1 [silent]")
	assert.Contains(t, out, "exactly one decide_worker call")

	// Optional blocks are omitted when empty.
	bare := DirectorDecision("ctx", "status", activity, "", "")
	assert.NotContains(t, bare, "## Other alive workers")
	assert.NotContains(t, bare, "## Recent history")
}

func TestDirectorSynthesis(t *testing.T) {
	t.Parallel()

	out := DirectorSynthesis("## Lab: demo", "Iteration 2 of 20.", "",
		"**Findings**\n1. x", "2 verified, 1 dismissed",
		"- worker 3 (alive) vantage=client assignment=\"probe /admin\" outcome=candidate",
		"**Verifier follow-up hints (advisory, you decide whether to act):**\n- (filed: XSS) check /upload too")
	assert.NotContains(t, out, "You are the **director**", "the synthesis prompt must not repeat the role")
	assert.True(t, strings.HasPrefix(out, "## Lab context"), out)
	assert.Contains(t, out, "## Workers after decisions")
	assert.Contains(t, out, "worker 3 (alive)")
	assert.Contains(t, out, "outcome=candidate")
	assert.Contains(t, out, "## Verification\n\n2 verified, 1 dismissed")
	assert.Contains(t, out, "**Findings**")
	assert.Contains(t, out, "follow-up hints")

	// Optional sections are omitted when empty.
	bare := DirectorSynthesis("ctx", "status", "", "", "", "", "")
	assert.NotContains(t, bare, "## Verification")
	assert.NotContains(t, bare, "Stall warnings")
	assert.NotContains(t, bare, "## Workers after decisions")
}

func TestFormatWorkerActivity(t *testing.T) {
	t.Parallel()

	turns := []agent.TurnSummary{
		{ToolCalls: []agent.ToolCallRecord{{Name: "lab_exec"}, {Name: "lab_read_source"}}, FlowIDs: []string{"f1", "f2"}},
		{ToolCalls: []agent.ToolCallRecord{
			{Name: "lab_exec", InputSummary: strings.Repeat("i", 300), ResultSummary: strings.Repeat("r", 300)},
			{Name: "report_finding_candidate", IsError: true},
		}, FlowIDs: []string{"f3"}},
	}
	out := FormatWorkerActivity(4, turns, "budget", strings.Repeat("a", 300))
	assert.Contains(t, out, "### Worker 4 — 2 turn(s), escalated: budget")
	assert.Contains(t, out, "Assignment: "+strings.Repeat("a", 199)+"…")
	assert.Contains(t, out, "Turn 1: tools=[lab_exec, lab_read_source] flows=[f1, f2]")
	assert.Contains(t, out, "Turn 2: tools=[lab_exec, report_finding_candidate] flows=[f3]")
	assert.Contains(t, out, "Last turn tool calls (2):")
	// Input and result summaries render truncated to 200.
	assert.Contains(t, out, strings.Repeat("i", 199)+"…")
	assert.Contains(t, out, strings.Repeat("r", 199)+"…")
	assert.NotContains(t, out, strings.Repeat("i", 300))
	assert.Contains(t, out, "[ERROR]")

	// No turns renders the empty shape.
	empty := FormatWorkerActivity(2, nil, "", "angle")
	assert.Contains(t, empty, "### Worker 2")
	assert.Contains(t, empty, "no turns this iteration")
	assert.Contains(t, empty, "escalation: unknown")
}

func TestFormatWorkerHistory(t *testing.T) {
	t.Parallel()

	assert.Empty(t, FormatWorkerHistory(nil))
	out := FormatWorkerHistory([]WorkerHistoryEntry{
		{Iteration: 1, Angle: "probe /api", Outcome: "candidate", ToolCalls: 12, Flows: 3},
		{Iteration: 2, Angle: "", Outcome: "silent", ToolCalls: 0, Flows: 0},
	})
	assert.Contains(t, out, "- iter 1 [candidate] \"probe /api\" — 12 tools, 3 flows")
	assert.Contains(t, out, "- iter 2 [silent] \"(no instruction)\" — 0 tools, 0 flows")
}

func TestReconPrompt(t *testing.T) {
	t.Parallel()

	out := ReconPrompt()
	assert.Contains(t, out, "recon")
	assert.Contains(t, out, "write_recon_summary")
}
