package loop

import (
	"fmt"
	"slices"
	"strings"

	"github.com/go-analyze/bulk"
	"github.com/go-appsec/sectool-agents/secagent/agent"
	"github.com/go-appsec/sectool-agents/secagent/findings"
	"github.com/go-appsec/sectool-agents/secagent/util"
	"github.com/go-appsec/sectool-agents/seclab/pkg/prompts"
	"github.com/go-appsec/sectool-agents/seclab/pkg/roles"
	"github.com/go-appsec/sectool-agents/seclab/pkg/verify"
)

// Escalation reasons mirror secagent's worker drain semantics.
const (
	EscalationSilent    = "silent"
	EscalationError     = "error"
	EscalationBudget    = "budget"
	EscalationCandidate = "candidate"
	// EscalationContextExhausted is the agent's context-out reason. The
	// stall counters treat it like any non-progress run.
	EscalationContextExhausted = "context_exhausted"
)

// IterationOutcome classifies a worker's result for one iteration.
type IterationOutcome string

const (
	// OutcomeFinding links a filed finding to the worker's candidate.
	OutcomeFinding IterationOutcome = "finding"
	// OutcomePossibleFinding heuristically matched a filed finding.
	OutcomePossibleFinding  IterationOutcome = "possible-finding"
	OutcomeDismissed        IterationOutcome = "dismissed"
	OutcomeCandidate        IterationOutcome = "candidate"
	OutcomeSilent           IterationOutcome = "silent"
	OutcomeError            IterationOutcome = "error"
	OutcomeBudget           IterationOutcome = "budget"
	OutcomeContextExhausted IterationOutcome = "context_exhausted"
	OutcomeStopped          IterationOutcome = "stopped"
)

// WorkerHistoryRing caps the per-worker iteration history.
const WorkerHistoryRing = 8

// angleMaxLen caps the history angle so the rendered rows stay compact.
const angleMaxLen = 100

// historyAngle normalizes the assignment for the history ring.
func historyAngle(assignment string) string {
	return util.Truncate(strings.Join(strings.Fields(assignment), " "), angleMaxLen)
}

// turnToolCalls counts the tool calls across one activation's turns.
func turnToolCalls(turns []agent.TurnSummary) int {
	var n int
	for _, t := range turns {
		n += len(t.ToolCalls)
	}
	return n
}

// turnFlows counts the flow ids across one activation's turns.
func turnFlows(turns []agent.TurnSummary) int {
	var n int
	for _, t := range turns {
		n += len(t.FlowIDs)
	}
	return n
}

// WorkerHistoryEntry is one per-iteration outcome row surfaced to the
// director.
type WorkerHistoryEntry = prompts.WorkerHistoryEntry

// workerState is the loop's per-worker bookkeeping. All fields are touched
// on the controller goroutine only.
type workerState struct {
	ID               int
	Vantage          string
	Assignment       string
	Agent            roles.Agent
	AutonomousBudget int
	Alive            bool
	// ProgressNoneStreak counts consecutive runs without candidates or flows.
	ProgressNoneStreak int
	StallWarned        bool
	// Turns are the last activation's summaries, for the director prompt.
	Turns []agent.TurnSummary
	// history is the ring of per-iteration outcomes surfaced to the
	// director, oldest first.
	history     [WorkerHistoryRing]WorkerHistoryEntry
	historyLen  int
	historyHead int
}

// AppendHistory records e in the ring, overwriting the oldest entry once
// WorkerHistoryRing entries are stored.
func (w *workerState) AppendHistory(e WorkerHistoryEntry) {
	w.history[w.historyHead] = e
	w.historyHead = (w.historyHead + 1) % WorkerHistoryRing
	if w.historyLen < WorkerHistoryRing {
		w.historyLen++
	}
}

// RecentHistory returns history entries oldest to newest, or nil when
// none have been recorded.
func (w *workerState) RecentHistory() []WorkerHistoryEntry {
	if w.historyLen == 0 {
		return nil
	}
	out := make([]WorkerHistoryEntry, 0, w.historyLen)
	start := (w.historyHead - w.historyLen + WorkerHistoryRing) % WorkerHistoryRing
	for i := 0; i < w.historyLen; i++ {
		out = append(out, w.history[(start+i)%WorkerHistoryRing])
	}
	return out
}

// DeriveIterationOutcome classifies w's iteration result with secagent's
// outcome precedence: a filed finding linking the worker's candidate, a
// heuristic match, a dismissal, a still-pending candidate, then the
// escalation class. candidateIDs are the ids the worker filed this
// iteration, filed and dismissed the verifier's decisions this pass.
func DeriveIterationOutcome(w *workerState, escalations map[int]string, candidates *findings.CandidatePool,
	candidateIDs []string, filed []findings.FindingFiled, dismissed []verify.CandidateDismissal) IterationOutcome {
	if !w.Alive {
		return OutcomeStopped
	}
	mine := bulk.SliceToSet(candidateIDs)

	var mineSnapshots []findings.FindingCandidate
	for id := range mine {
		if c := candidates.ByID(id); c != nil {
			mineSnapshots = append(mineSnapshots, *c)
		}
	}

	var tierMatched bool
	for _, f := range filed {
		for _, cid := range f.SupersedesCandidateIDs {
			if _, ok := mine[cid]; ok {
				return OutcomeFinding
			}
		}
		if !tierMatched && len(mineSnapshots) > 0 {
			ids, _ := findings.MatchPendingCandidatesTiered(f, mineSnapshots)
			if len(ids) > 0 {
				tierMatched = true
			}
		}
	}
	if tierMatched {
		return OutcomePossibleFinding
	}

	for _, d := range dismissed {
		if _, ok := mine[d.CandidateID]; ok {
			return OutcomeDismissed
		}
	}

	for id := range mine {
		if c := candidates.ByID(id); c != nil && c.Status == findings.CandidateStatusPending {
			return OutcomeCandidate
		}
	}

	switch escalations[w.ID] {
	case EscalationError:
		return OutcomeError
	case EscalationContextExhausted:
		return OutcomeContextExhausted
	case EscalationBudget:
		return OutcomeBudget
	}
	return OutcomeSilent
}

// PrematureDoneGuard rejects end_run before MinIterationsForDone when zero
// findings have been filed: models routinely confuse done with direction_done.
type PrematureDoneGuard struct {
	MinIterations int
}

// AllowEndRun reports whether end_run may proceed, with the rejection reason.
func (g *PrematureDoneGuard) AllowEndRun(iteration, findingsCount int) error {
	if g == nil {
		return nil
	}
	if findingsCount == 0 && iteration < g.MinIterations {
		return fmt.Errorf("end_run rejected: iteration %d is before the guard (%d) with zero findings; "+
			"use direction_done to close the iteration", iteration, g.MinIterations)
	}
	return nil
}

// UpdateStallStreaks adjusts each alive worker's ProgressNoneStreak from its
// last run outcome. Silent/error/budget increment, candidate resets.
func UpdateStallStreaks(workers []*workerState, escalations map[int]string, flowsPerWorker map[int]int) {
	for _, w := range workers {
		if !w.Alive {
			continue
		}
		switch escalations[w.ID] {
		case EscalationSilent, EscalationError, EscalationContextExhausted:
			w.ProgressNoneStreak++
		case EscalationCandidate:
			w.ProgressNoneStreak = 0
			w.StallWarned = false
		case EscalationBudget:
			if flowsPerWorker[w.ID] == 0 {
				w.ProgressNoneStreak++
			} else {
				w.ProgressNoneStreak = 0
				w.StallWarned = false
			}
		}
	}
}

// FormatStallWarnings renders the stall-warning block for the director
// prompt, or "" when no worker is at/above warnAfter un-latched.
func FormatStallWarnings(workers []*workerState, warnAfter int) string {
	ids := make([]int, 0, len(workers))
	byID := map[int]*workerState{}
	for _, w := range workers {
		if !w.Alive {
			continue
		}
		byID[w.ID] = w
		if w.ProgressNoneStreak >= warnAfter && !w.StallWarned {
			ids = append(ids, w.ID)
		}
	}
	slices.Sort(ids)
	if len(ids) == 0 {
		return ""
	}
	lines := make([]string, 0, len(ids))
	for _, id := range ids {
		lines = append(lines, fmt.Sprintf(
			"- Worker %d has had %d consecutive runs without progress. Expand its plan with concrete next steps or stop it.",
			id, byID[id].ProgressNoneStreak))
	}
	return "**Stall warnings:**\n" + strings.Join(lines, "\n")
}

// LatchStallWarnings marks warned workers so the warning shows once.
func LatchStallWarnings(workers []*workerState, warnAfter int) {
	for _, w := range workers {
		if w.Alive && w.ProgressNoneStreak >= warnAfter {
			w.StallWarned = true
		}
	}
}

// EnforceStallStops returns the workers to force-stop at stopAfter.
func EnforceStallStops(workers []*workerState, stopAfter int) []*workerState {
	return bulk.SliceFilter(func(w *workerState) bool {
		return w.Alive && w.ProgressNoneStreak >= stopAfter
	}, workers)
}
