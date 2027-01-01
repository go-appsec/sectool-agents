// Package verify drives the verification phase: verifier substeps over
// pending candidates, baseline restores for clean reproductions, and
// the dedup-reviewed write path.
package verify

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"sync"

	"github.com/go-appsec/sectool-agents/secagent/agent"
	"github.com/go-appsec/sectool-agents/secagent/findings"
	"github.com/go-appsec/sectool-agents/secagent/util"
	"github.com/go-appsec/sectool-agents/seclab/pkg/logx"
	"github.com/go-appsec/sectool-agents/seclab/pkg/operator"
	"github.com/go-appsec/sectool-agents/seclab/pkg/roles"
	"github.com/go-appsec/sectool-agents/seclab/pkg/runstate"
)

// idleRetries bounds consecutive no-op verifier drains. Idle re-prompts do
// not consume the substep cap.
const idleRetries = 3

// RestorePolicy names when the driver restores to baseline.
type RestorePolicy string

// Restore policies.
const (
	// RestoreNever disables controller-driven restores.
	RestoreNever RestorePolicy = "never"
	// RestoreIteration restores at the start of each verification pass
	// when mutations are active since the baseline.
	RestoreIteration RestorePolicy = "iteration"
	// RestoreAlways restores for every verification pass.
	RestoreAlways RestorePolicy = "always"
	// RestoreAuto restores when the candidate's variant differs from current
	// or the verifier requests it. The default.
	RestoreAuto RestorePolicy = "auto"
)

// Default is the default restore policy.
const Default = RestoreAuto

// Restorer is the baseline restore seam. *operator.Executor satisfies it.
type Restorer interface {
	Restore(ctx context.Context) (operator.RestoreResult, error)
}

var _ Restorer = (*operator.Executor)(nil)

// DecisionQueue holds the verifier's cross-substep decisions.
type DecisionQueue struct {
	mu          sync.Mutex
	Findings    []findings.FindingFiled
	Dismissals  []CandidateDismissal
	DoneSummary string
	Done        bool
	// cleanReproduce lists candidate ids the verifier asked to restore for.
	cleanReproduce []string
	// filedTotal and dismissedTotal accumulate every decision this pass,
	// surviving the per-substep takes so callers can read them after the
	// pass.
	filedTotal     []findings.FindingFiled
	dismissedTotal []CandidateDismissal
}

// CandidateDismissal records a dismissal.
type CandidateDismissal struct {
	CandidateID  string
	Reason       string
	FollowUpHint string
}

// IsDone reports whether verification_done fired.
func (q *DecisionQueue) IsDone() bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.Done
}

// DoneText returns the verification summary, empty before done.
func (q *DecisionQueue) DoneText() string {
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.DoneSummary
}

// AddFinding records a filed finding (VerifierSink).
func (q *DecisionQueue) AddFinding(f findings.FindingFiled) {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.Findings = append(q.Findings, f)
	q.filedTotal = append(q.filedTotal, f)
}

// AddDismissal records a dismissal (VerifierSink).
func (q *DecisionQueue) AddDismissal(candidateID, reason, followUpHint string) {
	q.mu.Lock()
	defer q.mu.Unlock()
	d := CandidateDismissal{
		CandidateID: candidateID, Reason: reason, FollowUpHint: followUpHint,
	}
	q.Dismissals = append(q.Dismissals, d)
	q.dismissedTotal = append(q.dismissedTotal, d)
}

// FindingsFiled returns every finding filed this pass, including the
// ones earlier substeps already took.
func (q *DecisionQueue) FindingsFiled() []findings.FindingFiled {
	q.mu.Lock()
	defer q.mu.Unlock()
	return slices.Clone(q.filedTotal)
}

// Dismissed returns every dismissal recorded this pass, including the
// ones earlier substeps already took.
func (q *DecisionQueue) Dismissed() []CandidateDismissal {
	q.mu.Lock()
	defer q.mu.Unlock()
	return slices.Clone(q.dismissedTotal)
}

// SetCleanReproduce records a clean-reproduce request (VerifierSink).
func (q *DecisionQueue) SetCleanReproduce(candidateID string) error {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.cleanReproduce = append(q.cleanReproduce, candidateID)
	return nil
}

// SetVerificationDone marks the phase complete (VerifierSink).
func (q *DecisionQueue) SetVerificationDone(summary string) {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.DoneSummary = summary
	q.Done = true
}

// CleanReproduce drains the pending clean-reproduce requests.
func (q *DecisionQueue) CleanReproduce() []string {
	q.mu.Lock()
	defer q.mu.Unlock()
	out := q.cleanReproduce
	q.cleanReproduce = nil
	return out
}

// TakeFindings returns and clears the findings filed since the last take,
// so each substep consumes only its own decisions.
func (q *DecisionQueue) TakeFindings() []findings.FindingFiled {
	q.mu.Lock()
	defer q.mu.Unlock()
	out := q.Findings
	q.Findings = nil
	return out
}

// TakeDismissals returns and clears the dismissals filed since the last
// take.
func (q *DecisionQueue) TakeDismissals() []CandidateDismissal {
	q.mu.Lock()
	defer q.mu.Unlock()
	out := q.Dismissals
	q.Dismissals = nil
	return out
}

// Reset clears the iteration-scoped state.
func (q *DecisionQueue) Reset() {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.Findings = nil
	q.Dismissals = nil
	q.DoneSummary = ""
	q.Done = false
	q.cleanReproduce = nil
	q.filedTotal = nil
	q.dismissedTotal = nil
}

// Input is one verification pass.
type Input struct {
	Verifier   roles.Agent
	Queue      *DecisionQueue
	Candidates *findings.CandidatePool
	Writer     *findings.FindingWriter
	Reviewer   findings.DedupReviewer
	Restorer   Restorer
	Policy     RestorePolicy
	// CurrentVariant reads the lab's live variant hash, so a restore
	// updates what the next substep compares against.
	CurrentVariant func() string
	// BaselineVariant is the captured baseline's variant hash, used by
	// the auto policy to detect ledger divergence and by the
	// weakening-only downgrade.
	BaselineVariant string
	// DivergentExec reports whether recon or the verifier ran lab_exec since
	// the last baseline restore. Raw exec bypasses the ledger, so the auto
	// policy treats it like a variant mismatch. Nil means none.
	DivergentExec func() bool
	// Ledger is the live mutation ledger, the fallback harness source
	// when a finding links no candidate.
	Ledger *runstate.Ledger
	// NetworkMode is the run's effective network mode for the harness
	// stamp.
	NetworkMode string
	// MaxSubsteps bounds the pass, zero uses DefaultMaxSubsteps.
	MaxSubsteps int
	// ContinuePrompt builds the substep N>1 requeue prompt.
	ContinuePrompt func(pending []findings.FindingCandidate, filed, dismissed int, substep, max int) string
	Log            logx.Logger
}

// DefaultMaxSubsteps is the hard cap on verifier substeps when Input
// leaves it unset.
const DefaultMaxSubsteps = 6

// Run drives the verifier over the pending candidates and returns the
// summary for the director prompt. The restore decision is computed once
// per pass from the full pending set plus a freshly read current variant.
// Explicit verifier requests can each force one more restore. Findings
// recorded before a failed drain are still written.
func Run(ctx context.Context, in Input) string {
	in.Queue.Reset()
	if len(in.Candidates.Pending()) == 0 {
		logx.Emit(in.Log, "verify", "no pending candidates; skipping", nil)
		return "No pending candidates this iteration."
	}

	maxSubsteps := in.MaxSubsteps
	if maxSubsteps <= 0 {
		maxSubsteps = DefaultMaxSubsteps
	}
	var currentVariant string
	if in.CurrentVariant != nil {
		currentVariant = in.CurrentVariant()
	}

	// One policy restore per pass, decided up front: policy always, any
	// pending candidate's variant differing from current, the lab
	// diverging from the baseline variant, or raw exec since the last
	// restore.
	var restored bool
	if reason := restoreReason(in, in.Candidates.Pending(), currentVariant); reason != "" {
		logx.Emit(in.Log, "verify", "restore policy", map[string]any{"reason": reason})
		if doRestore(ctx, in) {
			restored = true
			if in.CurrentVariant != nil {
				currentVariant = in.CurrentVariant()
			}
		}
	}

	var filedCount, dismissedCount int
	idleStreak := 0
	for substep := 1; substep <= maxSubsteps; {
		pending := in.Candidates.Pending()
		if len(pending) == 0 {
			break
		}

		// A verifier-requested restore lands before the next drain, at
		// most once per request.
		requested := in.Queue.CleanReproduce()
		switch {
		case len(requested) == 0:
		case in.Policy == RestoreNever:
			logx.Emit(in.Log, "verify", "restore policy never: clean-reproduce request declined", map[string]any{"requested": requested})
		case !restored:
			logx.Emit(in.Log, "verify", "verifier requested restore", map[string]any{"requested": requested})
			if doRestore(ctx, in) {
				restored = true
				if in.CurrentVariant != nil {
					currentVariant = in.CurrentVariant()
				}
				// A restore changes the lab under the verifier: the next
				// drain is working with new state, not idling.
				idleStreak = 0
			}
		default:
			logx.Emit(in.Log, "verify", "restore already ran this pass; request deferred to the next pass", map[string]any{"requested": requested})
		}

		if substep > 1 {
			// Cumulative counts: the queue is drained every substep, so its
			// live counts would always read zero here
			in.Verifier.Query(in.ContinuePrompt(
				pending, filedCount, dismissedCount, substep, maxSubsteps))
		} else if idleStreak > 0 {
			in.Verifier.Query(idleNudge)
		}

		turn, drainErr := in.Verifier.Drain(ctx)

		// Consume only this substep's decisions so re-processing cannot
		// duplicate writes.
		filed := in.Queue.TakeFindings()
		dismissals := in.Queue.TakeDismissals()
		filedCount += applyFindings(ctx, in, filed, pending, currentVariant, restored)
		dismissedCount += applyDismissals(in, dismissals)

		if drainErr != nil {
			logx.Emit(in.Log, "verify", "drain error", map[string]any{"err": drainErr.Error()})
			break
		}
		if in.Queue.IsDone() {
			break
		}
		if productive(turn, len(filed)+len(dismissals), len(pending), len(in.Candidates.Pending())) {
			idleStreak = 0
			substep++
			continue
		}
		idleStreak++
		logx.Emit(in.Log, "verify", "idle verifier drain", map[string]any{"substep": substep})
		if idleStreak >= idleRetries {
			logx.Emit(in.Log, "verify", "idle drain limit reached", map[string]any{"pending": len(in.Candidates.Pending())})
			break
		}
	}

	if in.Queue.IsDone() && in.Queue.DoneText() != "" {
		return in.Queue.DoneText()
	}
	return fmt.Sprintf("Verification phase ended with %d filed, %d dismissed, %d still pending.",
		filedCount, dismissedCount, len(in.Candidates.Pending()))
}

// idleNudge re-prompts an idle verifier without consuming the substep cap.
const idleNudge = "No tool calls came back. Continue verifying the pending candidates, or call verification_done when none remain."

// restoreReason decides the once-per-pass restore and names it for the
// log: policy always, a pending candidate's variant differing from
// current, the iteration policy when mutations are active since the
// baseline, or (auto only) the lab diverging from the baseline variant
// or a raw exec since the last restore.
func restoreReason(in Input, pending []findings.FindingCandidate, currentVariant string) string {
	if in.Restorer == nil || in.Policy == RestoreNever {
		return ""
	}
	if in.Policy == RestoreAlways {
		return "policy always"
	}
	for _, c := range pending {
		if c.Meta.Variant != "" && c.Meta.Variant != currentVariant {
			return "pending candidate variant differs from current"
		}
	}
	if in.Policy == RestoreIteration {
		if in.BaselineVariant != "" && currentVariant != in.BaselineVariant {
			return "iteration policy: mutations active since baseline"
		}
		return ""
	}
	if in.Policy != RestoreAuto {
		return ""
	}
	if in.BaselineVariant != "" && currentVariant != in.BaselineVariant {
		return "lab diverged from the baseline variant"
	}
	if in.DivergentExec != nil && in.DivergentExec() {
		return "recon or verifier ran lab_exec since the last restore"
	}
	return ""
}

// doRestore runs one baseline restore, reporting success.
func doRestore(ctx context.Context, in Input) bool {
	result, err := in.Restorer.Restore(ctx)
	if err != nil {
		logx.Emit(in.Log, "verify", "baseline restore failed", map[string]any{"err": err.Error()})
		return false
	}
	logx.Emit(in.Log, "verify", "baseline restore", map[string]any{
		"variant": result.Variant, "elapsed": result.Duration.String(),
	})
	return true
}

// applyFindings writes the substep's filed findings through dedup review
// and resolves their candidate links. Returns the number of files
// persisted. The harness attribution is stamped here from controller
// state, never from the model.
func applyFindings(ctx context.Context, in Input, filed []findings.FindingFiled, pendingBefore []findings.FindingCandidate, currentVariant string, restored bool) int {
	// A clean reproduce is one where the pass restored and the lab sits
	// at the baseline variant: the verifier's verdict is trusted there,
	// so weakening-only downgrades only fire on a diverged lab.
	diverged := !restored || currentVariant != in.BaselineVariant
	applied := 0
	seen := map[string]struct{}{}
	for _, f := range filed {
		// Slug the title so case variants dedup the way the writer does.
		key := util.Slugify(f.Title) + "|" + findings.CanonicalEndpoint(f.Endpoint)
		if _, dup := seen[key]; dup {
			for _, cid := range f.SupersedesCandidateIDs {
				in.Candidates.Mark(cid, findings.CandidateStatusVerified)
			}
			continue
		}
		seen[key] = struct{}{}

		linked := linkedCandidate(f, pendingBefore)
		if linked == nil {
			logx.Emit(in.Log, "finding", "orphan finding: no pending candidate matched", map[string]any{"title": f.Title})
		}
		if f.HardeningReason == "" {
			if reason, ok := weakeningOnlyRepro(linked, in.BaselineVariant, diverged); ok {
				f.HardeningReason = reason
				logx.Emit(in.Log, "finding", "weakening-only repro downgraded", map[string]any{"reason": reason})
			}
		}
		if len(f.FlowIDs) == 0 && linked != nil {
			f.FlowIDs = linked.FlowIDs
		}
		f.Harness = stampedHarness(in, linked, currentVariant, restored)
		if f.HardeningReason != "" && linked != nil && linked.Meta.Variant != "" {
			// A hardening note reproduces under the candidate's variant,
			// not the post-restore current one.
			f.Harness.Variant = linked.Meta.Variant
		}
		if f.HardeningReason != "" {
			path, wrote, err := in.Writer.WriteHardening(f)
			if err != nil {
				logx.Emit(in.Log, "finding", "hardening write failed", map[string]any{"err": err.Error()})
				continue
			}
			if wrote {
				applied++
				logx.Emit(in.Log, "finding", "hardening note written", map[string]any{"path": path})
			} else {
				logx.Emit(in.Log, "finding", "hardening note deduped", map[string]any{"path": path})
			}
			resolveCandidates(in, f, pendingBefore)
			continue
		}
		wrote, path, err := findings.ReviewAndWrite(ctx, in.Reviewer, in.Writer, f, in.Log)
		if err != nil {
			logx.Emit(in.Log, "finding", "write failed", map[string]any{"err": err.Error()})
			continue
		}
		if wrote {
			applied++
			logx.Emit(in.Log, "finding", "written", map[string]any{"path": path, "title": f.Title})
		}
		resolveCandidates(in, f, pendingBefore)
	}
	return applied
}

// linkedCandidate resolves the candidate a filed finding supersedes, by
// explicit ids first, then the tiered title/endpoint match on the
// substep's pending snapshot.
func linkedCandidate(filed findings.FindingFiled, pending []findings.FindingCandidate) *findings.FindingCandidate {
	ids := filed.SupersedesCandidateIDs
	if len(ids) == 0 {
		tierMatched, tier := findings.MatchPendingCandidatesTiered(filed, pending)
		if !tier.Terminal() {
			return nil
		}
		ids = tierMatched
	}
	for _, cid := range ids {
		for i := range pending {
			if pending[i].CandidateID == cid {
				return &pending[i]
			}
		}
	}
	return nil
}

// stampedHarness builds the controller-owned harness attribution. The
// model cannot set these fields, so a finding files with them filled or
// not at all.
func stampedHarness(in Input, linked *findings.FindingCandidate, currentVariant string, restored bool) findings.HarnessContext {
	h := findings.HarnessContext{
		Variant:     currentVariant,
		NetworkMode: in.NetworkMode,
	}
	if linked != nil {
		h.Vantage = linked.Meta.Vantage
		h.LedgerIDs = linked.Meta.LedgerActive
	}
	if len(h.LedgerIDs) == 0 && in.Ledger != nil {
		h.LedgerIDs = in.Ledger.ActiveIDs()
	}
	h.CleanRepro = "no"
	if restored {
		h.CleanRepro = "yes"
	}
	return h
}

// weakeningOnlyRepro reports whether the linked candidate only
// reproduces under harness weakening or demo entries, so the write must
// downgrade to a hardening note. Baseline entries are the lab's
// own intentional setup, so they ride along. Any other tier blocks it.
// A finding filed after a clean restore onto the baseline variant is
// trusted instead: diverged is false there and the downgrade never
// fires.
func weakeningOnlyRepro(linked *findings.FindingCandidate, baselineVariant string, diverged bool) (string, bool) {
	if !diverged {
		return "", false
	}
	if linked == nil || linked.Meta.Variant == "" || linked.Meta.Variant == baselineVariant {
		return "", false
	}
	if len(linked.Meta.LedgerEntries) == 0 {
		return "", false
	}
	ids := make([]string, 0, len(linked.Meta.LedgerEntries))
	for _, ref := range linked.Meta.LedgerEntries {
		switch ref.Tier {
		case string(operator.TierWeakening), string(operator.TierDemo):
			ids = append(ids, ref.ID)
		case string(operator.TierBaseline):
		default:
			return "", false
		}
	}
	if len(ids) == 0 {
		return "", false
	}
	return "filed on a lab diverged from baseline with weakening entries active: " +
		strings.Join(ids, ", ") + ". Reproduce from baseline to file as a finding.", true
}

// resolveCandidates marks the candidates a filed finding supersedes, plus
// unambiguous title+endpoint matches.
func resolveCandidates(in Input, filed findings.FindingFiled, pending []findings.FindingCandidate) {
	resolved := filed.SupersedesCandidateIDs
	if len(resolved) == 0 {
		tierMatched, tier := findings.MatchPendingCandidatesTiered(filed, pending)
		if tier.Terminal() {
			resolved = tierMatched
		}
	}
	for _, cid := range resolved {
		in.Candidates.Mark(cid, findings.CandidateStatusVerified)
	}
}

// applyDismissals marks the substep's dismissed candidates. Returns the count.
func applyDismissals(in Input, dismissals []CandidateDismissal) int {
	count := 0
	for _, dm := range dismissals {
		c := in.Candidates.ByID(dm.CandidateID)
		if c == nil || c.Status != findings.CandidateStatusPending {
			continue
		}
		in.Candidates.Mark(dm.CandidateID, findings.CandidateStatusDismissed)
		count++
		logx.Emit(in.Log, "finding", "candidate dismissed", map[string]any{"candidate_id": dm.CandidateID})
	}
	return count
}

// productive reports whether a verifier drain changed observable state:
// it called a tool, recorded decisions, or resolved candidates.
func productive(turn agent.TurnSummary, decisions, pendingBefore, pendingAfter int) bool {
	return len(turn.ToolCalls) > 0 || decisions > 0 || pendingAfter != pendingBefore
}
