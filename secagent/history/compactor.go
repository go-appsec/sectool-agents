package history

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/go-appsec/sectool-agents/secagent/agent"
)

// ErrStaleSnapshot is reported through OnCallbackError when a compaction
// write-back is dropped because the history changed during the aux callback.
var ErrStaleSnapshot = errors.New("compaction write-back skipped: history changed during aux callback")

// CompactorOptions configures a LayeredCompactor.
type CompactorOptions struct {
	Compaction       agent.CompactionOptions
	RetireOnPressure bool
	// AuxTimeout bounds each aux callback (self-prune, distill); 0 falls back
	// to defaultAuxTimeout.
	AuxTimeout time.Duration
	// AuxCallBudget caps aux LLM calls per compaction pass; 0 falls back to
	// defaultAuxCallBudget.
	AuxCallBudget         int
	OnSelfPruneCandidates func(context.Context, *AuxBudget, []agent.Message) ([]string, error)
	OnDistillResults      func(context.Context, *AuxBudget, []agent.Message) ([]agent.Message, error)
	OnSelfPruneApplied    func([]string)
	// OnCallbackError logs failures from aux passes.
	OnCallbackError func(error)
	OnCompact       func(agent.CompactionReport)
}

// NewLayeredCompactor returns a LayeredCompactor with the given options.
func NewLayeredCompactor(opts CompactorOptions) *LayeredCompactor {
	return &LayeredCompactor{opts: opts}
}

// LayeredCompactor implements agent.Compactor with layered compaction passes.
type LayeredCompactor struct {
	mu   sync.Mutex
	opts CompactorOptions
}

// SetOnSelfPruneApplied swaps in a new post-apply hook; safe under concurrent use.
func (c *LayeredCompactor) SetOnSelfPruneApplied(f func([]string)) {
	c.mu.Lock()
	defer c.mu.Unlock()

	c.opts.OnSelfPruneApplied = f
}

func (c *LayeredCompactor) currentOpts() CompactorOptions {
	c.mu.Lock()
	defer c.mu.Unlock()

	return c.opts
}

// highWatermark returns defaulted options and h's compaction trigger.
func (c *LayeredCompactor) highWatermark(h *agent.History) (CompactorOptions, int) {
	opts := c.currentOpts()
	agent.ApplyCompactionDefaults(&opts.Compaction)
	return opts, int(float64(h.EffectiveMaxContext()) * opts.Compaction.HighWatermark)
}

// ShouldCompact reports whether h's estimate meets or exceeds the high watermark.
func (c *LayeredCompactor) ShouldCompact(h *agent.History) bool {
	_, high := c.highWatermark(h)
	return h.EstimateTokens() >= high
}

// MaybeCompact runs layered compaction when h crosses the high watermark.
// Returns agent.ErrRetireOnPressure when RetireOnPressure is set.
func (c *LayeredCompactor) MaybeCompact(ctx context.Context, h *agent.History) error {
	opts, high := c.highWatermark(h)
	if h.EstimateTokens() < high {
		return nil
	}
	if opts.RetireOnPressure {
		return agent.ErrRetireOnPressure
	}

	recoveryGoal := int(float64(h.EffectiveMaxContext()) * opts.Compaction.RecoveryThreshold)
	startTokens := h.EstimateTokens()
	aux := newAuxBudget(opts.AuxCallBudget)

	aggregate := agent.CompactionReport{Before: startTokens}
	defer func() {
		aggregate.After = h.EstimateTokens()
		if opts.OnCompact != nil && len(aggregate.PassesApplied) > 0 {
			opts.OnCompact(aggregate)
		}
	}()

	r0 := agent.CompactErrorsOnly(h, opts.Compaction)
	aggregate = agent.MergeReports(aggregate, r0)
	if h.EstimateTokens() < high {
		return nil
	}

	if startTokens-h.EstimateTokens() < recoveryGoal && opts.OnSelfPruneCandidates != nil {
		rB := c.runSelfPrune(ctx, h, opts, aux)
		aggregate = agent.MergeReports(aggregate, rB)
		if h.EstimateTokens() < high {
			return nil
		}
	}

	if startTokens-h.EstimateTokens() < recoveryGoal && opts.OnDistillResults != nil {
		rC := runDistill(ctx, h, opts, aux)
		aggregate = agent.MergeReports(aggregate, rC)
		if h.EstimateTokens() < high {
			return nil
		}
	}

	r1, err := agent.CompactRemainder(h, opts.Compaction)
	aggregate = agent.MergeReports(aggregate, r1)
	return err
}

// runSelfPrune applies self-prune drops; fails open on callback errors and
// skips the write-back when the history changed during the callback.
func (c *LayeredCompactor) runSelfPrune(ctx context.Context, h *agent.History,
	opts CompactorOptions, aux *AuxBudget) agent.CompactionReport {
	before := h.EstimateTokens()
	report := agent.CompactionReport{Before: before, After: before}
	ctx, cancel := auxContext(ctx, opts.AuxTimeout)
	defer cancel()
	skippedBefore := aux.Skipped()
	version := h.Generation()
	snap := h.Snapshot()
	dropIDs, err := opts.OnSelfPruneCandidates(ctx, aux, snap)
	report.AuxCallsSkipped = aux.Skipped() - skippedBefore
	if err != nil {
		if opts.OnCallbackError != nil {
			opts.OnCallbackError(err)
		}
		return report
	}
	if len(dropIDs) == 0 {
		return report
	}
	dropSet := buildDropSet(dropIDs)
	if len(dropSet) == 0 {
		return report
	}
	// hook reports only IDs actually present; requests can reference
	// results already pruned by an earlier pass
	dropped := DroppedToolResultIDs(snap, dropSet)
	if len(dropped) == 0 {
		return report
	}
	pruned, _, _ := PruneToolResults(snap, dropSet, nil)
	if !h.ReplaceAllIfUnchanged(version, pruned) {
		if opts.OnCallbackError != nil {
			opts.OnCallbackError(ErrStaleSnapshot)
		}
		return report
	}
	report.SelfPrunedCalls = len(dropped)
	report.PassesApplied = append(report.PassesApplied, "self-prune")
	report.After = h.EstimateTokens()
	// re-read under lock to capture dynamic SetOnSelfPruneApplied updates
	if hook := c.currentOpts().OnSelfPruneApplied; hook != nil {
		hook(dropped)
	}
	return report
}

// runDistill applies distill replacement; fails open on callback errors and
// skips the write-back when the history changed during the callback.
func runDistill(ctx context.Context, h *agent.History, opts CompactorOptions, aux *AuxBudget) agent.CompactionReport {
	before := h.EstimateTokens()
	report := agent.CompactionReport{Before: before, After: before}
	ctx, cancel := auxContext(ctx, opts.AuxTimeout)
	defer cancel()
	skippedBefore := aux.Skipped()
	version := h.Generation()
	snap := h.Snapshot()
	replacement, err := opts.OnDistillResults(ctx, aux, snap)
	report.AuxCallsSkipped = aux.Skipped() - skippedBefore
	if err != nil {
		if opts.OnCallbackError != nil {
			opts.OnCallbackError(err)
		}
		return report
	}
	if len(replacement) == 0 {
		return report
	}
	distilled := countDistilledChanges(snap, replacement)
	if distilled == 0 {
		return report
	}
	if !h.ReplaceAllIfUnchanged(version, replacement) {
		if opts.OnCallbackError != nil {
			opts.OnCallbackError(ErrStaleSnapshot)
		}
		return report
	}
	report.DistilledResults = distilled
	report.PassesApplied = append(report.PassesApplied, "distill")
	report.After = h.EstimateTokens()
	return report
}

// countDistilledChanges counts tool-result messages whose Content changed.
func countDistilledChanges(before, after []agent.Message) int {
	n := len(before)
	if len(after) < n {
		n = len(after)
	}
	var changed int
	for i := 0; i < n; i++ {
		if before[i].Role != agent.RoleTool || after[i].Role != agent.RoleTool {
			continue
		}

		if before[i].Content != after[i].Content {
			changed++
		}
	}
	return changed
}
