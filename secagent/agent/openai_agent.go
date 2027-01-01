package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/go-appsec/sectool-agents/secagent/util"
	"github.com/jentfoo/ajent/llm"
	"github.com/jentfoo/ajent/llm/httputil"
	"github.com/jentfoo/ajent/llm/loop"
)

// OpenAIAgentConfig configures a single agent instance.
type OpenAIAgentConfig struct {
	Model            string
	SystemPrompt     string
	Pool             *ClientPool
	MaxContext       int
	PerToolTimeout   time.Duration // tool timeout, 0 defaults to 2m
	MaxParallelTools int           // concurrent tool dispatch cap, 1 is serial, 0 defaults to 4
	MaxTurnsPerAgent int           // model round cap per Drain
	// KeepThinkTurns is the count of recent assistant messages that retain
	// <think> blocks on replay. 0 strips all. Inline handler only.
	KeepThinkTurns int
	// Reasoning is the format-specific reasoning handler. Nil defaults to
	// the inline handler.
	Reasoning ReasoningHandler
	// OnHardTruncate fires after overflow recovery truncates history.
	OnHardTruncate func(CompactionReport)
	// OnContextOverflow fires when the model rejects a request for context length.
	OnContextOverflow func()
	// OnToolStart fires before a tool handler runs (optional).
	OnToolStart func(name string, args json.RawMessage)
	// OnToolEnd fires after a tool handler returns (optional). timedOut is true when PerToolTimeout fired.
	// errText is truncated result text when isError is true, else empty.
	OnToolEnd func(name string, args json.RawMessage, elapsed time.Duration, isError, timedOut bool, errText string)
	// OnMalformedCall is called when tool arg repair fails (optional).
	OnMalformedCall func(name string, err error)
	// OnStepNotes receives repaired call IDs and dropped unmatched results.
	OnStepNotes func(notes []string)
	// OnFuzzyToolMatch fires when a tool-name lookup miss was recovered via fuzzy fallback.
	// received is the model-emitted name. resolved is the registered name that ran.
	OnFuzzyToolMatch func(received, resolved string)
	// OnRequestStart fires before each request. attempt includes retries.
	OnRequestStart func(attempt int)
	// OnRequestEnd receives each attempt's usage, stop reason, error, and elapsed time.
	// Elapsed includes time waiting for a pool slot.
	OnRequestEnd func(attempt int, elapsed time.Duration, tokensIn, tokensOut int, stop string, err error)
	// FlowIDExtractor (optional) extracts flow IDs from inputs/results/text.
	FlowIDExtractor func(sources ...any) []string
	// Compactor manages context compaction. Nil disables passes but not overflow recovery.
	// ErrRetireOnPressure ends Drain so the controller can retire and summarize.
	Compactor Compactor
}

// toolRegistry is an immutable tool snapshot read lock-free per step.
type toolRegistry struct {
	// defs keeps first-seen order and the last definition for each name
	defs []ToolDef
	// loopTools exposes deduplicated tools to the kernel
	loopTools []loop.Tool
	// handlers maps registered names to handlers. canonNames supports fuzzy fallback.
	handlers   map[string]ToolHandler
	canonNames map[string]string
}

// drainHandle identifies an active Drain and signals when its appends finish.
type drainHandle struct {
	cancel context.CancelFunc
	done   chan struct{}
}

// OpenAIAgent implements Agent over an OpenAI-compatible endpoint.
type OpenAIAgent struct {
	cfg     OpenAIAgentConfig
	history *History
	reg     atomic.Pointer[toolRegistry]
	mu      sync.Mutex
	drain   *drainHandle // cancel handle of the active Drain, nil when idle
	// sleep overrides kernel retry backoff. Nil uses the default.
	sleep func(ctx context.Context, d time.Duration) error
}

// ErrNoLoopProvider reports a Drain without a provider binding.
var ErrNoLoopProvider = errors.New("pool client exposes no llm.Provider for Drain")

// errCompactionFailed marks non-pressure compaction failures for silent escalation.
var errCompactionFailed = errors.New("compaction failed")

// buildRegistry derives the immutable lookup structures for defs.
func (a *OpenAIAgent) buildRegistry(defs []ToolDef) *toolRegistry {
	reg := &toolRegistry{
		handlers:   make(map[string]ToolHandler, len(defs)),
		canonNames: make(map[string]string, len(defs)),
	}
	defsByName := make(map[string]ToolDef, len(defs))
	tools := make(map[string]loop.Tool, len(defs))
	var order []string
	for _, d := range defs {
		if _, seen := defsByName[d.Name]; !seen {
			order = append(order, d.Name)
		}
		defsByName[d.Name] = d // last definition wins
		if d.Handler == nil {
			continue // tool is unavailable
		}
		reg.handlers[d.Name] = d.Handler
		tools[d.Name] = a.loopTool(d)
		c := canonicalToolName(d.Name)
		// first canonical name wins for fuzzy fallback
		if _, exists := reg.canonNames[c]; !exists {
			reg.canonNames[c] = d.Name
		}
	}
	for _, name := range order {
		reg.defs = append(reg.defs, defsByName[name])
		if tool, ok := tools[name]; ok { // nil-handler tools have no loopTool
			reg.loopTools = append(reg.loopTools, tool)
		}
	}
	return reg
}

// loopTool maps a tool definition to the kernel.
func (a *OpenAIAgent) loopTool(d ToolDef) loop.Tool {
	// default object schema when none is provided
	var params []byte
	if d.Schema != nil {
		params, _ = json.Marshal(d.Schema)
	}
	if len(params) == 0 {
		params = []byte(`{"type":"object"}`)
	}
	return loop.Tool{
		Name:        d.Name,
		Description: d.Description,
		Parameters:  params,
		Parallel:    true,
		Handler: func(ctx context.Context, call loop.Call) (loop.Result, error) {
			args, _ := RepairToolArgs(string(call.Input))
			return a.runTool(ctx, call, d.Handler, args), nil
		},
	}
}

// resolve returns the handler and registered name for name.
func (r *toolRegistry) resolve(name string) (handler ToolHandler, resolved string, ok bool) {
	if h, known := r.handlers[name]; known {
		return h, name, true
	}
	c := canonicalToolName(name)
	if registered, known := r.canonNames[c]; known {
		return r.handlers[registered], registered, true
	}
	if matched := fuzzyContainsToolMatch(c, r.canonNames); matched != "" {
		registered := r.canonNames[matched]
		return r.handlers[registered], registered, true
	}
	return nil, "", false
}

// NewOpenAIAgent constructs an agent with the configured system prompt.
func NewOpenAIAgent(cfg OpenAIAgentConfig) *OpenAIAgent {
	if cfg.MaxContext <= 0 {
		cfg.MaxContext = 32768
	}
	if cfg.MaxTurnsPerAgent <= 0 {
		cfg.MaxTurnsPerAgent = 100
	}
	if cfg.PerToolTimeout <= 0 {
		cfg.PerToolTimeout = 120 * time.Second
	}
	if cfg.MaxParallelTools <= 0 {
		cfg.MaxParallelTools = 4
	}
	if cfg.Reasoning == nil {
		cfg.Reasoning = NewReasoningHandler()
	}
	a := &OpenAIAgent{
		cfg: cfg,
		history: NewHistoryForModel(cfg.MaxContext, cfg.Model, func(msgs []Message) []Message {
			return cfg.Reasoning.Replay(msgs, cfg.KeepThinkTurns)
		}),
	}
	a.reg.Store(a.buildRegistry(nil))
	if cfg.SystemPrompt != "" {
		a.history.Append(Message{Role: "system", Content: cfg.SystemPrompt})
	}
	return a
}

// SetTools atomically replaces the tool registry. Safe to call during a
// Drain. The next step's request and dispatch see the new tools.
func (a *OpenAIAgent) SetTools(defs []ToolDef) {
	a.reg.Store(a.buildRegistry(defs))
}

// Query appends a user message to history. Does not send.
func (a *OpenAIAgent) Query(content string) {
	a.history.Append(Message{Role: "user", Content: content})
}

// Interrupt cancels the active Drain, if any.
func (a *OpenAIAgent) Interrupt() {
	a.mu.Lock()
	defer a.mu.Unlock()

	if h := a.drain; h != nil {
		h.cancel()
	}
}

// Close is a no-op for OpenAIAgent.
func (a *OpenAIAgent) Close() error { return nil }

// ContextUsage returns (tokens, max).
func (a *OpenAIAgent) ContextUsage() (int, int) {
	return a.history.EstimateTokens(), a.history.MaxContext()
}

// EffectiveContextUsage is like ContextUsage but reports the effective context ceiling.
func (a *OpenAIAgent) EffectiveContextUsage() (tokens, max int) {
	return a.history.EstimateTokens(), a.history.EffectiveMaxContext()
}

// History returns the agent's underlying history.
func (a *OpenAIAgent) History() *History { return a.history }

// Snapshot returns a shallow copy of the agent's message history.
func (a *OpenAIAgent) Snapshot() []Message { return a.history.Snapshot() }

// LastHistoryID returns the HistoryID of the last non-system message, or 0
// when only the system message (or nothing) is present.
func (a *OpenAIAgent) LastHistoryID() uint64 {
	snap := a.history.Snapshot()
	if len(snap) == 0 {
		return 0
	}
	last := snap[len(snap)-1]
	if last.Role == RoleSystem {
		return 0
	}
	return last.HistoryID
}

// SnapshotSinceID returns post-system messages whose HistoryID > id, normalized for summary use.
// Returns all post-system messages when id is 0 or has been compacted away.
func (a *OpenAIAgent) SnapshotSinceID(id uint64) []Message {
	snap := a.history.Snapshot()
	if len(snap) == 0 {
		return nil
	}
	var start int
	if snap[0].Role == RoleSystem {
		start = 1
	}
	if id != 0 {
		for i := start; i < len(snap); i++ {
			if snap[i].HistoryID == id {
				start = i + 1
				break
			}
		}
	}
	if start >= len(snap) {
		return nil
	}
	tail := snap[start:]
	return a.cfg.Reasoning.ForSummary(tail)
}

// ReplaceHistory installs msgs as working memory, preserving the system prompt.
// It cancels and waits for any active Drain, then resets the iteration boundary.
// Tools and handlers are unchanged.
func (a *OpenAIAgent) ReplaceHistory(msgs []Message) {
	for {
		a.mu.Lock()
		h := a.drain
		a.drain = nil
		a.mu.Unlock()
		if h == nil {
			break
		}
		h.cancel()
		<-h.done // do not hold a.mu while waiting
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if len(msgs) == 0 || msgs[0].Role != "system" {
		if sys := a.cfg.SystemPrompt; sys != "" {
			msgs = append([]Message{{Role: "system", Content: sys}}, msgs...)
		}
	}
	a.history.ReplaceAll(msgs)
	a.history.ResetIterationBoundary()
}

// MarkIterationBoundary records the current HistoryID watermark as the start of the active iter's content.
func (a *OpenAIAgent) MarkIterationBoundary() {
	a.history.MarkIterationBoundary()
}

// IterationBoundaryID returns the current iter watermark.
func (a *OpenAIAgent) IterationBoundaryID() uint64 {
	return a.history.IterationBoundaryID()
}

// SetOnSelfPruneApplied forwards a new post-apply hook to the wired Compactor. No-op when no compactor is set.
func (a *OpenAIAgent) SetOnSelfPruneApplied(f func(droppedIDs []string)) {
	a.mu.Lock()
	c := a.cfg.Compactor
	a.mu.Unlock()
	if c != nil {
		c.SetOnSelfPruneApplied(f)
	}
}

// Drain runs the dispatch loop and returns one TurnSummary.
func (a *OpenAIAgent) Drain(ctx context.Context) (TurnSummary, error) {
	return a.DrainBounded(ctx, a.cfg.MaxTurnsPerAgent)
}

// DrainBounded runs a Drain capped at maxRounds dispatched tool rounds.
// Values <=0 use MaxTurnsPerAgent. Calls left at the cap receive step-limit text.
func (a *OpenAIAgent) DrainBounded(ctx context.Context, maxRounds int) (TurnSummary, error) {
	if maxRounds <= 0 {
		maxRounds = a.cfg.MaxTurnsPerAgent
	}
	provider, model, ok := a.cfg.Pool.Binding()
	if !ok {
		return TurnSummary{EscalationReason: escalationError}, ErrNoLoopProvider
	}
	// register so interruption sees this Drain or a later one
	a.mu.Lock()
	inner, cancel := context.WithCancel(ctx)
	h := &drainHandle{cancel: cancel, done: make(chan struct{})}
	a.drain = h
	a.mu.Unlock()
	defer func() {
		a.mu.Lock()
		// clear only this Drain's handle
		if a.drain == h {
			a.drain = nil
		}
		a.mu.Unlock()
		cancel()
		close(h.done)
	}()

	acc := newTurnAccumulator(&a.cfg)
	tr := a.transcript(acc, model.Caps.Dialect)
	// the final step returns step-limit text without dispatching calls
	sum, _ := loop.Run(inner, tr, a.loopOptions(acc, tr, provider, model, maxRounds+1))
	acc.foldRunUsage(sum)

	summary := acc.summary()
	switch {
	case sum.EndBy == loop.EndError && isPressure(sum.Err):
		// context pressure is a clean turn boundary
		summary.EscalationReason = escalationContextExhausted
		return summary, nil
	case sum.EndBy == loop.EndError && errors.Is(sum.Err, errCompactionFailed):
		// compaction failed without context pressure
		summary.EscalationReason = escalationSilent
		return summary, sum.Err
	case sum.EndBy == loop.EndError && errors.Is(sum.Err, httputil.ErrHeaderTimeout) && ctx.Err() == nil:
		// upstream header timeouts exhausted the send budget
		summary.TimedOut = true
		summary.EscalationReason = escalationSilent
	case sum.EndBy == loop.EndCanceled && ctx.Err() == nil:
		// interrupted by Interrupt or ReplaceHistory
		return summary, ErrDrainInterrupted
	case sum.EndBy == loop.EndCanceled:
		// propagate caller cancellation
		return summary, ctx.Err()
	case sum.EndBy == loop.EndStepLimit:
		// tool round cap reached
		summary.TimedOut = true
		summary.EscalationReason = escalationSilent
	case sum.EndBy == loop.EndError:
		summary.EscalationReason = escalationError
		return summary, sum.Err
	}
	return summary, nil
}

// isPressure reports whether err ends a Drain as a clean turn boundary.
func isPressure(err error) bool {
	return errors.Is(err, ErrRetireOnPressure) || errors.Is(err, ErrContextExhausted)
}

// loopOptions builds kernel options for one Drain.
func (a *OpenAIAgent) loopOptions(acc *turnAccumulator, tr transcript, provider llm.Provider,
	model llm.Model, maxSteps int) loop.Options {
	opts := loop.Options{
		Provider: func(context.Context) (llm.Provider, llm.Model, error) {
			return a.cfg.Pool.Provider(provider), model, nil
		},
		System:   tr.system(),
		Tools:    func(context.Context) []loop.Tool { return a.reg.Load().loopTools },
		MaxSteps: maxSteps,
		// Drain retries, one transport attempt per request
		Retries:        drainStallRetries,
		RetryPolicy:    kernelRetryPolicy(),
		MaxConcurrency: max(a.cfg.MaxParallelTools, 1), // <=0 maps to NumCPU in the kernel
		Decorate:       a.decorate(model),
		PlanBatch:      a.planBatch(acc),
		OnStepEnd:      acc.onStep,
		// request callbacks receive each attempt's outcome
		OnAttemptStart: func(_ context.Context, s loop.AttemptStart) {
			if a.cfg.OnRequestStart != nil {
				a.cfg.OnRequestStart(s.N)
			}
		},
		OnAttemptEnd: func(_ context.Context, s loop.AttemptEnd) {
			if a.cfg.OnRequestEnd != nil {
				a.cfg.OnRequestEnd(s.N, s.Elapsed, s.Usage.Prompt(), s.Usage.Output, s.StopRaw, s.Err)
			}
		},
		// overflow recovery works without a compactor
		Compact: a.compact,
	}
	if a.sleep != nil {
		opts.Sleep = a.sleep
	}
	if a.cfg.Compactor == nil {
		opts.ShouldCompact = neverCompact
	} else {
		opts.ShouldCompact = a.shouldCompact
	}
	return opts
}

// neverCompact disables compaction when no compactor is configured.
func neverCompact(context.Context, loop.Transcript, loop.Occasion) bool { return false }

// decorate marks rebuilt history as same-model and preserves replay-selected thinking.
func (a *OpenAIAgent) decorate(model llm.Model) func(context.Context, *llm.Request) {
	return func(_ context.Context, req *llm.Request) {
		// stored messages need same-model origin
		req.Messages = stampSameModel(req.Messages, model)
		// Replay already selected the thinking to retain
		req.Reasoning.Retain = llm.RetainAll
	}
}

// shouldCompact checks the compactor's threshold over anchored history.
func (a *OpenAIAgent) shouldCompact(_ context.Context, _ loop.Transcript, _ loop.Occasion) bool {
	return a.cfg.Compactor.ShouldCompact(a.history)
}

// compact applies overflow recovery or the configured compactor.
// The result reports whether history changed.
func (a *OpenAIAgent) compact(ctx context.Context, _ loop.Transcript, o loop.Occasion) (bool, error) {
	// manual passes require a compactor
	if o != loop.OccasionOverflow && a.cfg.Compactor == nil {
		return false, nil
	}
	if o == loop.OccasionOverflow {
		return a.overflow(), nil
	}
	before := a.history.Generation()
	err := a.cfg.Compactor.MaybeCompact(ctx, a.history)
	if err != nil && !isPressure(err) {
		err = fmt.Errorf("%w: %w", errCompactionFailed, err)
	}
	return a.history.Generation() != before, err
}

// overflow shrinks the context ceiling and truncates history for retry.
// It reports whether enough history was dropped to retry.
func (a *OpenAIAgent) overflow() bool {
	if a.history.EstimateTokens() <= a.history.EffectiveMaxContext()/2 {
		return false // do not truncate on a misclassified error
	}
	a.history.ShrinkEffectiveMaxOnRejection(a.history.EstimateTokens())
	if a.cfg.OnContextOverflow != nil {
		a.cfg.OnContextOverflow()
	}
	report := ForceHardTruncate(a.history, a.history.EffectiveMaxContext()/2, 2)
	if a.cfg.OnHardTruncate != nil {
		a.cfg.OnHardTruncate(report)
	}
	return report.DroppedTurns > 0
}

// planBatch prepares tool calls before dispatch. It repairs arguments, resolves
// names, and plans answers for malformed calls and unknown tools.
func (a *OpenAIAgent) planBatch(acc *turnAccumulator) func(context.Context, []loop.Call) (map[string]loop.Planned, error) {
	return func(ctx context.Context, batch []loop.Call) (map[string]loop.Planned, error) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		reg := a.reg.Load()
		plan := make(map[string]loop.Planned, len(batch))
		for _, c := range batch {
			args, repairErr := RepairToolArgs(string(c.Input))
			if repairErr != nil {
				plan[c.ID] = loop.Planned{Handler: loop.Answer(a.repairAnswer(acc, c, repairErr))}
				continue
			}
			_, resolved, known := reg.resolve(c.Name)
			if !known {
				plan[c.ID] = loop.Planned{Handler: loop.Answer(a.unknownAnswer(acc, c, args))}
				continue
			}
			if resolved != c.Name && a.cfg.OnFuzzyToolMatch != nil {
				a.cfg.OnFuzzyToolMatch(c.Name, resolved)
			}
			if json.Valid(c.Input) {
				if resolved != c.Name {
					plan[c.ID] = loop.Planned{Rename: resolved}
				}
				continue // valid input uses the tool handler
			}
			p := loop.Planned{Args: args}
			if resolved != c.Name {
				p.Rename = resolved
			}
			plan[c.ID] = p
		}
		return plan, nil
	}
}

// repairAnswer records and returns a malformed-call result.
func (a *OpenAIAgent) repairAnswer(acc *turnAccumulator, c loop.Call, repairErr error) loop.Result {
	if a.cfg.OnMalformedCall != nil {
		a.cfg.OnMalformedCall(c.Name, repairErr)
	}
	errText := a.formatRepairError(c.Name, repairErr)
	acc.plan(c.ID, plannedCall{
		rec: ToolCallRecord{
			Name:          c.Name,
			InputSummary:  util.Truncate(string(c.Input), 240),
			ResultSummary: util.Truncate(errText, 300),
			IsError:       true,
		},
		msg: Message{
			Role:          RoleTool,
			Content:       errText,
			ToolCallID:    c.ID,
			ToolName:      c.Name,
			Summary120:    Summarize120(errText),
			IsError:       true,
			IsRepairError: true,
		},
	})
	return loop.Result{Content: llm.BlockList{llm.TextBlock{Text: errText}}, IsError: true}
}

// unknownAnswer records and returns an unknown-tool result.
func (a *OpenAIAgent) unknownAnswer(acc *turnAccumulator, c loop.Call, args json.RawMessage) loop.Result {
	if a.cfg.OnToolStart != nil {
		a.cfg.OnToolStart(c.Name, args)
	}
	result := ToolResult{Text: fmt.Sprintf("ERROR: unknown tool %q", c.Name), IsError: true}
	if a.cfg.OnToolEnd != nil {
		a.cfg.OnToolEnd(c.Name, args, 0, true, false, util.Truncate(result.Text, 240))
	}
	acc.plan(c.ID, plannedCall{
		rec: ToolCallRecord{
			Name:          c.Name,
			InputSummary:  util.Truncate(string(args), 240),
			RawInput:      args,
			ResultSummary: util.Truncate(result.Text, 300),
			IsError:       true,
		},
		msg: Message{
			Role:       RoleTool,
			Content:    result.Text,
			ToolCallID: c.ID,
			ToolName:   c.Name,
			Summary120: Summarize120(result.Text),
			IsError:    true,
		},
		flowIDs: acc.callFlows(c, args, result.Text),
	})
	return loop.Result{Content: llm.BlockList{llm.TextBlock{Text: result.Text}}, IsError: true}
}

// runTool runs a handler with callbacks, timeout, and error formatting.
func (a *OpenAIAgent) runTool(ctx context.Context, call loop.Call, handler ToolHandler, args json.RawMessage) loop.Result {
	if a.cfg.OnToolStart != nil {
		a.cfg.OnToolStart(call.Name, args)
	}
	start := time.Now()
	tctx, cancel := context.WithTimeout(ctx, a.cfg.PerToolTimeout)
	result := handler(tctx, args)
	cancel()
	var timedOut bool
	if errors.Is(tctx.Err(), context.DeadlineExceeded) && ctx.Err() == nil {
		// replace partial output with a timeout error
		timedOut = true
		result = ToolResult{
			Text:    fmt.Sprintf("ERROR: tool %q timed out after %s", call.Name, a.cfg.PerToolTimeout),
			IsError: true,
		}
	}
	if a.cfg.OnToolEnd != nil {
		var errText string
		if result.IsError {
			errText = util.Truncate(result.Text, 240)
		}
		a.cfg.OnToolEnd(call.Name, args, time.Since(start), result.IsError, timedOut, errText)
	}
	return loop.Result{Content: llm.BlockList{llm.TextBlock{Text: errorPrefixed(result)}}, IsError: result.IsError}
}

// errorPrefixed returns the result text as the model sees it.
func errorPrefixed(r ToolResult) string {
	if r.IsError && !strings.HasPrefix(r.Text, "ERROR:") {
		return "ERROR: " + r.Text
	}
	return r.Text
}

// maxRepairSchemaBytes caps the tool schema embedded in repair errors.
const maxRepairSchemaBytes = 500

// formatRepairError renders the error sent to the model when its tool_call
// arguments fail to parse. The tool schema is embedded when known.
func (a *OpenAIAgent) formatRepairError(toolName string, repairErr error) string {
	var schemaJSON []byte
	for _, d := range a.reg.Load().defs {
		if d.Name == toolName && d.Schema != nil {
			schemaJSON, _ = json.Marshal(d.Schema)
			break
		}
	}
	if len(schemaJSON) == 0 {
		return fmt.Sprintf(
			"ERROR: your arguments did not parse: %s. Call again with valid JSON matching the schema.",
			repairErr.Error(),
		)
	}
	if len(schemaJSON) > maxRepairSchemaBytes {
		schemaJSON = append(schemaJSON[:maxRepairSchemaBytes], []byte("…")...)
	}
	return fmt.Sprintf(
		"ERROR: your arguments did not parse: %s. Call again with valid JSON matching %s.",
		repairErr.Error(), string(schemaJSON),
	)
}

// plannedCall holds a planned result's summary and history entry.
type plannedCall struct {
	rec     ToolCallRecord
	msg     Message
	flowIDs []string
}

// turnAccumulator collects step results into a TurnSummary.
type turnAccumulator struct {
	cfg     *OpenAIAgentConfig
	extract func(...any) []string

	assistant string
	toolCalls []ToolCallRecord
	flowIDs   []string
	tokensIn  int
	tokensOut int
	// planned answers by call ID for the current step
	planned map[string]plannedCall
}

// newTurnAccumulator returns the fold for one Drain.
func newTurnAccumulator(cfg *OpenAIAgentConfig) *turnAccumulator {
	return &turnAccumulator{cfg: cfg, extract: cfg.FlowIDExtractor}
}

// plan records a planned answer's entry for its results turn and fold.
func (acc *turnAccumulator) plan(callID string, c plannedCall) {
	if acc.planned == nil {
		acc.planned = make(map[string]plannedCall)
	}
	acc.planned[callID] = c
}

// plannedMessage returns the history entry planned for callID, if any.
func (acc *turnAccumulator) plannedMessage(callID string) (Message, bool) {
	c, ok := acc.planned[callID]
	return c.msg, ok
}

// callFlows extracts flow IDs from arguments and result text.
func (acc *turnAccumulator) callFlows(c loop.Call, args json.RawMessage, resultText string) []string {
	if acc.extract == nil {
		return nil
	}
	var out []string
	if c.ID != "" {
		var decoded any
		_ = json.Unmarshal(args, &decoded)
		out = acc.extractFlows(out, decoded)
	}
	return acc.extractFlows(out, resultText)
}

// extractFlows runs the extractor over source, appending the ids out lacks.
func (acc *turnAccumulator) extractFlows(out []string, source any) []string {
	for _, f := range acc.extract(source) {
		out = appendUnique(out, f)
	}
	return out
}

// addFlows folds ids into the summary's flow ids.
func (acc *turnAccumulator) addFlows(flows []string) {
	for _, f := range flows {
		acc.flowIDs = appendUnique(acc.flowIDs, f)
	}
}

// onStep folds one settled step into the accumulator.
func (acc *turnAccumulator) onStep(_ context.Context, s loop.StepResult) {
	if len(s.Notes) > 0 && acc.cfg.OnStepNotes != nil {
		acc.cfg.OnStepNotes(s.Notes)
	}
	text := StripThinkBlocks(s.Assistant.Text())
	// missing usage preserves the last prompt count
	if p := s.Usage.Prompt(); p > 0 {
		acc.tokensIn = p
		// calibrate on message counts only
		predicted, reported := stepTokenPair(s.Request, p)
		ObservePromptTokens(acc.cfg.Model, reported, predicted)
	}
	acc.tokensOut += s.Usage.Output
	if text != "" {
		acc.assistant += text
	}
	if acc.extract != nil {
		acc.addFlows(acc.extract(text))
	}

	calls := make(map[string]loop.Call, len(s.Calls))
	for _, c := range s.Calls {
		calls[c.ID] = c
	}
	for _, r := range s.Results {
		c, planned := acc.planned[r.CallID]
		rec, flows := c.rec, c.flowIDs
		if !planned {
			rec, flows = acc.resultRecord(calls[r.CallID], r)
		}
		acc.toolCalls = append(acc.toolCalls, rec)
		acc.addFlows(flows)
	}
	clear(acc.planned)
}

// resultRecord builds the record for a result nothing was planned for.
func (acc *turnAccumulator) resultRecord(c loop.Call, r llm.ToolResultBlock) (ToolCallRecord, []string) {
	text := llm.BlocksText(r.Content)
	rec := ToolCallRecord{Name: r.ToolName, ResultSummary: util.Truncate(text, 300), IsError: r.IsError}
	if c.ID != "" {
		args, _ := RepairToolArgs(string(c.Input))
		rec.RawInput = args
		rec.InputSummary = util.Truncate(string(args), 240)
	}
	return rec, acc.callFlows(c, rec.RawInput, text)
}

// foldRunUsage adds output from retries and steps without OnStepEnd.
func (acc *turnAccumulator) foldRunUsage(sum loop.TurnSummary) {
	acc.tokensOut += sum.RetryUsage.Output + sum.Unlanded.Output
}

// summary returns the fold as the Drain's TurnSummary.
func (acc *turnAccumulator) summary() TurnSummary {
	return TurnSummary{
		AssistantText: acc.assistant,
		ToolCalls:     slices.Clone(acc.toolCalls),
		FlowIDs:       slices.Clone(acc.flowIDs),
		TokensIn:      acc.tokensIn,
		TokensOut:     acc.tokensOut,
	}
}

func appendUnique(slice []string, v string) []string {
	if v == "" || slices.Contains(slice, v) {
		return slice
	}
	return append(slice, v)
}
