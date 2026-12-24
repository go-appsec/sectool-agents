package agent

import (
	"context"
	"encoding/json"
	"errors"
)

// OpenAI chat message roles.
const (
	RoleSystem    = "system"
	RoleUser      = "user"
	RoleAssistant = "assistant"
	RoleTool      = "tool"
)

// Escalation reasons.
const (
	escalationCandidate        = "candidate"
	escalationSilent           = "silent"
	escalationError            = "error"
	escalationContextExhausted = "context_exhausted"
)

// Phase gates in-process tools to an orchestrator phase.
type Phase int

const (
	PhaseIdle Phase = iota
	PhaseVerification
	PhaseDirection
)

func (p Phase) String() string {
	switch p {
	case PhaseVerification:
		return "verification"
	case PhaseDirection:
		return "direction"
	default:
		return "idle"
	}
}

// ToolHandler runs an in-process tool call and returns its result.
type ToolHandler func(ctx context.Context, args json.RawMessage) ToolResult

// ToolResult is an in-process tool's response.
type ToolResult struct {
	Text    string
	IsError bool
}

// ToolDef declares a tool available to an agent. A nil Handler makes it unavailable.
type ToolDef struct {
	Name        string
	Description string
	Schema      map[string]any
	Handler     ToolHandler
}

// ToolCallRecord captures one tool call from an assistant turn.
type ToolCallRecord struct {
	Name          string
	InputSummary  string
	ResultSummary string
	IsError       bool
	RawInput      json.RawMessage
}

// TurnSummary is the result of a single Drain: one assistant-final response plus all intermediate tool calls.
type TurnSummary struct {
	AssistantText    string
	ToolCalls        []ToolCallRecord
	FlowIDs          []string
	TokensIn         int
	TokensOut        int
	EscalationReason string // "" | "candidate" | "silent" | "budget" | "error" | "context_exhausted"
	TimedOut         bool
}

// ErrDrainInterrupted is returned by Drain/DrainBounded when the drain ended
// because Interrupt or ReplaceHistory cancelled it. It never wraps
// context.Canceled so callers can distinguish self-cancellation from a
// genuinely cancelled caller context.
var ErrDrainInterrupted = errors.New("drain interrupted")

// Agent is the orchestrator's interface to a chat model.
//
// Concurrency contract: at most one Drain runs per agent at a time.
// Interrupt and ReplaceHistory are safe to call concurrently with an
// in-flight Drain (both cancel it; the interrupted Drain returns
// ErrDrainInterrupted, not a nil error). SetTools is safe at any time; the
// new tools apply to subsequent dispatches.
type Agent interface {
	Query(content string)
	Drain(ctx context.Context) (TurnSummary, error)
	// DrainBounded is like Drain but caps tool-dispatch rounds at maxRounds for this single call.
	DrainBounded(ctx context.Context, maxRounds int) (TurnSummary, error)
	Interrupt()
	SetTools(defs []ToolDef)
	ContextUsage() (tokens, max int)
	// EffectiveContextUsage is like ContextUsage but reports the effective context ceiling.
	EffectiveContextUsage() (tokens, max int)
	// ReplaceHistory installs msgs as the agent's working memory. The system
	// prompt is preserved (re-prepended if msgs[0] is not a system message).
	// ReplaceHistory installs msgs as working memory, preserves the system prompt,
	// and resets the iteration boundary. It cancels and waits for any active Drain.
	ReplaceHistory(msgs []Message)
	// Snapshot returns a shallow copy of the agent's message history.
	Snapshot() []Message
	// SnapshotSinceID returns post-system messages whose HistoryID > id.
	// Returns all post-system messages when id is 0 or has been compacted away.
	SnapshotSinceID(id uint64) []Message
	// MarkIterationBoundary records the current HistoryID watermark as the start of the active iter's content.
	// Safe to call multiple times per iter; each call updates the watermark.
	MarkIterationBoundary()
	// IterationBoundaryID returns the current iter watermark.
	IterationBoundaryID() uint64
	// SetOnSelfPruneApplied installs a callback fired after a self-prune
	// drops messages from history. Implementations without compaction may no-op.
	SetOnSelfPruneApplied(f func(droppedIDs []string))
	// SummarizeStatus returns a one-sentence status summary, or "" when none could be produced.
	SummarizeStatus(ctx context.Context, maxTokens int) (string, error)
	Close() error
}
