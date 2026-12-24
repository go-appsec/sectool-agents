package agent

import "slices"

// ReasoningHandler converts model reasoning for history, replay, and summaries.
type ReasoningHandler interface {
	// Replay returns msgs for the next request, retaining inline reasoning on the
	// last keepLastN assistant messages and omitting field reasoning.
	Replay(msgs []Message, keepLastN int) []Message

	// ForSummary returns msgs converted to inline-think shape for summary prompts.
	ForSummary(msgs []Message) []Message

	// Extract returns a confident single-line summary from resp, or "" to fall back to Tail.
	Extract(resp ChatResponse) string

	// Tail returns a best-effort reasoning fragment from resp when Extract produced nothing.
	Tail(resp ChatResponse) string
}

// NewReasoningHandler returns a handler for all model response shapes.
func NewReasoningHandler() ReasoningHandler { return adaptiveHandler{} }

// adaptiveHandler preserves the model's reasoning shape.
type adaptiveHandler struct{}

func (adaptiveHandler) Replay(msgs []Message, keepLastN int) []Message {
	out := FilterThinkBlocks(msgs, keepLastN)
	for i := range out {
		if out[i].Role == RoleAssistant {
			out[i].ReasoningContent = ""
		}
	}
	return out
}

func (adaptiveHandler) ForSummary(msgs []Message) []Message {
	out := slices.Clone(msgs)
	for i := range out {
		m := &out[i]
		if m.Role != RoleAssistant || m.ReasoningContent == "" {
			continue
		}
		wrapped := wrapThinkBlock(m.ReasoningContent)
		if m.Content != "" {
			wrapped = wrapped + "\n" + m.Content
		}
		m.Content = wrapped
		m.ReasoningContent = ""
	}
	return out
}

func (adaptiveHandler) Extract(resp ChatResponse) string {
	if line := ExtractProse(resp.Content); line != "" {
		return line
	}
	if resp.ReasoningContent != "" {
		return ExtractMarkedOutput(resp.ReasoningContent)
	}
	return ""
}

func (adaptiveHandler) Tail(resp ChatResponse) string {
	if tail := TruncatedThinkTail(resp.Content); tail != "" {
		return tail
	}
	if resp.ReasoningContent != "" {
		return compactThinkTail(resp.ReasoningContent, 240)
	}
	return ""
}

// SummaryReasoningEffort is forwarded as `reasoning_effort` on summary calls (narrator + per-agent status).
// "none" disables reasoning on supporting backends; unsupported backends ignore it.
const SummaryReasoningEffort = "none"

// CompressionReasoningEffort is forwarded as reasoning_effort on iteration-boundary history compression.
// "low" preserves evidence selection without burning context budget.
const CompressionReasoningEffort = "low"
