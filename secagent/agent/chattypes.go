package agent

import (
	"context"
	"errors"

	"github.com/jentfoo/ajent/llm"
)

// ErrEmptyChoices reports an empty auxiliary completion. Drain treats an empty
// final reply as a clean stop.
var ErrEmptyChoices = errors.New("chat completion returned no choices")

// ErrModelRefusal reports a refusal or content-filter stop without content.
var ErrModelRefusal = errors.New("model stopped on refusal or content filter")

// ErrModelMismatch reports req.Model differing from the client's bound model.
var ErrModelMismatch = errors.New("chat request names a model the client is not bound to")

// ChatMessage is one history turn. ReasoningContent is storage-only.
type ChatMessage struct {
	Role             string
	Content          string
	ReasoningContent string
	ToolCalls        []ToolCall
	ToolCallID       string
}

// ToolCall mirrors an assistant tool_calls entry.
type ToolCall struct {
	ID       string
	Function ToolFunction
}

// ToolFunction holds the tool name and raw JSON argument string.
type ToolFunction struct {
	Name      string
	Arguments string
}

// ChatRequest configures one auxiliary completion. Model must match the client's bound model.
type ChatRequest struct {
	Model     string
	Messages  []ChatMessage
	MaxTokens int
	// ReasoningEffort sets reasoning_effort when supported. Empty uses the backend default.
	ReasoningEffort string
	// Temperature overrides sampling when non-nil.
	Temperature *float32
}

// ChatResponse captures the assistant reply.
type ChatResponse struct {
	Content          string
	ReasoningContent string // structured reasoning, when returned
	ToolCalls        []ToolCall
	Usage            Usage
	Model            string
	// StopRaw is the provider's own stop spelling, empty when none arrived.
	StopRaw string
}

// Usage reports token counts.
type Usage struct {
	PromptTokens     int
	CompletionTokens int
	TotalTokens      int
}

// ChatClient performs auxiliary completions for one bound model.
type ChatClient interface {
	CreateChatCompletion(ctx context.Context, req ChatRequest) (ChatResponse, error)
}

// ProviderSource exposes the provider used by Drains.
type ProviderSource interface {
	// Provider returns the bound provider and the model it serves.
	Provider() (llm.Provider, llm.Model)
}
