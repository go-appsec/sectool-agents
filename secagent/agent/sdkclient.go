package agent

import (
	"context"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/jentfoo/ajent/llm"
	llmconfig "github.com/jentfoo/ajent/llm/config"
	"github.com/jentfoo/ajent/llm/registry"

	"github.com/go-appsec/sectool-agents/secagent/version"
)

// ChatFormat identifies the wire API a ChatClient speaks.
type ChatFormat string

const (
	ChatFormatOpenAI    ChatFormat = "openai"
	ChatFormatAnthropic ChatFormat = "anthropic"
)

// DetectChatFormat returns the wire format for baseURL and model.
// forceAnthropic overrides detection.
func DetectChatFormat(baseURL, model string, forceAnthropic bool) ChatFormat {
	if forceAnthropic {
		return ChatFormatAnthropic
	}
	host := ""
	if u, err := url.Parse(baseURL); err == nil {
		host = strings.ToLower(u.Host)
	}
	if strings.Contains(host, "anthropic.com") {
		return ChatFormatAnthropic
	}
	if strings.HasPrefix(strings.ToLower(model), "claude") && host == "" {
		return ChatFormatAnthropic
	}
	return ChatFormatOpenAI
}

const (
	sdkProviderName = "secagent"
	// default Messages API output cap
	anthropicDefaultMaxTokens = 40000
	// transport attempts for auxiliary Complete calls
	blipRetryAttempts = 7
	// Drain retry waits, with Retry-After honored up to rateLimitMax
	drainStallRetries = 3
	// transport backoff from 30s to 16m with 20% jitter
	rateLimitBase = 30 * time.Second
	rateLimitMax  = 16 * time.Minute
	retryJitter   = 0.2
	// maximum honored Retry-After delay
	maxRetryAfter = rateLimitMax
)

// sdkRetryPolicy returns retry settings for auxiliary Complete calls.
func sdkRetryPolicy() llm.RetryPolicy {
	return llm.RetryPolicy{
		Attempts:      blipRetryAttempts,
		Base:          llm.Duration(rateLimitBase),
		Max:           llm.Duration(rateLimitMax),
		Jitter:        retryJitter,
		MaxRetryAfter: llm.Duration(maxRetryAfter),
	}
}

// kernelRetryPolicy returns Drain retry settings with attempts derived by the kernel.
func kernelRetryPolicy() llm.RetryPolicy {
	p := sdkRetryPolicy()
	p.Attempts = 0
	return p
}

// Warning is one configuration or request adjustment the provider layer
// surfaced. Never fatal, but every warning should be shown.
type Warning = registry.Warning

// WarningFunc receives each Warning as it is produced.
type WarningFunc func(Warning)

// ChatClientOptions configures NewChatClientOptions.
type ChatClientOptions struct {
	BaseURL string
	APIKey  string
	Model   string
	// Timeout bounds the first response byte when positive.
	Timeout time.Duration
	// AnthropicMaxTokens sets the Messages API cap, with <=0 using the default.
	AnthropicMaxTokens int
	// ForceAnthropic overrides format detection.
	ForceAnthropic bool
	// OnWarning receives configuration and request warnings, or nil to discard them.
	OnWarning WarningFunc
}

// NewChatClientOptions returns a ChatClient bound to opts.Model. Every
// request through the client uses that model.
func NewChatClientOptions(opts ChatClientOptions) (ChatClient, error) {
	format := DetectChatFormat(opts.BaseURL, opts.Model, opts.ForceAnthropic)
	client, _, err := registry.NewClient(sdkProviderName,
		sdkProviderConfig(format, opts.BaseURL, opts.APIKey, opts.Model, opts.Timeout, opts.AnthropicMaxTokens),
		opts.Model, registry.RegistryOptions{UserAgent: "secagent/" + version.Version, OnWarning: opts.OnWarning})
	if err != nil {
		return nil, err
	}
	return &sdkClient{client: client, model: client.Model(), modelID: opts.Model,
		dialect: sdkDialect(format), onWarning: opts.OnWarning}, nil
}

// NewChatClient is NewChatClientOptions with positional fields, kept for the
// orchestrator's single call site.
func NewChatClient(baseURL, apiKey, model string, timeout time.Duration,
	anthropicMaxTokens int, forceAnthropic bool, onWarning WarningFunc) (ChatClient, error) {
	return NewChatClientOptions(ChatClientOptions{
		BaseURL: baseURL, APIKey: apiKey, Model: model, Timeout: timeout,
		AnthropicMaxTokens: anthropicMaxTokens, ForceAnthropic: forceAnthropic, OnWarning: onWarning,
	})
}

// sdkProviderConfig returns the registry config for one provider and model.
func sdkProviderConfig(format ChatFormat, baseURL, apiKey, model string,
	timeout time.Duration, anthropicMaxTokens int) llmconfig.ProviderConfig {
	cfg := llmconfig.ProviderConfig{
		BaseURL: sdkBaseURL(format, baseURL),
		APIKey:  apiKey,
		// auxiliary Complete retries
		Retry:  sdkRetryPolicy(),
		Compat: compatFor(format),
		Models: []llmconfig.ModelConfig{modelConfigFor(format, model, anthropicMaxTokens)},
	}
	if timeout > 0 {
		// bound the first byte, not the whole stream
		header := llm.Duration(timeout)
		cfg.Timeouts = llm.Timeouts{Header: &header}
	}
	cfg.API = sdkDialect(format)
	if format == ChatFormatAnthropic {
		cfg.Flavor = llm.FlavorAnthropic // Anthropic authentication headers
	}
	return cfg
}

// sdkDialect returns the SDK wire dialect for a format.
func sdkDialect(format ChatFormat) llm.Dialect {
	if format == ChatFormatAnthropic {
		return llm.DialectAnthropic
	}
	return llm.DialectOpenAICompletions
}

// sdkBaseURL returns baseURL or the dialect's default endpoint.
func sdkBaseURL(format ChatFormat, baseURL string) string {
	if baseURL != "" {
		return baseURL
	}
	if format == ChatFormatAnthropic {
		return ""
	}
	return "https://api.openai.com/v1"
}

// compatFor returns wire-format overrides for format.
func compatFor(format ChatFormat) *llmconfig.Compat {
	switch format {
	case ChatFormatAnthropic:
		f := false
		return &llmconfig.Compat{SupportsTemperature: &f}
	default:
		field, t := llm.FieldMaxCompletion, true
		return &llmconfig.Compat{
			MaxTokensField:         &field,
			ThinkTags:              []string{"<think>", "</think>"},
			RequiresThinkingAsText: &t,
		}
	}
}

// modelConfigFor returns the single model config for format.
func modelConfigFor(format ChatFormat, model string, anthropicMaxTokens int) llmconfig.ModelConfig {
	mc := llmconfig.ModelConfig{ID: model}
	if format == ChatFormatAnthropic {
		reasoning := false
		mc.Reasoning = &reasoning
		if anthropicMaxTokens <= 0 {
			anthropicMaxTokens = anthropicDefaultMaxTokens
		}
		mc.MaxTokens = &anthropicMaxTokens // default Messages API output cap
		return mc
	}
	reasoning := true
	off := "none"
	mc.Reasoning = &reasoning
	mc.LevelMap = map[llm.Level]*string{llm.LevelOff: &off}
	return mc
}

// sdkClient is a concurrency-safe ChatClient for one bound model.
type sdkClient struct {
	client    *registry.Client
	model     llm.Model
	modelID   string      // fallback response model ID
	dialect   llm.Dialect // response conversion dialect
	onWarning WarningFunc // nil disables warnings
}

var (
	_ ChatClient     = (*sdkClient)(nil)
	_ ProviderSource = (*sdkClient)(nil)
)

// CreateChatCompletion sends req. Usage and Model are returned even on error.
func (c *sdkClient) CreateChatCompletion(ctx context.Context, req ChatRequest) (ChatResponse, error) {
	// model IDs ignore case and surrounding whitespace
	if !strings.EqualFold(strings.TrimSpace(req.Model), strings.TrimSpace(c.model.ID)) {
		return ChatResponse{}, fmt.Errorf("%w: request names %q, client bound to %q",
			ErrModelMismatch, req.Model, c.model.ID)
	}
	comp, err := c.client.Complete(ctx, c.stampedRequest(req))
	resp, empty := c.chatResponse(comp)
	if err != nil {
		return resp, err
	}
	return resp, empty
}

// Provider returns the bound provider and model.
func (c *sdkClient) Provider() (llm.Provider, llm.Model) { return c.client, c.model }

// stampedRequest converts req and marks history as same-model.
func (c *sdkClient) stampedRequest(req ChatRequest) llm.Request {
	out := sdkRequest(req, c.reasoningLevel(req.ReasoningEffort))
	out.Messages = stampSameModel(out.Messages, c.model)
	return out
}

// reasoningLevel maps effort to an SDK level. Blank stays unset. Unknown values
// warn and stay unset.
func (c *sdkClient) reasoningLevel(effort string) llm.Level {
	if strings.TrimSpace(effort) == "" {
		return llm.LevelUnset
	}
	level, ok := llm.ParseLevel(effort)
	if !ok {
		c.warn(registry.Warning{Kind: registry.WarningOther, Provider: sdkProviderName, Model: c.model.ID,
			Message: fmt.Sprintf("provider %s model %s: unknown reasoning effort %q ignored, "+
				"the model default applies", sdkProviderName, c.model.ID, effort)})
		return llm.LevelUnset
	}
	return level
}

// warn sends w to onWarning when non-nil.
func (c *sdkClient) warn(w registry.Warning) {
	if c.onWarning != nil {
		c.onWarning(w)
	}
}

// stampSameModel marks rebuilt assistant turns as originating from model.
func stampSameModel(msgs []llm.Message, model llm.Model) []llm.Message {
	return llm.StampOrigin(msgs, model)
}

// splitThinking splits message content into text and structured reasoning.
// Inline thinking remains in text, including an open tail after token truncation.
func splitThinking(m llm.Message, dialect llm.Dialect) (text, reasoning string) {
	var texts, thinking []string
	for i, b := range m.Content {
		switch v := b.(type) {
		case llm.TextBlock:
			if v.Text != "" {
				texts = append(texts, v.Text)
			}
		case llm.ThinkingBlock:
			switch {
			case v.Text == "":
			case dialect != llm.DialectOpenAICompletions || v.Field != "":
				thinking = append(thinking, v.Text)
			case m.Stop == llm.StopMaxTokens && i == len(m.Content)-1:
				texts = append(texts, thinkOpenTag+v.Text)
			default:
				texts = append(texts, wrapThinkBlock(v.Text))
			}
		}
	}
	return strings.Join(texts, "\n"), strings.Join(thinking, "\n")
}

// replyHasContent reports whether m has content after empty text and thinking
// blocks are dropped.
func replyHasContent(m llm.Message) bool {
	for _, b := range m.Content {
		switch v := b.(type) {
		case llm.TextBlock:
			if v.Text != "" {
				return true
			}
		case llm.ThinkingBlock:
			if v.Text != "" {
				return true
			}
		default:
			return true // non-text content counts
		}
	}
	return false
}

// sdkRequest converts req with level as its reasoning directive.
func sdkRequest(req ChatRequest, level llm.Level) llm.Request {
	out := llm.Request{
		Messages:  make([]llm.Message, 0, len(req.Messages)),
		MaxTokens: req.MaxTokens,
	}
	for _, m := range req.Messages {
		if m.Role == RoleSystem {
			out.System = append(out.System, llm.TextBlock{Text: padBlank(m.Content)})
			continue
		}
		msg, ok := chatToLLM(m)
		if !ok {
			continue // assistant turn with nothing to send
		}
		out.Messages = append(out.Messages, msg)
	}
	if req.Temperature != nil {
		t := float64(*req.Temperature)
		out.Temperature = &t
	}
	out.Reasoning.Level = level
	// preserve replay-selected thinking
	out.Reasoning.Retain = llm.RetainAll
	return out
}

// chatToLLM converts m. ok is false for an empty assistant turn.
func chatToLLM(m ChatMessage) (llm.Message, bool) {
	return toLLMMessage(Message{Role: m.Role, Content: m.Content, ToolCalls: m.ToolCalls, ToolCallID: m.ToolCallID})
}

// chatResponse converts out to a ChatResponse, including usage on errors.
// Empty replies return ErrModelRefusal or ErrEmptyChoices by stop reason.
func (c *sdkClient) chatResponse(out llm.Completion) (ChatResponse, error) {
	resp := ChatResponse{
		Usage: Usage{
			PromptTokens:     out.Usage.Prompt(),
			CompletionTokens: out.Usage.Output,
		},
		Model:   out.Meta.Model,
		StopRaw: out.StopRaw,
	}
	if resp.Model == "" {
		resp.Model = c.modelID
	}
	msg := out.Message
	msg.Stop = out.Stop // terminal stop reason
	resp.Content, resp.ReasoningContent = splitThinking(msg, c.dialect)
	for _, b := range out.Message.Content {
		if v, ok := b.(llm.ToolCallBlock); ok {
			resp.ToolCalls = append(resp.ToolCalls, ToolCall{
				ID: v.ID,
				Function: ToolFunction{
					Name:      v.Name,
					Arguments: string(v.Input),
				},
			})
		}
	}
	resp.Usage.TotalTokens = resp.Usage.PromptTokens + resp.Usage.CompletionTokens
	if !replyHasContent(msg) {
		billing := fmt.Sprintf("(model=%s prompt_tokens=%d completion_tokens=%d)",
			resp.Model, resp.Usage.PromptTokens, resp.Usage.CompletionTokens)
		if out.Stop == llm.StopIncomplete { // refusal or content filter
			return resp, fmt.Errorf("%w %s stop_raw=%q", ErrModelRefusal, billing, out.StopRaw)
		}
		switch out.Stop {
		case llm.StopEndTurn, llm.StopMaxTokens, llm.StopUnknown:
			return resp, fmt.Errorf("%w %s stop=%s raw=%q",
				ErrEmptyChoices, billing, out.Stop, out.StopRaw)
		}
	}
	return resp, nil
}
