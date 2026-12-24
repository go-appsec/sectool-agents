package agent

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/jentfoo/ajent/llm"
	"github.com/jentfoo/ajent/llm/registry"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sync/errgroup"
)

func TestDetectChatFormat(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name     string
		baseURL  string
		model    string
		force    bool
		expected ChatFormat
	}{
		{"default endpoint openai", "", "gpt-5", false, ChatFormatOpenAI},
		{"default endpoint claude", "", "claude-sonnet-4", false, ChatFormatAnthropic},
		{"anthropic base url", "https://api.anthropic.com", "claude-sonnet-4", false, ChatFormatAnthropic},
		{"proxy keeps openai", "https://openrouter.ai/api/v1", "anthropic/claude-sonnet-4", false, ChatFormatOpenAI},
		{"gateway keeps openai", "http://127.0.0.1:8000/v1", "claude-sonnet-4", false, ChatFormatOpenAI},
		{"force wins over proxy", "https://openrouter.ai/api/v1", "gpt-5", true, ChatFormatAnthropic},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := DetectChatFormat(tc.baseURL, tc.model, tc.force)
			assert.Equal(t, tc.expected, got)
		})
	}
}

func TestSDKProviderConfigTimeouts(t *testing.T) {
	t.Parallel()

	// header timeout excludes total stream duration
	cfg := sdkProviderConfig(ChatFormatOpenAI, "", "k", "test-model", time.Minute, 0)
	require.NotNil(t, cfg.Timeouts.Header)
	assert.Equal(t, llm.Duration(time.Minute), *cfg.Timeouts.Header)
	assert.Nil(t, cfg.Timeouts.Total)

	cfg = sdkProviderConfig(ChatFormatOpenAI, "", "k", "test-model", 0, 0)
	assert.Nil(t, cfg.Timeouts.Header)
	assert.Nil(t, cfg.Timeouts.Total)
}

func TestSDKRequest(t *testing.T) {
	t.Parallel()

	temp := float32(0.4)
	req := ChatRequest{
		Model: "m",
		Messages: []ChatMessage{
			{Role: RoleSystem, Content: "you are a tester"},
			{Role: RoleUser, Content: ""},
			{Role: RoleAssistant, Content: "", ReasoningContent: "hidden", ToolCalls: []ToolCall{
				{ID: "tc1", Function: ToolFunction{Name: "scan", Arguments: `{"url":"http://x"}`}},
			}},
			{Role: RoleTool, ToolCallID: "tc1", Content: ""},
			{Role: RoleUser, Content: "go deeper"},
		},
		MaxTokens:       512,
		ReasoningEffort: CompressionReasoningEffort,
		Temperature:     &temp,
	}

	// effort arrives as a resolved level
	out := sdkRequest(req, llm.LevelLow)

	// system uses its own slot, blank user text is padded
	require.Len(t, out.System, 1)
	assert.Equal(t, "you are a tester", out.System[0].(llm.TextBlock).Text)

	require.Len(t, out.Messages, 4)
	assert.Equal(t, llm.RoleUser, out.Messages[0].Role)
	assert.Equal(t, " ", out.Messages[0].Content[0].(llm.TextBlock).Text)

	// field reasoning stays out, tool calls become blocks
	assert.Equal(t, llm.RoleAssistant, out.Messages[1].Role)
	require.Len(t, out.Messages[1].Content, 1)
	call, ok := out.Messages[1].Content[0].(llm.ToolCallBlock)
	require.True(t, ok)
	assert.Equal(t, "tc1", call.ID)
	assert.Equal(t, "scan", call.Name)
	assert.JSONEq(t, `{"url":"http://x"}`, string(call.Input))

	// tool results become user turns
	assert.Equal(t, llm.RoleUser, out.Messages[2].Role)
	result, ok := out.Messages[2].Content[0].(llm.ToolResultBlock)
	require.True(t, ok)
	assert.Equal(t, "tc1", result.CallID)
	assert.False(t, result.IsError)
	assert.Equal(t, " ", result.Content[0].(llm.TextBlock).Text)

	assert.Nil(t, out.Tools) // no tools in auxiliary requests
	assert.Equal(t, 512, out.MaxTokens)
	require.NotNil(t, out.Temperature)
	assert.InEpsilon(t, float64(temp), *out.Temperature, 0.0001)
	assert.Equal(t, llm.LevelLow, out.Reasoning.Level)
}

func TestChatResponseConversion(t *testing.T) {
	t.Parallel()

	completion := llm.Completion{
		Message: llm.Message{Content: llm.BlockList{
			llm.ThinkingBlock{Text: "pondering", Field: "reasoning_content"},
			llm.TextBlock{Text: "line one"},
			llm.TextBlock{Text: ""},
			llm.ToolCallBlock{ID: "tc9", Name: "grep", Input: json.RawMessage(`{"q":"x"}`)},
		}},
		Usage:   llm.Usage{Input: 10, Output: 4, CacheRead: 2},
		Meta:    llm.StreamMeta{Model: ""},
		StopRaw: "stop",
	}

	c := &sdkClient{modelID: "fallback-model", dialect: llm.DialectOpenAICompletions}
	out, err := c.chatResponse(completion)
	require.NoError(t, err)
	assert.Equal(t, "line one", out.Content)
	assert.Equal(t, "pondering", out.ReasoningContent)
	require.Len(t, out.ToolCalls, 1)
	assert.Equal(t, ToolCall{ID: "tc9",
		Function: ToolFunction{Name: "grep", Arguments: `{"q":"x"}`}}, out.ToolCalls[0])
	assert.Equal(t, Usage{PromptTokens: 12, CompletionTokens: 4, TotalTokens: 16}, out.Usage)
	assert.Equal(t, "fallback-model", out.Model)
	assert.Equal(t, "stop", out.StopRaw)
}

func TestChatResponseInlineFold(t *testing.T) {
	t.Parallel()

	// inline thinking folds back into content
	span := llm.Completion{Message: llm.Message{Content: llm.BlockList{
		llm.ThinkingBlock{Text: "ponder"},
		llm.TextBlock{Text: "Hi"},
	}}, Stop: llm.StopEndTurn}
	out, err := (&sdkClient{modelID: "m", dialect: llm.DialectOpenAICompletions}).chatResponse(span)
	require.NoError(t, err)
	assert.Equal(t, "<think>ponder</think>\nHi", out.Content)
	assert.Empty(t, out.ReasoningContent)

	// a span the cap cut mid-thought stays unclosed for tail salvage
	truncated := llm.Completion{Message: llm.Message{Content: llm.BlockList{
		llm.ThinkingBlock{Text: "cut off tho"},
	}}, Stop: llm.StopMaxTokens}
	out, err = (&sdkClient{modelID: "m", dialect: llm.DialectOpenAICompletions}).chatResponse(truncated)
	require.NoError(t, err)
	assert.Equal(t, "<think>cut off tho", out.Content)
	assert.True(t, HasLeadingThinkOpen(out.Content))

	// Anthropic thinking stays structured
	out, err = (&sdkClient{modelID: "m", dialect: llm.DialectAnthropic}).chatResponse(span)
	require.NoError(t, err)
	assert.Equal(t, "Hi", out.Content)
	assert.Equal(t, "ponder", out.ReasoningContent)
}

func TestChatResponseEmptyChoices(t *testing.T) {
	t.Parallel()

	c := &sdkClient{modelID: "m", dialect: llm.DialectOpenAICompletions}
	_, err := c.chatResponse(llm.Completion{})
	require.ErrorIs(t, err, ErrEmptyChoices) // unknown stop is transient
	assert.Contains(t, err.Error(), "model=m")
	assert.Contains(t, err.Error(), "stop=unknown")

	cat := Classify(err)
	assert.Equal(t, ErrTransientNet, cat)

	// refusal is a model error with stop_raw
	_, err = (&sdkClient{modelID: "m"}).chatResponse(llm.Completion{Stop: llm.StopIncomplete, StopRaw: "content_filter"})
	require.ErrorIs(t, err, ErrModelRefusal)
	assert.Contains(t, err.Error(), `stop_raw="content_filter"`)

	cat = Classify(err)
	assert.Equal(t, ErrModelError, cat)
}

// completionsSSE ends with an include_usage chunk.
const completionsSSE = "data: {\"id\":\"c1\",\"model\":\"m1\",\"choices\":[{\"index\":0," +
	"\"delta\":{\"content\":\"Hi\"}}]}\n\n" +
	"data: {\"id\":\"c1\",\"model\":\"m1\",\"choices\":[{\"index\":0,\"delta\":{}," +
	"\"finish_reason\":\"stop\"}]}\n\n" +
	"data: {\"id\":\"c1\",\"model\":\"m1\",\"choices\":[],\"usage\":{\"prompt_tokens\":12," +
	"\"completion_tokens\":3}}\n\n" +
	"data: [DONE]\n\n"

func TestSDKClientCompatRoundTrip(t *testing.T) {
	t.Parallel()

	var body []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ = io.ReadAll(r.Body)
		// unknown provider uses Bearer auth
		assert.Equal(t, "Bearer key", r.Header.Get("Authorization"))
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = w.Write([]byte(completionsSSE))
	}))
	t.Cleanup(srv.Close)

	c, err := NewChatClient(srv.URL, "key", "test-model", time.Minute, 0, false, nil)
	require.NoError(t, err)

	resp, err := c.CreateChatCompletion(t.Context(), ChatRequest{
		Model:    "test-model",
		Messages: []ChatMessage{{Role: RoleSystem, Content: "sys"}, {Role: RoleUser, Content: "hi"}},
	})
	require.NoError(t, err)
	assert.Equal(t, "Hi", resp.Content)
	assert.Equal(t, "m1", resp.Model) // served model ID wins
	assert.Equal(t, Usage{PromptTokens: 12, CompletionTokens: 3, TotalTokens: 15}, resp.Usage)

	// wire uses streaming, reasoning_effort, and max_completion_tokens
	var wire struct {
		Model    string `json:"model"`
		Stream   bool   `json:"stream"`
		Messages []struct {
			Role    string `json:"role"`
			Content string `json:"content"`
		} `json:"messages"`
		MaxCompletionTokens int             `json:"max_completion_tokens"`
		ReasoningEffort     *string         `json:"reasoning_effort"`
		StreamOptions       *map[string]any `json:"stream_options"`
	}
	require.NoError(t, json.Unmarshal(body, &wire))
	assert.True(t, wire.Stream)
	assert.Equal(t, "test-model", wire.Model)
	// Drain omits the output cap
	assert.Zero(t, wire.MaxCompletionTokens)
	require.Len(t, wire.Messages, 2) // system is a separate message
	assert.Equal(t, RoleSystem, wire.Messages[0].Role)
	assert.Equal(t, "sys", wire.Messages[0].Content)
	// blank effort omits reasoning_effort
	assert.Nil(t, wire.ReasoningEffort)
}

// anthropicSSE is one text block ending in end_turn.
const anthropicSSE = `event: message_start
data: {"type":"message_start","message":{"id":"msg_01","model":"claude-x","content":[],"stop_reason":null,"usage":{"input_tokens":412,"output_tokens":1}}}

event: content_block_start
data: {"type":"content_block_start","index":0,"content_block":{"type":"text","text":""}}

event: content_block_delta
data: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"Hi"}}

event: content_block_stop
data: {"type":"content_block_stop","index":0}

event: message_delta
data: {"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"output_tokens":7}}

event: message_stop
data: {"type":"message_stop"}

`

func TestSDKClientAnthropicRoundTrip(t *testing.T) {
	t.Parallel()

	var body []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ = io.ReadAll(r.Body)
		assert.Equal(t, "key", r.Header.Get("x-api-key"))
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = w.Write([]byte(anthropicSSE))
	}))
	t.Cleanup(srv.Close)

	c, err := NewChatClient(srv.URL, "key", "claude-sonnet-4", time.Minute, 0, true, nil)
	require.NoError(t, err)

	temp := float32(1.2) // Messages rejects this temperature
	resp, err := c.CreateChatCompletion(t.Context(), ChatRequest{
		Model:           "claude-sonnet-4",
		Messages:        []ChatMessage{{Role: RoleSystem, Content: "sys"}, {Role: RoleUser, Content: "hi"}},
		ReasoningEffort: SummaryReasoningEffort,
		Temperature:     &temp,
	})
	require.NoError(t, err)
	assert.Equal(t, "Hi", resp.Content)
	assert.Equal(t, Usage{PromptTokens: 412, CompletionTokens: 7, TotalTokens: 419}, resp.Usage)

	// default cap with no thinking or temperature
	var wire struct {
		MaxTokens int `json:"max_tokens"`
		System    []struct {
			Text string `json:"text"`
		} `json:"system"`
		Thinking *json.RawMessage `json:"thinking"`
	}
	require.NoError(t, json.Unmarshal(body, &wire))
	assert.Equal(t, anthropicDefaultMaxTokens, wire.MaxTokens)
	require.Len(t, wire.System, 1)
	assert.Equal(t, "sys", wire.System[0].Text)
	assert.Nil(t, wire.Thinking)
	assert.NotContains(t, string(body), "temperature")
}

func TestSDKClientCompatThinkReplay(t *testing.T) {
	t.Parallel()

	// Prepare preserves inline thinking on the wire
	var body []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ = io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = w.Write([]byte(completionsSSE))
	}))
	t.Cleanup(srv.Close)

	c, err := NewChatClient(srv.URL, "key", "test-model", time.Minute, 0, false, nil)
	require.NoError(t, err)

	_, err = c.CreateChatCompletion(t.Context(), ChatRequest{
		Model: "test-model",
		Messages: []ChatMessage{
			{Role: RoleUser, Content: "first"},
			{Role: RoleAssistant, Content: "<think>plan A</think>result A"},
			{Role: RoleUser, Content: "second"},
		},
	})
	require.NoError(t, err)

	var wire struct {
		Messages []struct {
			Role    string `json:"role"`
			Content string `json:"content"`
		} `json:"messages"`
	}
	require.NoError(t, json.Unmarshal(body, &wire))
	require.Len(t, wire.Messages, 3)
	assert.Equal(t, "<think>plan A</think>\nresult A", wire.Messages[1].Content)
}

func TestSDKClientStampsRebuiltHistory(t *testing.T) {
	t.Parallel()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = w.Write([]byte(completionsSSE))
	}))
	t.Cleanup(srv.Close)

	c, err := NewChatClient(srv.URL, "key", "test-model", time.Minute, 0, false, nil)
	require.NoError(t, err)
	sdk := c.(*sdkClient)

	// stampedRequest marks assistant turns same-model
	out := sdk.stampedRequest(ChatRequest{Model: "test-model", Messages: []ChatMessage{
		{Role: RoleUser, Content: "first"},
		{Role: RoleAssistant, Content: "answer"},
	}})
	require.Len(t, out.Messages, 2)
	model := sdk.model

	assert.Nil(t, out.Messages[0].Origin) // user origin stays unset
	require.NotNil(t, out.Messages[1].Origin)
	origin := *out.Messages[1].Origin
	assert.Equal(t, model.Provider, origin.Provider)
	assert.Equal(t, model.ID, origin.Model)
	assert.Equal(t, llm.DialectOpenAICompletions, origin.Dialect)
}

// TestAuxSpellsNone verifies the explicit off spelling.
func TestAuxSpellsNone(t *testing.T) {
	t.Parallel()

	var body []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ = io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = w.Write([]byte(completionsSSE))
	}))
	t.Cleanup(srv.Close)

	c, err := NewChatClient(srv.URL, "key", "test-model", time.Minute, 0, false, nil)
	require.NoError(t, err)
	_, err = c.CreateChatCompletion(t.Context(), ChatRequest{
		Model:           "test-model",
		Messages:        []ChatMessage{{Role: RoleUser, Content: "summarize"}},
		ReasoningEffort: SummaryReasoningEffort,
	})
	require.NoError(t, err)

	var wire struct {
		ReasoningEffort string `json:"reasoning_effort"`
	}
	require.NoError(t, json.Unmarshal(body, &wire))
	assert.Equal(t, "none", wire.ReasoningEffort)
}

// TestChatResponseImageOnlyIsContent treats image-only replies as content.
func TestChatResponseImageOnlyIsContent(t *testing.T) {
	t.Parallel()

	completion := llm.Completion{
		Message: llm.Message{Content: llm.BlockList{
			llm.ImageBlock{MediaType: "image/png", Data: []byte{0x89, 'P', 'N', 'G'}},
		}},
		Stop: llm.StopEndTurn,
	}
	out, err := (&sdkClient{modelID: "m", dialect: llm.DialectOpenAICompletions}).chatResponse(completion)
	require.NoError(t, err)
	assert.Empty(t, out.Content)

	// empty text still produces ErrEmptyChoices
	out, err = (&sdkClient{modelID: "m", dialect: llm.DialectOpenAICompletions}).chatResponse(llm.Completion{
		Message: llm.Message{Content: llm.BlockList{
			llm.TextBlock{},
		}},
	})
	require.ErrorIs(t, err, ErrEmptyChoices)
	assert.Empty(t, out.Content)
}

// TestCreateChatCompletionModelMismatch rejects a different model.
func TestCreateChatCompletionModelMismatch(t *testing.T) {
	t.Parallel()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = w.Write([]byte(completionsSSE))
	}))
	t.Cleanup(srv.Close)

	c, err := NewChatClient(srv.URL, "key", "test-model", time.Minute, 0, false, nil)
	require.NoError(t, err)
	_, err = c.CreateChatCompletion(t.Context(), ChatRequest{
		Model:    "other-model",
		Messages: []ChatMessage{{Role: RoleUser, Content: "hi"}},
	})
	require.ErrorIs(t, err, ErrModelMismatch)
	assert.Contains(t, err.Error(), "other-model")
	assert.Contains(t, err.Error(), "test-model")

	// case and whitespace variants bind
	resp, err := c.CreateChatCompletion(t.Context(), ChatRequest{
		Model:    " TEST-MODEL ",
		Messages: []ChatMessage{{Role: RoleUser, Content: "hi"}},
	})
	require.NoError(t, err)
	assert.Equal(t, "Hi", resp.Content)
}

func TestSDKClientPrepareReport(t *testing.T) {
	t.Parallel()

	// inline thinking re-splits on every Prepare pass
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = w.Write([]byte(completionsSSE))
	}))
	t.Cleanup(srv.Close)

	c, err := NewChatClient(srv.URL, "key", "test-model", time.Minute, 0, false, nil)
	require.NoError(t, err)
	sdk := c.(*sdkClient)
	// retain the newest inline span
	a := NewOpenAIAgent(OpenAIAgentConfig{Model: "test-model", Pool: NewClientPool(c, 1), KeepThinkTurns: 1})
	// build a transcript request and prepare it
	build := func(msgs []Message) (llm.Request, llm.Report) {
		a.history.ReplaceAll(msgs)
		tr := a.transcript(newTurnAccumulator(&a.cfg), sdk.dialect)
		req := llm.Request{Model: sdk.model, System: tr.system(), Messages: tr.Messages()}
		a.decorate(sdk.model)(t.Context(), &req)
		return llm.PrepareWithReport(req)
	}

	t.Run("clean_replay_reports_empty", func(t *testing.T) {
		prepared, report := build([]Message{
			{Role: RoleSystem, Content: "sys"},
			{Role: RoleUser, Content: "first"},
			{Role: RoleAssistant, Content: "answer", ToolCalls: []ToolCall{{
				ID: "call_1", Function: ToolFunction{Name: "scan", Arguments: `{"url":"http://x"}`},
			}}},
			// stored tool name needs no backfill
			{Role: RoleTool, ToolCallID: "call_1", ToolName: "scan", Content: "ok"},
			{Role: RoleUser, Content: "again"},
		})
		assert.True(t, report.Empty(), report.String())
		assert.Len(t, prepared.Messages, 4)

		// second Prepare pass is a no-op
		_, again := llm.PrepareWithReport(prepared)
		assert.True(t, again.Empty())
	})

	t.Run("inline_span_splits", func(t *testing.T) {
		// Prepare splits inline thinking but preserves wire text
		span := llm.ThinkOpenTag + "plan A" + llm.ThinkCloseTag + "result A"
		prepared, report := build([]Message{
			{Role: RoleUser, Content: "first"},
			{Role: RoleAssistant, Content: span},
			{Role: RoleUser, Content: "second"},
		})
		assert.True(t, report.Has(llm.ChangeInlineThinkingSplit))
		// thought and answer are separate text blocks
		var joined strings.Builder
		for _, blk := range prepared.Messages[1].Content {
			if tb, ok := blk.(llm.TextBlock); ok {
				joined.WriteString(tb.Text)
			}
		}
		assert.Equal(t, span, joined.String())
	})

	t.Run("hand_seeded_raw_args_repaired", func(t *testing.T) {
		// hand-seeded invalid args become {}
		prepared, report := build([]Message{
			{Role: RoleUser, Content: "go"},
			{Role: RoleAssistant, ToolCalls: []ToolCall{{
				ID: "call_2", Function: ToolFunction{Name: "scan", Arguments: `{"url":`},
			}}},
			{Role: RoleTool, ToolCallID: "call_2", ToolName: "scan", Content: "error"},
		})
		assert.True(t, report.Has(llm.ChangeArgsRepaired), report.String())
		require.Len(t, prepared.Messages, 3)
		call := prepared.Messages[1].Content[0].(llm.ToolCallBlock)
		assert.JSONEq(t, `{}`, string(call.Input))
	})
}

func TestSDKClientConcurrentComplete(t *testing.T) {
	t.Parallel()

	// concurrent Complete calls share one client
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = w.Write([]byte(completionsSSE))
	}))
	t.Cleanup(srv.Close)

	c, err := NewChatClient(srv.URL, "key", "test-model", time.Minute, 0, false, nil)
	require.NoError(t, err)

	g, ctx := errgroup.WithContext(t.Context())
	for range 8 {
		g.Go(func() error {
			resp, err := c.CreateChatCompletion(ctx, ChatRequest{
				Model:    "test-model",
				Messages: []ChatMessage{{Role: RoleUser, Content: "hi"}},
			})
			if err != nil {
				return err
			}
			if resp.Content != "Hi" {
				return fmt.Errorf("unexpected content %q", resp.Content)
			}
			return nil
		})
	}
	require.NoError(t, g.Wait())
}

func TestSDKClientInlineStreamFold(t *testing.T) {
	t.Parallel()

	// streamed inline thinking folds back into content
	sse := "data: {\"id\":\"c1\",\"model\":\"m1\",\"choices\":[{\"index\":0," +
		"\"delta\":{\"content\":\"<think>ponder</think>Hi\"}}]}\n\n" +
		"data: {\"id\":\"c1\",\"model\":\"m1\",\"choices\":[{\"index\":0,\"delta\":{}," +
		"\"finish_reason\":\"stop\"}]}\n\n" +
		"data: [DONE]\n\n"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = w.Write([]byte(sse))
	}))
	t.Cleanup(srv.Close)

	c, err := NewChatClient(srv.URL, "key", "test-model", time.Minute, 0, false, nil)
	require.NoError(t, err)

	resp, err := c.CreateChatCompletion(t.Context(), ChatRequest{
		Model:    "test-model",
		Messages: []ChatMessage{{Role: RoleUser, Content: "hi"}},
	})
	require.NoError(t, err)
	assert.Equal(t, "<think>ponder</think>\nHi", resp.Content)
	assert.Empty(t, resp.ReasoningContent)
	assert.True(t, HasInlineThink(resp.Content))
}

func TestSDKClientFailedCallUsage(t *testing.T) {
	t.Parallel()

	// truncated stream retains billed usage
	sse := "data: {\"id\":\"c1\",\"model\":\"m1\",\"choices\":[{\"index\":0," +
		"\"delta\":{\"content\":\"partial\"}}]}\n\n" +
		"data: {\"id\":\"c1\",\"model\":\"m1\",\"choices\":[],\"usage\":{\"prompt_tokens\":9," +
		"\"completion_tokens\":2}}\n\n" +
		"data: [DONE]\n\n" // no finish_reason frame
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = w.Write([]byte(sse))
	}))
	t.Cleanup(srv.Close)

	c, err := NewChatClient(srv.URL, "", "test-model", 0, 0, false, nil)
	require.NoError(t, err)

	resp, err := c.CreateChatCompletion(t.Context(), ChatRequest{Model: "test-model"})
	require.ErrorIs(t, err, llm.ErrStreamTruncated)
	assert.Equal(t, Usage{PromptTokens: 9, CompletionTokens: 2, TotalTokens: 11}, resp.Usage)
	assert.Equal(t, "m1", resp.Model) // truncated stream keeps model metadata
}

func TestNewChatClient(t *testing.T) {
	t.Parallel()

	// registry binding ignores case and whitespace only
	bind := func(id string) error {
		_, _, err := registry.NewClient(sdkProviderName,
			sdkProviderConfig(ChatFormatOpenAI, "", "k", "test-model", 0, 0),
			id, registry.RegistryOptions{})
		return err
	}

	t.Run("fuzzy_id_rejected", func(t *testing.T) {
		require.ErrorIs(t, bind("est-model"), llm.ErrUnknownModel)
	})

	t.Run("case_insensitive_id_binds", func(t *testing.T) {
		require.NoError(t, bind("TEST-MODEL"))
	})

	t.Run("trimmed_id_binds", func(t *testing.T) {
		require.NoError(t, bind(" test-model "))
	})

	// construction warnings reach the callback
	t.Run("empty_id_warns_via_callback", func(t *testing.T) {
		var seen []registry.Warning
		_, err := NewChatClient("", "", "", 0, 0, false,
			func(w registry.Warning) { seen = append(seen, w) })
		require.ErrorIs(t, err, llm.ErrUnknownModel)
		require.Len(t, seen, 1)
		assert.Equal(t, sdkProviderName, seen[0].Provider)
	})
}

func TestSDKRequestRawArguments(t *testing.T) {
	t.Parallel()

	// sdkRequest preserves stored arguments
	req := sdkRequest(ChatRequest{Messages: []ChatMessage{{
		Role: RoleAssistant,
		ToolCalls: []ToolCall{{
			ID:       "tc1",
			Function: ToolFunction{Name: "scan", Arguments: `{"url":"http://x"}`},
		}},
	}}}, llm.LevelUnset)
	require.Len(t, req.Messages, 1)
	call, ok := req.Messages[0].Content[0].(llm.ToolCallBlock)
	require.True(t, ok)
	assert.JSONEq(t, `{"url":"http://x"}`, string(call.Input))
}

// TestReasoningLevel verifies blank, known, and unknown effort values.
func TestReasoningLevel(t *testing.T) {
	t.Parallel()

	var seen []registry.Warning
	c, err := NewChatClient("", "", "test-model", 0, 0, false,
		func(w registry.Warning) { seen = append(seen, w) })
	require.NoError(t, err)
	sdk := c.(*sdkClient)

	t.Run("blank_stays_unset", func(t *testing.T) {
		assert.Equal(t, llm.LevelUnset, sdk.reasoningLevel(""))
		assert.Equal(t, llm.LevelUnset, sdk.reasoningLevel("  "))
		assert.Empty(t, seen)
	})

	t.Run("known_spelling_maps", func(t *testing.T) {
		assert.Equal(t, llm.LevelLow, sdk.reasoningLevel(CompressionReasoningEffort))
		assert.Equal(t, llm.LevelOff, sdk.reasoningLevel(SummaryReasoningEffort))
		assert.Empty(t, seen)
	})

	t.Run("unknown_warns_and_defaults", func(t *testing.T) {
		assert.Equal(t, llm.LevelUnset, sdk.reasoningLevel("towering"))
		require.Len(t, seen, 1)
		assert.Equal(t, registry.WarningOther, seen[0].Kind)
		assert.Equal(t, "test-model", seen[0].Model)
		assert.Contains(t, seen[0].Message, "towering")
	})

	t.Run("nil_callback_stays_unset", func(t *testing.T) {
		sdk.onWarning = nil
		assert.Equal(t, llm.LevelUnset, sdk.reasoningLevel("towering"))
	})
}

// TestKernelRetryPolicy leaves attempt count to the kernel.
func TestKernelRetryPolicy(t *testing.T) {
	t.Parallel()

	p := kernelRetryPolicy()
	assert.Zero(t, p.Attempts)
	transport := sdkRetryPolicy()
	assert.Equal(t, transport.Base, p.Base)
	assert.Equal(t, transport.Max, p.Max)
	assert.InDelta(t, transport.Jitter, p.Jitter, 0.0001)
	assert.Equal(t, transport.MaxRetryAfter, p.MaxRetryAfter)
}

func TestRetryLadder(t *testing.T) {
	t.Parallel()

	policy := sdkRetryPolicy()
	// assert backoff rungs without sleeping
	ladder := []time.Duration{
		30 * time.Second, time.Minute, 2 * time.Minute, 4 * time.Minute, 8 * time.Minute, 16 * time.Minute,
	}
	for i, want := range ladder {
		delay, ok := policy.Delay(i+1, 0, 0)
		require.True(t, ok, "rung %d", i+1)
		assert.Equal(t, want, delay)
	}
	// final attempt has no delay
	_, ok := policy.Delay(blipRetryAttempts, 0, 0)
	assert.False(t, ok)

	// Retry-After is capped at maxRetryAfter
	delay, ok := policy.Delay(1, maxRetryAfter, 0)
	assert.True(t, ok)
	assert.Equal(t, maxRetryAfter, delay)
	_, ok = policy.Delay(1, 24*time.Hour, 0)
	assert.False(t, ok)
}
