package agent

import (
	"context"
	"encoding/json"
	"errors"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/jentfoo/ajent/llm"
	"github.com/jentfoo/ajent/llm/loop"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// fakeChatClient scripts auxiliary responses and captures requests.
type fakeChatClient struct {
	responses []ChatResponse
	errors    []error
	calls     []ChatRequest
	idx       int32
	onCall    func(ChatRequest)
}

func (c *fakeChatClient) CreateChatCompletion(_ context.Context, req ChatRequest) (ChatResponse, error) {
	i := int(atomic.AddInt32(&c.idx, 1)) - 1
	c.calls = append(c.calls, req)
	if c.onCall != nil {
		c.onCall(req)
	}
	if i >= len(c.responses) {
		return ChatResponse{}, errors.New("fake: out of scripted responses")
	}
	var err error
	if i < len(c.errors) {
		err = c.errors[i]
	}
	return c.responses[i], err
}

func newPoolWith(c ChatClient) *ClientPool {
	return NewClientPool(c, 1)
}

// stubCompactor is a deterministic agent.Compactor for Drain integration tests.
type stubCompactor struct {
	err   error
	calls int
}

func (s *stubCompactor) ShouldCompact(*History) bool {
	return true
}

func (s *stubCompactor) MaybeCompact(_ context.Context, _ *History) error {
	s.calls++
	return s.err
}

func (s *stubCompactor) SetOnSelfPruneApplied(_ func([]string)) {}

// loopModel uses the production completions dialect and compatibility quirks.
func loopModel() llm.Model {
	return llm.Model{Provider: "test", ID: "m", Caps: llm.Capabilities{
		Dialect:                llm.DialectOpenAICompletions,
		Reasoning:              true,
		ThinkOpen:              llm.ThinkOpenTag,
		ThinkClose:             llm.ThinkCloseTag,
		RequiresThinkingAsText: true,
	}}
}

// loopClient provides Drain streams and rejects auxiliary calls.
type loopClient struct {
	provider llm.Provider
	model    llm.Model
}

func (c *loopClient) Provider() (llm.Provider, llm.Model) { return c.provider, c.model }

func (c *loopClient) CreateChatCompletion(context.Context, ChatRequest) (ChatResponse, error) {
	return ChatResponse{}, errors.New("loopClient: auxiliary call on a Drain-only client")
}

// scriptedPool returns a pool serving turns through a scripted provider.
func scriptedPool(n int, turns ...llm.ScriptedTurn) (*ClientPool, *llm.ScriptedProvider) {
	p := &llm.ScriptedProvider{Turns: turns}
	return NewClientPool(&loopClient{provider: p, model: loopModel()}, n), p
}

// gateTurn holds stream events and an optional release gate.
type gateTurn struct {
	events []llm.Event
	gate   chan struct{}
}

// gatedProvider signals stream start and event consumption for tests.
type gatedProvider struct {
	turns   []gateTurn
	started chan struct{}
	waiting chan struct{}
	next    atomic.Int32
}

func newGatedProvider(turns ...gateTurn) *gatedProvider {
	return &gatedProvider{turns: turns, started: make(chan struct{}, len(turns)+1),
		waiting: make(chan struct{}, len(turns)+1)}
}

func (p *gatedProvider) Name() string { return "gated" }

// Stream returns the next turn's stream, or an error past the script.
func (p *gatedProvider) Stream(_ context.Context, _ llm.Request) (llm.Stream, error) {
	i := int(p.next.Add(1)) - 1
	p.started <- struct{}{}
	if i >= len(p.turns) {
		return nil, errors.New("gated: past end")
	}
	return &gatedStream{turn: p.turns[i], closed: make(chan struct{}), waiting: p.waiting}, nil
}

// gatedStream yields events, then waits for release or Close.
type gatedStream struct {
	turn     gateTurn
	pos      int
	done     bool
	waiting  chan struct{}
	signaled bool
	closed   chan struct{}
	once     sync.Once
}

// Next returns scripted events and waits for release or Close.
func (s *gatedStream) Next() (llm.Event, bool) {
	if s.pos < len(s.turn.events) {
		ev := s.turn.events[s.pos]
		s.pos++
		return ev, true
	}
	if s.done {
		return llm.Event{}, false
	}
	if !s.signaled {
		s.signaled = true
		s.waiting <- struct{}{}
	}
	if s.turn.gate != nil {
		select {
		case <-s.turn.gate:
			s.done = true
			return llm.Event{Type: llm.EventDone, StopReason: llm.StopEndTurn}, true
		case <-s.closed:
			return llm.Event{}, false
		}
	}
	<-s.closed
	return llm.Event{}, false
}

// Err always returns nil.
func (s *gatedStream) Err() error { return nil }

// Close unblocks Next and is idempotent.
func (s *gatedStream) Close() error {
	s.once.Do(func() { close(s.closed) })
	return nil
}

// evText scripts a text block's stream events.
func evText(text string) []llm.Event {
	return []llm.Event{
		{Type: llm.EventTextStart, Index: 0},
		{Type: llm.EventTextDelta, Index: 0, Text: text},
		{Type: llm.EventTextEnd, Index: 0, Block: llm.TextBlock{Text: text}},
	}
}

// evCalls scripts a tool-call reply.
func evCalls(calls ...llm.ToolCallBlock) []llm.Event {
	var out []llm.Event
	for i, c := range calls {
		out = append(out,
			llm.Event{Type: llm.EventToolCallStart, Index: i, ToolCallID: c.ID, ToolName: c.Name},
			llm.Event{Type: llm.EventToolCallDelta, Index: i, Text: string(c.Input)},
			llm.Event{Type: llm.EventToolCallEnd, Index: i, Block: c},
		)
	}
	return append(out, llm.Event{Type: llm.EventDone, StopReason: llm.StopToolUse})
}

// evCall builds one tool-call block.
func evCall(id, name, input string) llm.ToolCallBlock {
	return llm.ToolCallBlock{ID: id, Name: name, Input: json.RawMessage(input)}
}

// turnText scripts a text reply ending the turn on the provider's "stop".
func turnText(text string) llm.ScriptedTurn {
	events := append(evText(text), llm.Event{Type: llm.EventDone, StopReason: llm.StopEndTurn, StopRaw: "stop"})
	return llm.ScriptedTurn{Events: events}
}

// turnCalls scripts a reply requesting calls.
func turnCalls(calls ...llm.ToolCallBlock) llm.ScriptedTurn {
	return llm.ScriptedTurn{Events: evCalls(calls...)}
}

// withUsage sets the usage a scripted turn reports before its done event.
func withUsage(t llm.ScriptedTurn, u llm.Usage) llm.ScriptedTurn {
	done := t.Events[len(t.Events)-1]
	t.Events = append(t.Events[:len(t.Events)-1], llm.Event{Type: llm.EventUsage, Usage: u}, done)
	return t
}

func TestOpenAIAgent_Query(t *testing.T) {
	t.Parallel()

	t.Run("appends_without_sending", func(t *testing.T) {
		pool, p := scriptedPool(1, turnText("ok"))
		a := NewOpenAIAgent(OpenAIAgentConfig{Model: "m", SystemPrompt: "sys", Pool: pool})
		a.Query("first")
		a.Query("second")
		assert.Empty(t, p.Requests())

		_, err := a.Drain(t.Context())
		require.NoError(t, err)
		reqs := p.Requests()
		require.Len(t, reqs, 1)
		msgs := reqs[0].Messages
		require.GreaterOrEqual(t, len(msgs), 2)
		assert.Equal(t, llm.RoleUser, msgs[0].Role)
		assert.Equal(t, "first", msgs[0].Text())
		assert.Equal(t, llm.RoleUser, msgs[1].Role)
		assert.Equal(t, "second", msgs[1].Text())
		// system prompt uses the System block
		require.Len(t, reqs[0].System, 1)
		assert.Equal(t, "sys", reqs[0].System[0].(llm.TextBlock).Text)
	})
}

func TestOpenAIAgent_ReplaceHistory(t *testing.T) {
	t.Parallel()

	t.Run("preserves_system", func(t *testing.T) {
		pool, _ := scriptedPool(1)
		a := NewOpenAIAgent(OpenAIAgentConfig{Model: "m", SystemPrompt: "sys", Pool: pool})
		a.Query("noisy first")
		a.Query("noisy second")

		a.ReplaceHistory([]Message{{Role: RoleUser, Content: "recap"}})
		snap := a.Snapshot()
		require.Len(t, snap, 2)
		assert.Equal(t, RoleSystem, snap[0].Role)
		assert.Equal(t, "sys", snap[0].Content)
		assert.Equal(t, RoleUser, snap[1].Role)
		assert.Equal(t, "recap", snap[1].Content)
	})

	t.Run("accepts_explicit_system", func(t *testing.T) {
		pool, _ := scriptedPool(1)
		a := NewOpenAIAgent(OpenAIAgentConfig{Model: "m", SystemPrompt: "original-sys", Pool: pool})
		a.ReplaceHistory([]Message{
			{Role: RoleSystem, Content: "explicit-sys"},
			{Role: RoleUser, Content: "recap"},
		})
		snap := a.Snapshot()
		require.Len(t, snap, 2)
		assert.Equal(t, "explicit-sys", snap[0].Content)
	})

	t.Run("empty_keeps_system_only", func(t *testing.T) {
		pool, _ := scriptedPool(1)
		a := NewOpenAIAgent(OpenAIAgentConfig{Model: "m", SystemPrompt: "sys", Pool: pool})
		a.Query("noise")
		a.ReplaceHistory(nil)
		snap := a.Snapshot()
		require.Len(t, snap, 1)
		assert.Equal(t, RoleSystem, snap[0].Role)
	})
}

func TestOpenAIAgent_SnapshotSinceID(t *testing.T) {
	t.Parallel()

	t.Run("zero_returns_post_system", func(t *testing.T) {
		pool, _ := scriptedPool(1)
		a := NewOpenAIAgent(OpenAIAgentConfig{Model: "m", SystemPrompt: "sys", Pool: pool})
		a.Query("hello")
		a.History().Append(Message{Role: RoleAssistant, Content: "world"})
		got := a.SnapshotSinceID(0)
		require.Len(t, got, 2)
		assert.Equal(t, RoleUser, got[0].Role)
		assert.Equal(t, RoleAssistant, got[1].Role)
	})

	t.Run("cursor_returns_only_after", func(t *testing.T) {
		pool, _ := scriptedPool(1)
		a := NewOpenAIAgent(OpenAIAgentConfig{Model: "m", SystemPrompt: "sys", Pool: pool})
		a.Query("first")
		firstID := a.LastHistoryID()
		a.History().Append(Message{Role: RoleAssistant, Content: "second"})
		a.History().Append(Message{Role: RoleAssistant, Content: "third"})
		got := a.SnapshotSinceID(firstID)
		require.Len(t, got, 2)
		assert.Equal(t, "second", got[0].Content)
		assert.Equal(t, "third", got[1].Content)
	})

	t.Run("compacted_cursor_returns_all", func(t *testing.T) {
		pool, _ := scriptedPool(1)
		a := NewOpenAIAgent(OpenAIAgentConfig{Model: "m", SystemPrompt: "sys", Pool: pool})
		a.Query("kept")
		got := a.SnapshotSinceID(99999)
		require.Len(t, got, 1)
		assert.Equal(t, "kept", got[0].Content)
	})

	t.Run("system_only_returns_nil", func(t *testing.T) {
		pool, _ := scriptedPool(1)
		a := NewOpenAIAgent(OpenAIAgentConfig{Model: "m", SystemPrompt: "sys", Pool: pool})
		assert.Nil(t, a.SnapshotSinceID(0))
	})
}

func TestOpenAIAgent_MarkIterationBoundary(t *testing.T) {
	t.Parallel()

	t.Run("marks_and_resets", func(t *testing.T) {
		pool, _ := scriptedPool(1, turnText("ok"))
		a := NewOpenAIAgent(OpenAIAgentConfig{Model: "m", SystemPrompt: "sys", Pool: pool})
		assert.Zero(t, a.IterationBoundaryID())
		a.Query("hello")
		a.MarkIterationBoundary()
		snap := a.Snapshot()
		require.Len(t, snap, 2)
		assert.Equal(t, snap[1].HistoryID, a.IterationBoundaryID())
		a.ReplaceHistory([]Message{{Role: RoleUser, Content: "fresh"}})
		assert.Zero(t, a.IterationBoundaryID()) // ReplaceHistory resets the watermark
	})
}

func TestBuildRegistryDedupDefs(t *testing.T) {
	t.Parallel()

	// duplicate definitions keep the last schema
	pool, _ := scriptedPool(1)
	a := NewOpenAIAgent(OpenAIAgentConfig{Model: "m", Pool: pool})
	schema := func(p string) map[string]any {
		return map[string]any{
			"type":       "object",
			"properties": map[string]any{p: map[string]any{"type": "string"}},
		}
	}
	a.SetTools([]ToolDef{
		{Name: "echo", Schema: schema("stale")},
		{Name: "echo", Schema: schema("fresh"),
			Handler: func(_ context.Context, _ json.RawMessage) ToolResult { return ToolResult{Text: "ok"} }},
	})

	reg := a.reg.Load()
	require.Len(t, reg.defs, 1)
	props, ok := reg.defs[0].Schema["properties"].(map[string]any)
	require.True(t, ok)
	assert.Contains(t, props, "fresh")
	require.Len(t, reg.loopTools, 1)

	text := a.formatRepairError("echo", errors.New("bad"))
	assert.Contains(t, text, `"fresh"`)
	assert.NotContains(t, text, "stale")
}

func TestPlanBatchArgsRepair(t *testing.T) {
	t.Parallel()

	// repairable input plans args and fuzzy rename
	pool, _ := scriptedPool(1)
	a := NewOpenAIAgent(OpenAIAgentConfig{Model: "m", Pool: pool})
	a.SetTools([]ToolDef{
		{Name: "echo", Schema: map[string]any{"type": "object"},
			Handler: func(_ context.Context, _ json.RawMessage) ToolResult { return ToolResult{Text: "ok"} }},
		{Name: "mcp__sectool__proxy_poll", Schema: map[string]any{"type": "object"},
			Handler: func(_ context.Context, _ json.RawMessage) ToolResult { return ToolResult{Text: "ok"} }},
	})
	plan, err := a.planBatch(newTurnAccumulator(&a.cfg))(t.Context(), []loop.Call{
		{ID: "c1", Name: "echo", Input: json.RawMessage("```json\n{\"x\":1}\n```")},
		{ID: "c2", Name: "mcp_sectool__proxy_poll", Input: json.RawMessage("```json\n{\"y\":2}\n```")},
	})
	require.NoError(t, err)

	echo := plan["c1"]
	assert.Nil(t, echo.Handler, "no per-call closure")
	assert.Empty(t, echo.Rename)
	assert.JSONEq(t, `{"x":1}`, string(echo.Args))

	fuzzy := plan["c2"]
	assert.Nil(t, fuzzy.Handler)
	assert.Equal(t, "mcp__sectool__proxy_poll", fuzzy.Rename)
	assert.True(t, json.Valid(fuzzy.Args), "the kernel validates Args itself")

	// valid JSON uses the tool handler unchanged
	plan, err = a.planBatch(newTurnAccumulator(&a.cfg))(t.Context(),
		[]loop.Call{{ID: "c3", Name: "echo", Input: json.RawMessage(`{"z":3}`)}})
	require.NoError(t, err)
	assert.Nil(t, plan["c3"].Handler)
	assert.Empty(t, plan["c3"].Args)
}
