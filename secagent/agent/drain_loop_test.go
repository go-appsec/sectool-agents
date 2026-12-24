package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jentfoo/ajent/llm"
	"github.com/jentfoo/ajent/llm/httputil"
	"github.com/jentfoo/ajent/llm/loop"
	"github.com/jentfoo/ajent/llm/tokens"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// streamProvider serves one pre-built stream or error per call, for turns a
// ScriptedTurn cannot express: a stream that reports usage and then fails.
type streamProvider struct {
	turns []streamTurn
	next  atomic.Int32
}

type streamTurn struct {
	stream llm.Stream
	err    error
}

func (p *streamProvider) Name() string { return "stream" }

// Stream serves the next turn, or an error past the script.
func (p *streamProvider) Stream(_ context.Context, _ llm.Request) (llm.Stream, error) {
	i := int(p.next.Add(1)) - 1
	if i >= len(p.turns) {
		return nil, errors.New("stream: past end")
	}
	return p.turns[i].stream, p.turns[i].err
}

// truncatedUsageTurn is a stream that reports usage and ends without a finish
// reason, the shape a mid-body failure takes.
func truncatedUsageTurn(u llm.Usage) streamTurn {
	events := append(evText("partial"),
		llm.Event{Type: llm.EventUsage, Usage: u})
	return streamTurn{stream: &llm.SliceStream{Events: events, Error: llm.ErrStreamTruncated}}
}

// billedTextTurn is a clean text reply reporting the usage it billed.
func billedTextTurn(text string, u llm.Usage) streamTurn {
	events := append(evText(text),
		llm.Event{Type: llm.EventUsage, Usage: u},
		llm.Event{Type: llm.EventDone, StopReason: llm.StopEndTurn})
	return streamTurn{stream: &llm.SliceStream{Events: events}}
}

// failingTurns returns n turns each failing with err before any event.
func failingTurns(n int, err error) []streamTurn {
	turns := make([]streamTurn, n)
	for i := range turns {
		turns[i] = streamTurn{err: err}
	}
	return turns
}

// droppingCompactor compacts in place: each pass drops the oldest post-system
// message while more than one remains.
type droppingCompactor struct{ stubCompactor }

func (c *droppingCompactor) MaybeCompact(_ context.Context, h *History) error {
	c.calls++
	snap := h.Snapshot()
	if len(snap) <= 2 {
		return nil
	}
	h.ReplaceAll(append(slices.Clone(snap[:1]), snap[2:]...))
	return nil
}

// toolResults returns the stored tool messages of a snapshot.
func toolResults(snap []Message) []Message {
	return slices.DeleteFunc(slices.Clone(snap), func(m Message) bool { return m.Role != RoleTool })
}

// resultBlocks returns every tool-result block a request carries, in order.
func resultBlocks(req llm.Request) []llm.ToolResultBlock {
	var out []llm.ToolResultBlock
	for _, m := range req.Messages {
		for _, b := range m.Content {
			if tr, ok := b.(llm.ToolResultBlock); ok {
				out = append(out, tr)
			}
		}
	}
	return out
}

func TestDrain_ToolDispatch(t *testing.T) {
	t.Parallel()

	t.Run("runs_and_records", func(t *testing.T) {
		pool, p := scriptedPool(1, turnCalls(evCall("c1", "echo", `{"x":1}`)), turnText("done"))
		var handlerCalls int
		a := NewOpenAIAgent(OpenAIAgentConfig{Model: "m", Pool: pool})
		a.SetTools([]ToolDef{{
			Name:   "echo",
			Schema: map[string]any{"type": "object"},
			Handler: func(_ context.Context, args json.RawMessage) ToolResult {
				handlerCalls++
				return ToolResult{Text: "echoed " + string(args)}
			},
		}})
		a.Query("go")
		sum, err := a.Drain(t.Context())
		require.NoError(t, err)
		assert.Equal(t, 1, handlerCalls)
		require.Len(t, sum.ToolCalls, 1)
		assert.Equal(t, "echo", sum.ToolCalls[0].Name)
		assert.Equal(t, `{"x":1}`, string(sum.ToolCalls[0].RawInput))
		assert.Equal(t, "echoed {\"x\":1}", sum.ToolCalls[0].ResultSummary)
		assert.False(t, sum.ToolCalls[0].IsError)
		assert.Equal(t, "done", sum.AssistantText)
		assert.Empty(t, sum.EscalationReason)

		// one user turn per result block on the wire, in call order
		reqs := p.Requests()
		require.Len(t, reqs, 2)
		results := resultBlocks(reqs[1])
		require.Len(t, results, 1)
		tr := results[0]
		assert.Equal(t, "c1", tr.CallID)
		assert.Equal(t, "echo", tr.ToolName)
		assert.Equal(t, "echoed {\"x\":1}", tr.Content[0].(llm.TextBlock).Text)
		assert.False(t, tr.IsError)
		// the stored entry keeps the per-result granularity compaction reads
		stored := toolResults(a.Snapshot())
		require.Len(t, stored, 1)
		assert.Equal(t, "c1", stored[0].ToolCallID)
		assert.Equal(t, "echo", stored[0].ToolName)
		assert.Equal(t, "echoed {\"x\":1}", stored[0].Content)
		assert.Equal(t, Summarize120("echoed {\"x\":1}"), stored[0].Summary120)
	})

	t.Run("error_result_prefixed", func(t *testing.T) {
		pool, p := scriptedPool(1, turnCalls(evCall("c1", "reject", `{}`)), turnText("done"))
		a := NewOpenAIAgent(OpenAIAgentConfig{Model: "m", Pool: pool})
		a.SetTools([]ToolDef{{
			Name:   "reject",
			Schema: map[string]any{"type": "object"},
			Handler: func(_ context.Context, _ json.RawMessage) ToolResult {
				return ToolResult{Text: "boom", IsError: true}
			},
		}})
		a.Query("go")
		sum, err := a.Drain(t.Context())
		require.NoError(t, err)
		require.Len(t, sum.ToolCalls, 1)
		assert.True(t, sum.ToolCalls[0].IsError)
		assert.Equal(t, "ERROR: boom", sum.ToolCalls[0].ResultSummary)
		stored := toolResults(a.Snapshot())
		require.Len(t, stored, 1)
		assert.Equal(t, "ERROR: boom", stored[0].Content)
		assert.True(t, stored[0].IsError)
		reqs := p.Requests()
		tr := resultBlocks(reqs[1])[0]
		assert.True(t, tr.IsError)
	})

	t.Run("empty_result_placeholder_on_wire", func(t *testing.T) {
		pool, p := scriptedPool(1, turnCalls(evCall("c1", "quiet", `{}`)), turnText("done"))
		a := NewOpenAIAgent(OpenAIAgentConfig{Model: "m", Pool: pool})
		a.SetTools([]ToolDef{{
			Name: "quiet", Schema: map[string]any{"type": "object"},
			Handler: func(_ context.Context, _ json.RawMessage) ToolResult { return ToolResult{} },
		}})
		a.Query("go")
		_, err := a.Drain(t.Context())
		require.NoError(t, err)
		// stored verbatim; Prepare pads the blank result on the wire as it did
		// for the padded blank the old request builder sent
		stored := toolResults(a.Snapshot())
		require.Len(t, stored, 1)
		assert.Empty(t, stored[0].Content)
		reqs := p.Requests()
		tr := resultBlocks(reqs[1])[0]
		assert.Equal(t, "(no tool output)", tr.Content[0].(llm.TextBlock).Text)
	})

	t.Run("raw_invalid_repairable_reaches_handler", func(t *testing.T) {
		// a fenced input is not JSON, which the kernel would answer as malformed;
		// the plan hands the handler the repaired arguments instead
		pool, _ := scriptedPool(1, turnCalls(evCall("c1", "echo", "```json\n{\"x\":1}\n```")), turnText("done"))
		var got json.RawMessage
		a := NewOpenAIAgent(OpenAIAgentConfig{Model: "m", Pool: pool})
		a.SetTools([]ToolDef{{
			Name: "echo", Schema: map[string]any{"type": "object"},
			Handler: func(_ context.Context, args json.RawMessage) ToolResult {
				got = args
				return ToolResult{Text: "ok"}
			},
		}})
		a.Query("go")
		sum, err := a.Drain(t.Context())
		require.NoError(t, err)
		assert.JSONEq(t, `{"x":1}`, string(got))
		require.Len(t, sum.ToolCalls, 1)
		assert.False(t, sum.ToolCalls[0].IsError)
		assert.JSONEq(t, `{"x":1}`, string(sum.ToolCalls[0].RawInput))
	})

	t.Run("duplicate_names_last_wins", func(t *testing.T) {
		// the kernel fails a step on a duplicate tool name, where the registry
		// used to offer both schemas and dispatch the last handler
		pool, p := scriptedPool(1, turnCalls(evCall("c1", "echo", `{}`)), turnText("done"))
		a := NewOpenAIAgent(OpenAIAgentConfig{Model: "m", Pool: pool})
		tool := func(text string) ToolDef {
			return ToolDef{Name: "echo", Schema: map[string]any{"type": "object"},
				Handler: func(_ context.Context, _ json.RawMessage) ToolResult { return ToolResult{Text: text} }}
		}
		a.SetTools([]ToolDef{tool("first"), tool("last")})
		a.Query("go")
		sum, err := a.Drain(t.Context())
		require.NoError(t, err)
		require.Len(t, sum.ToolCalls, 1)
		assert.Equal(t, "last", sum.ToolCalls[0].ResultSummary)
		reqs := p.Requests()
		require.Len(t, reqs[0].Tools, 1)
		assert.Equal(t, "echo", reqs[0].Tools[0].Name)
	})

	t.Run("set_tools_between_rounds", func(t *testing.T) {
		pool, p := scriptedPool(1, turnCalls(evCall("c1", "echo", `{}`)), turnText("done"))
		a := NewOpenAIAgent(OpenAIAgentConfig{Model: "m", Pool: pool})
		late := ToolDef{Name: "late", Schema: map[string]any{"type": "object"},
			Handler: func(_ context.Context, _ json.RawMessage) ToolResult { return ToolResult{Text: "ok"} }}
		var echo ToolDef
		echo = ToolDef{Name: "echo", Schema: map[string]any{"type": "object"},
			Handler: func(_ context.Context, _ json.RawMessage) ToolResult {
				// the swap lands between the step's dispatch and the next request
				a.SetTools([]ToolDef{echo, late})
				return ToolResult{Text: "ok"}
			}}
		a.SetTools([]ToolDef{echo})
		a.Query("go")
		_, err := a.Drain(t.Context())
		require.NoError(t, err)
		reqs := p.Requests()
		require.Len(t, reqs, 2)
		assert.Equal(t, []string{"echo"}, toolNames(reqs[0].Tools))
		assert.Equal(t, []string{"echo", "late"}, toolNames(reqs[1].Tools))
	})
}

// toolNames lists the names of a request's tool schemas.
func toolNames(schemas []llm.ToolSchema) []string {
	out := make([]string, 0, len(schemas))
	for _, s := range schemas {
		out = append(out, s.Name)
	}
	return out
}

func TestDrain_FuzzyToolName(t *testing.T) {
	t.Parallel()

	t.Run("collapses_underscore_typo", func(t *testing.T) {
		pool, _ := scriptedPool(1, turnCalls(evCall("c1", "mcp_sectool__proxy_poll", `{}`)), turnText("done"))
		var fuzzyReceived, fuzzyResolved string
		var handlerCalls int
		a := NewOpenAIAgent(OpenAIAgentConfig{Model: "m", Pool: pool,
			OnFuzzyToolMatch: func(received, resolved string) { fuzzyReceived, fuzzyResolved = received, resolved }})
		a.SetTools([]ToolDef{{
			Name: "mcp__sectool__proxy_poll", Schema: map[string]any{"type": "object"},
			Handler: func(_ context.Context, _ json.RawMessage) ToolResult { handlerCalls++; return ToolResult{Text: "ok"} },
		}})
		a.Query("go")
		sum, err := a.Drain(t.Context())
		require.NoError(t, err)
		assert.Equal(t, 1, handlerCalls)
		require.Len(t, sum.ToolCalls, 1)
		assert.False(t, sum.ToolCalls[0].IsError)
		assert.Equal(t, "mcp_sectool__proxy_poll", sum.ToolCalls[0].Name)
		assert.Equal(t, "mcp_sectool__proxy_poll", fuzzyReceived)
		assert.Equal(t, "mcp__sectool__proxy_poll", fuzzyResolved)
		// the rename does not leak: the stored result carries the emitted name
		stored := toolResults(a.Snapshot())
		require.Len(t, stored, 1)
		assert.Equal(t, "mcp_sectool__proxy_poll", stored[0].ToolName)
	})

	t.Run("contains_match_resolves_prefix", func(t *testing.T) {
		pool, _ := scriptedPool(1, turnCalls(evCall("c1", "mcp_sectool_decide_worker", `{}`)), turnText("done"))
		var fuzzyReceived, fuzzyResolved string
		var handlerCalls int
		a := NewOpenAIAgent(OpenAIAgentConfig{Model: "m", Pool: pool,
			OnFuzzyToolMatch: func(received, resolved string) { fuzzyReceived, fuzzyResolved = received, resolved }})
		a.SetTools([]ToolDef{{
			Name: "decide_worker", Schema: map[string]any{"type": "object"},
			Handler: func(_ context.Context, _ json.RawMessage) ToolResult { handlerCalls++; return ToolResult{Text: "ok"} },
		}})
		a.Query("go")
		sum, err := a.Drain(t.Context())
		require.NoError(t, err)
		assert.Equal(t, 1, handlerCalls)
		require.Len(t, sum.ToolCalls, 1)
		assert.False(t, sum.ToolCalls[0].IsError)
		assert.Equal(t, "mcp_sectool_decide_worker", fuzzyReceived)
		assert.Equal(t, "decide_worker", fuzzyResolved)
	})

	t.Run("unknown_tool_keeps_outcome", func(t *testing.T) {
		// today's wording, callbacks, record and arg-derived flow ids survive
		// through the planned answer, none of which the kernel's synthetic
		// result reaches
		pool, _ := scriptedPool(1, turnCalls(evCall("c1", "totally_unrelated", `{"flow_id":"abc12345"}`)), turnText("done"))
		var fuzzyFired bool
		var seq []string
		var mu sync.Mutex
		a := NewOpenAIAgent(OpenAIAgentConfig{Model: "m", Pool: pool,
			OnFuzzyToolMatch: func(_, _ string) { fuzzyFired = true },
			OnToolStart:      func(name string, _ json.RawMessage) { mu.Lock(); seq = append(seq, "start:"+name); mu.Unlock() },
			OnToolEnd: func(name string, _ json.RawMessage, _ time.Duration, isErr, timedOut bool, errText string) {
				mu.Lock()
				defer mu.Unlock()
				assert.True(t, isErr)
				assert.False(t, timedOut)
				assert.Contains(t, errText, "unknown tool")
				seq = append(seq, "end:"+name)
			},
			FlowIDExtractor: func(sources ...any) []string {
				// the real extractor reads decoded argument maps and text alike
				var out []string
				for _, s := range sources {
					switch v := s.(type) {
					case map[string]any:
						if str, ok := v["flow_id"].(string); ok && str == "abc12345" {
							out = append(out, str)
						}
					case string:
						if strings.Contains(v, "abc12345") {
							out = append(out, "abc12345")
						}
					}
				}
				return out
			},
		})
		a.SetTools([]ToolDef{{
			Name: "echo", Schema: map[string]any{"type": "object"},
			Handler: func(_ context.Context, _ json.RawMessage) ToolResult { return ToolResult{Text: "ok"} },
		}})
		a.Query("go")
		sum, err := a.Drain(t.Context())
		require.NoError(t, err)
		require.Len(t, sum.ToolCalls, 1)
		rec := sum.ToolCalls[0]
		assert.Equal(t, "totally_unrelated", rec.Name)
		assert.True(t, rec.IsError)
		assert.Equal(t, `ERROR: unknown tool "totally_unrelated"`, rec.ResultSummary)
		assert.JSONEq(t, `{"flow_id":"abc12345"}`, rec.InputSummary)
		assert.JSONEq(t, `{"flow_id":"abc12345"}`, string(rec.RawInput))
		assert.False(t, fuzzyFired)
		assert.Equal(t, []string{"start:totally_unrelated", "end:totally_unrelated"}, seq)
		assert.Contains(t, sum.FlowIDs, "abc12345")
		stored := toolResults(a.Snapshot())
		require.Len(t, stored, 1)
		assert.Equal(t, `ERROR: unknown tool "totally_unrelated"`, stored[0].Content)
		assert.True(t, stored[0].IsError)
		assert.False(t, stored[0].IsRepairError)
	})
}

func TestDrain_MalformedArgs(t *testing.T) {
	t.Parallel()

	t.Run("repair_failure_never_reaches_handler", func(t *testing.T) {
		bad := []llm.ToolCallBlock{
			evCall("a", "echo", "not json"),
			evCall("b", "echo", "still not"),
			evCall("c", "echo", "nope"),
		}
		pool, p := scriptedPool(1, turnCalls(bad...), turnText("giving up"))
		var malformed int32
		var handlerCalls int32
		a := NewOpenAIAgent(OpenAIAgentConfig{Model: "m", Pool: pool,
			OnMalformedCall: func(_ string, _ error) { atomic.AddInt32(&malformed, 1) },
			OnToolStart:     func(string, json.RawMessage) { atomic.AddInt32(&handlerCalls, 1) },
		})
		a.SetTools([]ToolDef{{
			Name:   "echo",
			Schema: map[string]any{"type": "object", "properties": map[string]any{"x": map[string]any{"type": "number"}}},
			Handler: func(_ context.Context, _ json.RawMessage) ToolResult {
				return ToolResult{Text: "should not run"}
			},
		}})
		a.Query("trigger")
		sum, err := a.Drain(t.Context())
		require.NoError(t, err)
		assert.Equal(t, int32(3), malformed)
		assert.Zero(t, atomic.LoadInt32(&handlerCalls))

		require.Len(t, sum.ToolCalls, 3)
		for i, rec := range sum.ToolCalls {
			assert.True(t, rec.IsError)
			assert.Contains(t, rec.ResultSummary, "ERROR: your arguments did not parse")
			assert.Empty(t, rec.RawInput, "a repair failure records no repaired input")
			assert.Equal(t, string(bad[i].Input), rec.InputSummary)
		}

		stored := toolResults(a.Snapshot())
		require.Len(t, stored, 3)
		for _, m := range stored {
			assert.True(t, m.IsRepairError)
			assert.True(t, m.IsErrorResult())
			assert.Contains(t, m.Content, `"properties"`)
		}
		// the next request carries the schema-bearing text beside the calls
		reqs := p.Requests()
		results := resultBlocks(reqs[1])
		require.Len(t, results, 3)
		for i, tr := range results {
			assert.Equal(t, bad[i].ID, tr.CallID)
			assert.Contains(t, tr.Content[0].(llm.TextBlock).Text, "ERROR: your arguments did not parse")
			assert.True(t, tr.IsError)
		}
		assert.Contains(t, results[0].Content[0].(llm.TextBlock).Text, `"properties"`)
	})
}

func TestDrain_Retry(t *testing.T) {
	t.Parallel()

	// the drain's one retry ladder lives on the kernel, shaped like the
	// transport's; a.sleep records waits so no rung is slept in wall-clock time
	newAgent := func(p llm.Provider) *OpenAIAgent {
		a := NewOpenAIAgent(OpenAIAgentConfig{Model: "m", Pool: NewClientPool(&loopClient{p, loopModel()}, 1)})
		a.sleep = func(context.Context, time.Duration) error { return nil }
		return a
	}

	t.Run("transient_errors_retried", func(t *testing.T) {
		// only an after-first-byte failure reaches the loop's ladder, and every
		// recoverable attempt re-requests without rebuilding
		p := &streamProvider{turns: []streamTurn{
			{err: llm.ErrStreamTruncated},
			{stream: &llm.SliceStream{Events: evText("cut"), Error: llm.ErrStreamTruncated}},
			{stream: &llm.SliceStream{Events: turnText("ok").Events}},
		}}
		a := newAgent(p)
		a.Query("go")
		sum, err := a.Drain(t.Context())
		require.NoError(t, err)
		assert.Empty(t, sum.EscalationReason)
		assert.Equal(t, "ok", sum.AssistantText)
		assert.Equal(t, int32(3), p.next.Load())
	})

	// the drain ladder shortened with no per-exchange cap to back it: three waits
	// run before the failure surfaces, four attempts in all
	t.Run("exhausted_returns_error", func(t *testing.T) {
		p := &streamProvider{turns: failingTurns(drainStallRetries+1, llm.ErrStreamTruncated)}
		a := newAgent(p)
		a.Query("go")
		sum, err := a.Drain(t.Context())
		require.ErrorIs(t, err, llm.ErrStreamTruncated)
		assert.Equal(t, escalationError, sum.EscalationReason)
		assert.Equal(t, int32(drainStallRetries+1), p.next.Load())
	})

	t.Run("model_error_not_retried", func(t *testing.T) {
		// 4xx non-overflow propagates on first attempt; retrying won't fix a bad request
		apiErr := &llm.APIError{Status: 400, Message: "bad request"}
		p := &streamProvider{turns: []streamTurn{{err: apiErr}, {stream: &llm.SliceStream{Events: turnText("ok").Events}}}}
		a := newAgent(p)
		a.Query("go")
		_, err := a.Drain(t.Context())
		require.ErrorIs(t, err, apiErr)
		assert.Equal(t, int32(1), p.next.Load())
	})

	t.Run("spent_rate_limit_propagates", func(t *testing.T) {
		// a 429 the transport already spent its ladder on carries Retryable
		// false, so the loop adds no wait of its own
		apiErr := &llm.APIError{Status: 429, Message: "rate limited", RetryAfter: 100 * time.Millisecond}
		p := &streamProvider{turns: []streamTurn{{err: apiErr}, {stream: &llm.SliceStream{Events: turnText("ok").Events}}}}
		a := newAgent(p)
		a.Query("go")
		_, err := a.Drain(t.Context())
		require.ErrorIs(t, err, apiErr)
		assert.Equal(t, int32(1), p.next.Load())
	})

	t.Run("retryable_rate_limit_waits", func(t *testing.T) {
		// the wire marks a 429 retryable whatever the transport spent, so the
		// kernel honours it once more before giving up; the wait records through
		// the seam instead of sleeping the rung
		apiErr := &llm.APIError{Status: 429, Message: "rate limited", Retryable: true}
		p := &streamProvider{turns: []streamTurn{{err: apiErr}, {stream: &llm.SliceStream{Events: turnText("ok").Events}}}}
		a := newAgent(p)
		a.Query("go")
		sum, err := a.Drain(t.Context())
		require.NoError(t, err)
		assert.Equal(t, "ok", sum.AssistantText)
		assert.Equal(t, int32(2), p.next.Load())
	})

	t.Run("retried_usage_reaches_summary", func(t *testing.T) {
		// the retried-away attempts bill through RetryUsage into the same total the
		// per-request callbacks feed; TokensIn stays the last step's prompt count.
		// Model is test-unique: a successful append feeds the shared calibration
		// EMA, and this bucket must not skew other tests' estimates
		p := &streamProvider{turns: []streamTurn{
			truncatedUsageTurn(llm.Usage{Input: 7, Output: 2}),
			truncatedUsageTurn(llm.Usage{Input: 8, Output: 3}),
			billedTextTurn("ok", llm.Usage{Input: 9, Output: 4}),
		}}
		a := NewOpenAIAgent(OpenAIAgentConfig{Model: t.Name(), Pool: NewClientPool(&loopClient{p, loopModel()}, 1)})
		a.sleep = func(context.Context, time.Duration) error { return nil }
		a.Query("go")
		sum, err := a.Drain(t.Context())
		require.NoError(t, err)
		assert.Equal(t, "ok", sum.AssistantText)
		assert.Equal(t, 9, sum.TokensOut) // 2 + 3 retried away, 4 for the step
		assert.Equal(t, 9, sum.TokensIn)
	})

	t.Run("failed_usage_reaches_summary", func(t *testing.T) {
		// a step that fails before appending fires no OnStepEnd; its billed spend
		// reaches the total through TurnSummary.Unlanded instead
		p := &streamProvider{turns: []streamTurn{
			{stream: &llm.SliceStream{
				Events: append(evText("partial"), llm.Event{Type: llm.EventUsage, Usage: llm.Usage{Input: 7, Output: 2}}),
				Error:  llm.ErrStopError,
			}},
		}}
		a := newAgent(p)
		a.Query("go")
		sum, err := a.Drain(t.Context())
		require.ErrorIs(t, err, llm.ErrStopError)
		assert.Equal(t, escalationError, sum.EscalationReason)
		assert.Empty(t, sum.ToolCalls) // no OnStepEnd fired
		assert.Equal(t, 2, sum.TokensOut)
	})
}

func TestDrain_Overflow(t *testing.T) {
	t.Parallel()

	t.Run("recovery_shrinks_truncates_retries_once", func(t *testing.T) {
		// Recovery must force-hard-truncate and retry without consuming a retry attempt
		p := &streamProvider{turns: []streamTurn{
			{err: llmOverflowErr(400, "Context size has been exceeded.")},
			{stream: &llm.SliceStream{Events: turnText("ok after truncate").Events}},
		}}
		var overflows, truncates int32
		a := NewOpenAIAgent(OpenAIAgentConfig{
			Model: "m", Pool: NewClientPool(&loopClient{p, loopModel()}, 1),
			MaxContext:        64_000, // above the seeded history so the ceiling can shrink below it
			OnContextOverflow: func() { atomic.AddInt32(&overflows, 1) },
			OnHardTruncate:    func(CompactionReport) { atomic.AddInt32(&truncates, 1) },
		})
		// 12 messages x ~3000 tokens clears the half-ceiling watermark (32_000)
		big := strings.Repeat("y", 12_000)
		for range 6 {
			a.history.Append(Message{
				Role:      RoleAssistant,
				Content:   big,
				ToolCalls: []ToolCall{{ID: "t", Function: ToolFunction{Name: "t", Arguments: "{}"}}},
			})
			a.history.Append(Message{
				Role: RoleTool, ToolCallID: "t", ToolName: "t",
				Content: big, Summary120: "summary",
			})
		}
		beforeTokens := a.history.EstimateTokens()

		a.Query("go")
		sum, err := a.Drain(t.Context())
		require.NoError(t, err)
		assert.Empty(t, sum.EscalationReason)
		assert.Equal(t, int32(2), p.next.Load())
		assert.Less(t, a.history.EstimateTokens(), beforeTokens)
		// Effective-max shrinks so the next turn compacts before re-hitting the same rejection
		assert.Less(t, a.history.EffectiveMaxContext(), a.history.MaxContext())
		assert.Equal(t, int32(1), atomic.LoadInt32(&overflows))
		assert.Equal(t, int32(1), atomic.LoadInt32(&truncates))
	})

	t.Run("abandoned_usage_in_retry", func(t *testing.T) {
		// an attempt abandoned for overflow joins TurnSummary.RetryUsage, which
		// foldRunUsage folds into the total: the spend is kept, and the per-step
		// lines carry only the attempt that landed
		p := &streamProvider{turns: []streamTurn{
			{stream: &llm.SliceStream{
				Events: append(evText("partial"),
					llm.Event{Type: llm.EventUsage, Usage: llm.Usage{Input: 30, Output: 7}}),
				Error: llmOverflowErr(400, "Context size has been exceeded."),
			}},
			{stream: &llm.SliceStream{
				Events: withUsage(turnText("ok"), llm.Usage{Input: 40, Output: 5}).Events,
			}},
		}}
		a := NewOpenAIAgent(OpenAIAgentConfig{
			Model: t.Name(), Pool: NewClientPool(&loopClient{p, loopModel()}, 1),
			MaxContext: 64_000, // above the seeded history so the ceiling can shrink below it
		})
		// 12 messages x ~3000 tokens clear the half-ceiling watermark (32_000)
		big := strings.Repeat("y", 12_000)
		for range 6 {
			a.history.Append(Message{
				Role: RoleAssistant, Content: big,
				ToolCalls: []ToolCall{{ID: "t", Function: ToolFunction{Name: "t", Arguments: "{}"}}},
			})
			a.history.Append(Message{
				Role: RoleTool, ToolCallID: "t", ToolName: "t",
				Content: big, Summary120: "summary",
			})
		}
		a.Query("go")
		sum, err := a.Drain(t.Context())
		require.NoError(t, err)
		assert.Equal(t, int32(2), p.next.Load())
		assert.Equal(t, 40, sum.TokensIn)  // the abandoned attempt's prompt never lands
		assert.Equal(t, 12, sum.TokensOut) // 7 abandoned plus 5 for the landed attempt
	})

	t.Run("repeated_rejection_capped", func(t *testing.T) {
		// rejection -> force-truncate -> one retry -> propagate (must not loop)
		p := &streamProvider{turns: []streamTurn{
			{err: llmOverflowErr(400, "Context size has been exceeded.")},
			{err: llmOverflowErr(400, "Context size has been exceeded.")},
			{err: llmOverflowErr(400, "Context size has been exceeded.")},
			{err: llmOverflowErr(400, "Context size has been exceeded.")},
		}}
		a := NewOpenAIAgent(OpenAIAgentConfig{
			Model: "m", Pool: NewClientPool(&loopClient{p, loopModel()}, 1), MaxContext: 4096,
		})
		// seed just enough history that ForceHardTruncate can drop something
		big := strings.Repeat("z", 1_500)
		for range 4 {
			a.history.Append(Message{
				Role:      RoleAssistant,
				Content:   big,
				ToolCalls: []ToolCall{{ID: "t", Function: ToolFunction{Name: "t", Arguments: "{}"}}},
			})
			a.history.Append(Message{
				Role: RoleTool, ToolCallID: "t", ToolName: "t",
				Content: big, Summary120: "summary",
			})
		}
		a.Query("go")
		sum, err := a.Drain(t.Context())
		require.Error(t, err)
		assert.Equal(t, escalationError, sum.EscalationReason)
		assert.LessOrEqual(t, p.next.Load(), int32(2))
	})

	t.Run("overflow_below_watermark", func(t *testing.T) {
		// a misclassified overflow with a small history must propagate without
		// shrinking the ceiling or truncating history
		p := &streamProvider{turns: []streamTurn{{err: llmOverflowErr(400, "Context size has been exceeded.")}}}
		a := NewOpenAIAgent(OpenAIAgentConfig{
			Model: "m", Pool: NewClientPool(&loopClient{p, loopModel()}, 1), MaxContext: 64_000,
		})
		a.history.Append(Message{Role: RoleUser, Content: "tiny"})
		a.history.Append(Message{Role: RoleAssistant, Content: "reply"})
		a.Query("go")
		_, err := a.Drain(t.Context())
		require.Error(t, err)
		assert.Equal(t, int32(1), p.next.Load())
		assert.Equal(t, 64_000, a.history.EffectiveMaxContext())
		assert.Equal(t, 3, a.history.Len())
	})
}

func TestDrain_ParallelTools(t *testing.T) {
	t.Parallel()

	t.Run("preserve_order", func(t *testing.T) {
		const n = 5
		calls := make([]llm.ToolCallBlock, n)
		for i := range calls {
			calls[i] = evCall(fmt.Sprintf("c%d", i), "probe", fmt.Sprintf(`{"n":%d}`, i))
		}
		pool, p := scriptedPool(1, turnCalls(calls...), turnText("done"))
		// gates[i] releases handler i (closed in reverse); started[i] fires when handler i begins
		gates := make([]chan struct{}, n)
		started := make([]chan struct{}, n)
		for i := range gates {
			gates[i] = make(chan struct{})
			started[i] = make(chan struct{})
		}
		a := NewOpenAIAgent(OpenAIAgentConfig{Model: "m", Pool: pool, MaxParallelTools: n})
		a.SetTools([]ToolDef{{
			Name:   "probe",
			Schema: map[string]any{"type": "object"},
			Handler: func(_ context.Context, args json.RawMessage) ToolResult {
				var probe struct {
					N int `json:"n"`
				}
				_ = json.Unmarshal(args, &probe)
				close(started[probe.N])
				<-gates[probe.N]
				return ToolResult{Text: fmt.Sprintf("n=%d", probe.N)}
			},
		}})
		a.Query("go")
		type outcome struct {
			sum TurnSummary
			err error
		}
		done := make(chan outcome, 1)
		go func() {
			sum, err := a.Drain(t.Context())
			done <- outcome{sum, err}
		}()
		for i := range started {
			<-started[i]
		}
		for i := n - 1; i >= 0; i-- {
			close(gates[i])
		}
		result := <-done
		require.NoError(t, result.err)
		require.Len(t, result.sum.ToolCalls, n)
		for i, rec := range result.sum.ToolCalls {
			assert.Contains(t, rec.ResultSummary, fmt.Sprintf("n=%d", i))
		}
		reqs := p.Requests()
		order := make([]string, 0, n)
		for _, tr := range resultBlocks(reqs[1]) {
			order = append(order, tr.CallID)
		}
		assert.Equal(t, []string{"c0", "c1", "c2", "c3", "c4"}, order)
		storedOrder := make([]string, 0, n)
		for _, m := range toolResults(a.Snapshot()) {
			storedOrder = append(storedOrder, m.ToolCallID)
		}
		assert.Equal(t, []string{"c0", "c1", "c2", "c3", "c4"}, storedOrder)
	})
}

func TestDrain_PerToolTimeout(t *testing.T) {
	t.Parallel()

	t.Run("times_out_handler", func(t *testing.T) {
		pool, _ := scriptedPool(1, turnCalls(evCall("c1", "slow", `{}`)), turnText("done"))
		var ended int32
		var endTimedOut, endIsErr bool
		a := NewOpenAIAgent(OpenAIAgentConfig{
			Model: "m", Pool: pool, PerToolTimeout: 20 * time.Millisecond,
			OnToolEnd: func(_ string, _ json.RawMessage, _ time.Duration, isErr, timedOut bool, _ string) {
				atomic.AddInt32(&ended, 1)
				endTimedOut = timedOut
				endIsErr = isErr
			},
		})
		a.SetTools([]ToolDef{{
			Name:   "slow",
			Schema: map[string]any{"type": "object"},
			Handler: func(ctx context.Context, _ json.RawMessage) ToolResult {
				<-ctx.Done() // honour ctx so the timeout fires deterministically
				return ToolResult{Text: "unused"}
			},
		}})
		a.Query("go")
		sum, err := a.Drain(t.Context())
		require.NoError(t, err)
		require.Len(t, sum.ToolCalls, 1)
		assert.True(t, sum.ToolCalls[0].IsError)
		assert.Equal(t, fmt.Sprintf("ERROR: tool %q timed out after 20ms", "slow"), sum.ToolCalls[0].ResultSummary)
		assert.Equal(t, int32(1), atomic.LoadInt32(&ended))
		assert.True(t, endTimedOut)
		assert.True(t, endIsErr)
	})
}

func TestDrain_ToolCallbacks(t *testing.T) {
	t.Parallel()

	t.Run("start_end_sequencing", func(t *testing.T) {
		pool, _ := scriptedPool(1, turnCalls(evCall("c1", "echo", `{}`)), turnText("done"))
		var seq []string
		var mu sync.Mutex
		a := NewOpenAIAgent(OpenAIAgentConfig{Model: "m", Pool: pool,
			OnToolStart: func(name string, _ json.RawMessage) { mu.Lock(); seq = append(seq, "start:"+name); mu.Unlock() },
			OnToolEnd: func(name string, _ json.RawMessage, _ time.Duration, _, _ bool, _ string) {
				mu.Lock()
				seq = append(seq, "end:"+name)
				mu.Unlock()
			},
		})
		a.SetTools([]ToolDef{{
			Name: "echo", Schema: map[string]any{"type": "object"},
			Handler: func(_ context.Context, _ json.RawMessage) ToolResult { return ToolResult{Text: "ok"} },
		}})
		a.Query("go")
		_, err := a.Drain(t.Context())
		require.NoError(t, err)
		assert.Equal(t, []string{"start:echo", "end:echo"}, seq)
	})

	t.Run("end_err_text_populated", func(t *testing.T) {
		pool, _ := scriptedPool(1, turnCalls(evCall("c1", "ok", `{}`), evCall("c2", "reject", `{}`)), turnText("done"))
		var mu sync.Mutex
		seen := map[string]string{}
		a := NewOpenAIAgent(OpenAIAgentConfig{Model: "m", Pool: pool,
			OnToolEnd: func(name string, _ json.RawMessage, _ time.Duration, isErr, _ bool, errText string) {
				mu.Lock()
				defer mu.Unlock()
				if isErr {
					seen[name] = errText
				} else {
					seen[name] = "<clean>"
				}
			},
		})
		a.SetTools([]ToolDef{
			{Name: "ok", Schema: map[string]any{"type": "object"},
				Handler: func(_ context.Context, _ json.RawMessage) ToolResult { return ToolResult{Text: "success body"} }},
			{Name: "reject", Schema: map[string]any{"type": "object"},
				Handler: func(_ context.Context, _ json.RawMessage) ToolResult {
					return ToolResult{Text: "Rejected: boom because of a reason", IsError: true}
				}},
		})
		a.Query("go")
		_, err := a.Drain(t.Context())
		require.NoError(t, err)
		mu.Lock()
		defer mu.Unlock()
		assert.Equal(t, "<clean>", seen["ok"])
		assert.Contains(t, seen["reject"], "Rejected: boom because of a reason")
	})
}

func TestDrain_RequestCallbacks(t *testing.T) {
	t.Parallel()

	t.Run("emit_tokens_and_usage", func(t *testing.T) {
		pool, _ := scriptedPool(1, withUsage(turnText("ok"), llm.Usage{Input: 12, Output: 3}))
		var starts, ends int32
		var lastAttempt int
		var lastIn, lastOut int
		var lastErr error
		a := NewOpenAIAgent(OpenAIAgentConfig{Model: "m", Pool: pool,
			OnRequestStart: func(attempt int) { atomic.AddInt32(&starts, 1); lastAttempt = attempt },
			OnRequestEnd: func(attempt int, _ time.Duration, in, out int, stop string, err error) {
				atomic.AddInt32(&ends, 1)
				lastAttempt, lastIn, lastOut, lastErr = attempt, in, out, err
				assert.Equal(t, "stop", stop)
			},
		})
		a.Query("go")
		sum, err := a.Drain(t.Context())
		require.NoError(t, err)
		assert.Equal(t, int32(1), atomic.LoadInt32(&starts))
		assert.Equal(t, int32(1), atomic.LoadInt32(&ends))
		assert.Equal(t, 0, lastAttempt)
		assert.Equal(t, 12, lastIn)
		assert.Equal(t, 3, lastOut)
		require.NoError(t, lastErr)
		assert.Equal(t, 12, sum.TokensIn)
		assert.Equal(t, 3, sum.TokensOut)
	})

	t.Run("fire_per_retry", func(t *testing.T) {
		p := &streamProvider{turns: []streamTurn{
			{err: llm.ErrStreamTruncated},
			{stream: &llm.SliceStream{Events: turnText("ok").Events}},
		}}
		var starts, ends int32
		var attempts []int
		a := NewOpenAIAgent(OpenAIAgentConfig{
			Model: "m", Pool: NewClientPool(&loopClient{p, loopModel()}, 1),
			OnRequestStart: func(attempt int) { atomic.AddInt32(&starts, 1); attempts = append(attempts, attempt) },
			OnRequestEnd:   func(int, time.Duration, int, int, string, error) { atomic.AddInt32(&ends, 1) },
		})
		a.sleep = func(context.Context, time.Duration) error { return nil }
		a.Query("go")
		_, err := a.Drain(t.Context())
		require.NoError(t, err)
		assert.Equal(t, int32(2), atomic.LoadInt32(&starts))
		assert.Equal(t, int32(2), atomic.LoadInt32(&ends))
		assert.Equal(t, []int{0, 1}, attempts)
	})

	t.Run("failed_call_reports_usage", func(t *testing.T) {
		// a stream that bills and then truncates: the retried attempt's end
		// carries what the server already charged
		p := &streamProvider{turns: []streamTurn{
			truncatedUsageTurn(llm.Usage{Input: 7, Output: 2}),
			{stream: &llm.SliceStream{Events: turnText("ok").Events}},
		}}
		var first bool
		var in, out int
		var callErr error
		a := NewOpenAIAgent(OpenAIAgentConfig{
			Model: "m", Pool: NewClientPool(&loopClient{p, loopModel()}, 1),
			OnRequestEnd: func(_ int, _ time.Duration, tokensIn, tokensOut int, _ string, err error) {
				if first {
					return
				}
				first, in, out, callErr = true, tokensIn, tokensOut, err
			},
		})
		a.sleep = func(context.Context, time.Duration) error { return nil }
		a.Query("go")
		_, err := a.Drain(t.Context())
		require.NoError(t, err)
		assert.Equal(t, 7, in)
		assert.Equal(t, 2, out)
		assert.ErrorIs(t, callErr, llm.ErrStreamTruncated)
	})

	t.Run("cancelled_send_reports_ctx_error", func(t *testing.T) {
		p := newGatedProvider(gateTurn{})
		var ends int32
		var callErr error
		a := NewOpenAIAgent(OpenAIAgentConfig{
			Model: "m", Pool: NewClientPool(&loopClient{p, loopModel()}, 1),
			OnRequestEnd: func(_ int, _ time.Duration, _, _ int, _ string, err error) {
				atomic.AddInt32(&ends, 1)
				callErr = err
			},
		})
		a.Query("go")
		errCh := make(chan error, 1)
		go func() { _, err := a.Drain(t.Context()); errCh <- err }()
		<-p.started
		a.Interrupt()
		require.ErrorIs(t, <-errCh, ErrDrainInterrupted)
		assert.Equal(t, int32(1), atomic.LoadInt32(&ends))
		assert.ErrorIs(t, callErr, context.Canceled)
	})
	t.Run("contract_violation_reports_error", func(t *testing.T) {
		// a reply stopping on error with none carried is the kernel's verdict,
		// not a clean request: OnRequestEnd receives llm.ErrStopError
		p := &streamProvider{turns: []streamTurn{{stream: &llm.SliceStream{
			Events: []llm.Event{{Type: llm.EventDone, StopReason: llm.StopError}},
		}}}}
		var ends int32
		var callErr error
		a := NewOpenAIAgent(OpenAIAgentConfig{
			Model: "m", Pool: NewClientPool(&loopClient{p, loopModel()}, 1),
			OnRequestEnd: func(_ int, _ time.Duration, _, _ int, _ string, err error) {
				atomic.AddInt32(&ends, 1)
				callErr = err
			},
		})
		a.Query("go")
		sum, err := a.Drain(t.Context())
		require.ErrorIs(t, err, llm.ErrStopError)
		assert.Equal(t, escalationError, sum.EscalationReason)
		assert.Equal(t, int32(1), atomic.LoadInt32(&ends))
		assert.ErrorIs(t, callErr, llm.ErrStopError)
	})
}

func TestDrain_TokensInKeptOnNoUsage(t *testing.T) {
	t.Parallel()

	// a provider that reports usage on some steps and not others keeps the last
	// real prompt count; a usage-less step must not zero it. Model is test-unique:
	// a successful append feeds the shared calibration EMA, and this bucket must
	// not skew other tests' estimates.
	p := &streamProvider{turns: []streamTurn{
		{stream: &llm.SliceStream{Events: withUsage(turnCalls(evCall("c1", "echo", `{}`)),
			llm.Usage{Input: 100, Output: 5}).Events}},
		{stream: &llm.SliceStream{Events: turnText("done").Events}}, // reports no usage
	}}
	a := NewOpenAIAgent(OpenAIAgentConfig{Model: t.Name(), Pool: NewClientPool(&loopClient{p, loopModel()}, 1)})
	a.SetTools([]ToolDef{{
		Name: "echo", Schema: map[string]any{"type": "object"},
		Handler: func(_ context.Context, _ json.RawMessage) ToolResult { return ToolResult{Text: "ok"} },
	}})
	a.Query("go")
	sum, err := a.Drain(t.Context())
	require.NoError(t, err)
	assert.Equal(t, 100, sum.TokensIn)
	assert.Equal(t, 5, sum.TokensOut) // the usage-less step adds nothing
}

// tailModel is loopModel with the user-tail quirk, so Prepare appends a
// synthetic user turn after a history ending on tool results.
func tailModel() llm.Model {
	m := loopModel()
	m.Caps.RequiresUserTail = true
	return m
}

// estimateProvider bills every request at its own prepared estimate, the whole
// prompt a real provider prices: fixed part plus messages.
type estimateProvider struct {
	reqs []llm.Request
}

func (p *estimateProvider) Name() string { return "estimate" }

func (p *estimateProvider) Stream(_ context.Context, req llm.Request) (llm.Stream, error) {
	p.reqs = append(p.reqs, req)
	events := append(evText("ok"),
		llm.Event{Type: llm.EventUsage, Usage: llm.Usage{Input: tokens.EstimatePrepared(req), Output: 1}},
		llm.Event{Type: llm.EventDone, StopReason: llm.StopEndTurn})
	return &llm.SliceStream{Events: events}, nil
}

func TestDrain_PreparedRequestCalibration(t *testing.T) {
	t.Parallel()

	// A history that triggers a Prepare injection calibrates on the message-only
	// basis: the provider bills the whole prepared prompt, the drain strips the
	// fixed part off the report, so the factor the drain learns is 1.0. A raw
	// history rebuild would sit below the bill, since the injected user tail and
	// the tool schema are context the provider priced.
	model := t.Name() // test-unique: the drain feeds the shared calibration EMA
	p := &estimateProvider{}
	a := NewOpenAIAgent(OpenAIAgentConfig{Model: model, Pool: NewClientPool(&loopClient{p, tailModel()}, 1)})
	a.SetTools([]ToolDef{
		{Name: "echo", Schema: map[string]any{"type": "object"},
			Handler: func(context.Context, json.RawMessage) ToolResult { return ToolResult{Text: "ok"} }},
	})
	// ends on tool results, so Prepare injects the user tail the caps require
	a.history.Append(Message{Role: RoleUser, Content: "go"})
	a.history.Append(Message{Role: RoleAssistant, ToolCalls: []ToolCall{
		{ID: "c1", Function: ToolFunction{Name: "echo", Arguments: "{}"}},
	}})
	a.history.Append(Message{Role: RoleTool, ToolCallID: "c1", ToolName: "echo", Content: "ok", Summary120: "ok"})
	wire := a.history.WireView(a.history.Snapshot())
	require.Len(t, wire, 3)

	sum, err := a.Drain(t.Context())
	require.NoError(t, err)
	assert.Equal(t, "ok", sum.AssistantText)

	require.Len(t, p.reqs, 1)
	prepared := p.reqs[0]
	bill := tokens.EstimatePrepared(prepared)
	require.Positive(t, bill)
	// the tail rode only on the prepared request, never into stored history
	assert.Len(t, prepared.Messages, len(wire)+1)
	var raw int
	for _, m := range wire {
		raw += rawMessageTokens(m)
	}
	assert.Less(t, raw, bill) // the tool schema and the tail ride the bill alone
	// the learned factor pairs the message prediction with the stripped report
	assert.InDelta(t, 1.0, Calibration(model), 0.001)
}

// completionsSSE and the server fixture it feeds live in sdkclient_test.go.
func TestDrain_ThinkReplayWire(t *testing.T) {
	t.Parallel()

	// end to end through the SDK: KeepThinkTurns keeps the newest inline span
	// on the wire and strips the older one, the round trip RequiresThinkingAsText
	// restored
	var body []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ = io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = w.Write([]byte(completionsSSE))
	}))
	t.Cleanup(srv.Close)

	client, err := NewChatClient(srv.URL, "key", "test-model", time.Minute, 0, false, nil)
	require.NoError(t, err)
	a := NewOpenAIAgent(OpenAIAgentConfig{
		Model: "test-model", Pool: NewClientPool(client, 1), KeepThinkTurns: 1,
	})
	a.history.Append(Message{Role: RoleUser, Content: "one"})
	a.history.Append(Message{Role: RoleAssistant, Content: "<think>plan A</think>result A"})
	a.history.Append(Message{Role: RoleUser, Content: "two"})
	a.history.Append(Message{Role: RoleAssistant, Content: "<think>plan B</think>result B"})
	a.history.Append(Message{Role: RoleUser, Content: "three"})

	_, err = a.Drain(t.Context())
	require.NoError(t, err)

	var wire struct {
		Messages []struct {
			Role    string `json:"role"`
			Content string `json:"content"`
		} `json:"messages"`
	}
	require.NoError(t, json.Unmarshal(body, &wire))
	var assistants []string
	for _, m := range wire.Messages {
		if m.Role == RoleAssistant {
			assistants = append(assistants, m.Content)
		}
	}
	require.Len(t, assistants, 2) // the two replayed turns on this request
	assert.NotContains(t, assistants[0], "<think>")
	assert.Contains(t, assistants[1], "<think>plan B</think>")
}

// thinkingTurn scripts a reply whose only content is a thinking block carried
// on field, the shape a reasoning_content delta takes.
func thinkingTurn(text, field string) llm.ScriptedTurn {
	block := llm.ThinkingBlock{Text: text, Field: field}
	return llm.ScriptedTurn{Events: append([]llm.Event{
		{Type: llm.EventThinkingStart, Index: 0},
		{Type: llm.EventThinkingDelta, Index: 0, Text: text},
		{Type: llm.EventThinkingEnd, Index: 0, Block: block},
	}, llm.Event{Type: llm.EventDone, StopReason: llm.StopEndTurn})}
}

func TestDrain_Reasoning(t *testing.T) {
	t.Parallel()

	t.Run("stores_raw_think_strips_old", func(t *testing.T) {
		pool, p := scriptedPool(1, turnText("<think>plan A</think>result A"),
			turnText("<think>plan B</think>result B"), turnText("done"))
		a := NewOpenAIAgent(OpenAIAgentConfig{Model: "m", Pool: pool, KeepThinkTurns: 1})
		a.Query("first")
		_, err := a.Drain(t.Context())
		require.NoError(t, err)
		a.Query("second")
		_, err = a.Drain(t.Context())
		require.NoError(t, err)
		a.Query("third")
		_, err = a.Drain(t.Context())
		require.NoError(t, err)

		snap := a.history.Snapshot()
		var assistants []Message
		for _, m := range snap {
			if m.Role == RoleAssistant {
				assistants = append(assistants, m)
			}
		}
		require.Len(t, assistants, 3)
		assert.Contains(t, assistants[0].Content, "<think>plan A</think>")
		assert.Contains(t, assistants[1].Content, "<think>plan B</think>")

		// the third request kept the newest span and stripped the older one
		var sent []string
		for _, m := range p.Requests()[2].Messages {
			if m.Role == llm.RoleAssistant {
				sent = append(sent, m.Text())
			}
		}
		require.GreaterOrEqual(t, len(sent), 2)
		for i := range len(sent) - 1 {
			assert.NotContains(t, sent[i], "<think>")
		}
		assert.Contains(t, sent[len(sent)-1], "<think>plan B</think>")
	})

	t.Run("stores_structured_reasoning", func(t *testing.T) {
		pool, _ := scriptedPool(1, thinkingTurn("I was thinking about X", "reasoning_content"))
		a := NewOpenAIAgent(OpenAIAgentConfig{Model: "m", Pool: pool, Reasoning: NewReasoningHandler()})
		a.Query("prompt")
		_, err := a.Drain(t.Context())
		require.NoError(t, err)

		snap := a.history.Snapshot()
		var asst Message
		for _, m := range snap {
			if m.Role == RoleAssistant {
				asst = m
			}
		}
		assert.Empty(t, asst.Content)
		assert.Equal(t, "I was thinking about X", asst.ReasoningContent)
	})

	t.Run("structured_not_replayed", func(t *testing.T) {
		// Replay blanks ReasoningContent; reasoning stays output-only, and an
		// assistant turn left with nothing to send drops from the wire
		pool, p := scriptedPool(1, thinkingTurn("prior turn reasoning", "reasoning_content"), turnText("final answer"))
		a := NewOpenAIAgent(OpenAIAgentConfig{Model: "m", Pool: pool, Reasoning: NewReasoningHandler()})
		a.Query("first")
		_, err := a.Drain(t.Context())
		require.NoError(t, err)
		a.Query("second")
		_, err = a.Drain(t.Context())
		require.NoError(t, err)

		// no thinking block reaches the wire, and the assistant turn Replay
		// emptied drops from it entirely
		for _, m := range p.Requests()[1].Messages {
			for _, b := range m.Content {
				_, isThinking := b.(llm.ThinkingBlock)
				assert.False(t, isThinking)
			}
			assert.NotEqual(t, llm.RoleAssistant, m.Role)
		}
		// History retains raw reasoning for summaries
		assert.True(t, slices.ContainsFunc(a.history.Snapshot(), func(m Message) bool {
			return m.Role == RoleAssistant && m.ReasoningContent == "prior turn reasoning"
		}))
	})
}

func TestDrain_FlowIDExtraction(t *testing.T) {
	t.Parallel()

	t.Run("extracts_from_text_args_and_results", func(t *testing.T) {
		pool, _ := scriptedPool(1,
			turnCalls(evCall("c1", "probe", `{"flow_id":"from-args"}`)),
			turnText("touched flow_id=from-text"))
		a := NewOpenAIAgent(OpenAIAgentConfig{Model: "m", Pool: pool,
			FlowIDExtractor: func(sources ...any) []string {
				// the real extractor reads decoded argument maps and text alike
				var out []string
				for _, s := range sources {
					switch v := s.(type) {
					case map[string]any:
						if id, ok := v["flow_id"].(string); ok {
							out = append(out, id)
						}
					case string:
						if _, id, found := strings.Cut(v, "flow_id="); found {
							out = append(out, id)
						}
					}
				}
				return out
			},
		})
		a.SetTools([]ToolDef{{
			Name: "probe", Schema: map[string]any{"type": "object"},
			Handler: func(_ context.Context, _ json.RawMessage) ToolResult {
				return ToolResult{Text: "flow_id=from-result"}
			},
		}})
		a.Query("go")
		sum, err := a.Drain(t.Context())
		require.NoError(t, err)
		assert.ElementsMatch(t, []string{"from-args", "from-result", "from-text"}, sum.FlowIDs)
	})
}

func TestDrain_Cancel(t *testing.T) {
	t.Parallel()

	t.Run("cancel_before_first_byte_stores_nothing", func(t *testing.T) {
		// the kernel appends whatever partial reply it assembled once the stream
		// opened; with no events that reply is blank, and a blank aborted assistant
		// is noise in history, summaries and estimates. No calls means nothing orphans.
		p := newGatedProvider(gateTurn{}) // no gate: blocks until closed
		a := NewOpenAIAgent(OpenAIAgentConfig{Model: "m", Pool: NewClientPool(&loopClient{p, loopModel()}, 1)})
		a.Query("go")
		errCh := make(chan error, 1)
		go func() { _, err := a.Drain(t.Context()); errCh <- err }()
		<-p.started // the stream opened, so the kernel will append the reply
		a.Interrupt()
		require.ErrorIs(t, <-errCh, ErrDrainInterrupted)

		snap := a.Snapshot()
		require.Len(t, snap, 1)
		assert.Equal(t, RoleUser, snap[0].Role)
	})

	t.Run("mid_stream_appends_partial_and_fills", func(t *testing.T) {
		// the stream delivered text and a call before the interrupt: the
		// partial reply persists and every call is answered
		call := evCall("c1", "echo", `{}`)
		events := append(evText("partial"),
			llm.Event{Type: llm.EventToolCallStart, Index: 1, ToolCallID: call.ID, ToolName: call.Name},
			llm.Event{Type: llm.EventToolCallDelta, Index: 1, Text: string(call.Input)},
			llm.Event{Type: llm.EventToolCallEnd, Index: 1, Block: call},
		)
		p := newGatedProvider(gateTurn{events: events}) // no gate: blocks until closed
		a := NewOpenAIAgent(OpenAIAgentConfig{Model: "m", Pool: NewClientPool(&loopClient{p, loopModel()}, 1)})
		a.SetTools([]ToolDef{{
			Name: "echo", Schema: map[string]any{"type": "object"},
			Handler: func(_ context.Context, _ json.RawMessage) ToolResult { return ToolResult{Text: "ran"} },
		}})
		a.Query("go")
		errCh := make(chan error, 1)
		go func() { _, err := a.Drain(t.Context()); errCh <- err }()
		<-p.started
		<-p.waiting // the drain consumed the text and the call before the interrupt
		a.Interrupt()
		require.ErrorIs(t, <-errCh, ErrDrainInterrupted)

		snap := a.history.Snapshot()
		require.Len(t, snap, 3)
		assert.Equal(t, "partial", snap[1].Content)
		require.Len(t, snap[1].ToolCalls, 1)
		assert.Equal(t, loop.InterruptedText, snap[2].Content)
		assert.Equal(t, "c1", snap[2].ToolCallID)
		assert.Equal(t, "echo", snap[2].ToolName)
		assert.True(t, snap[2].IsError)
	})

	t.Run("during_dispatch_returns_interrupted", func(t *testing.T) {
		pool, _ := scriptedPool(1, turnCalls(evCall("c1", "slow", `{}`)), turnText("never"))
		started := make(chan struct{})
		a := NewOpenAIAgent(OpenAIAgentConfig{Model: "m", Pool: pool})
		a.SetTools([]ToolDef{{
			Name: "slow", Schema: map[string]any{"type": "object"},
			Handler: func(ctx context.Context, _ json.RawMessage) ToolResult {
				close(started)
				<-ctx.Done()
				return ToolResult{Text: "aborted"}
			},
		}})
		a.Query("go")
		errCh := make(chan error, 1)
		go func() { _, err := a.Drain(t.Context()); errCh <- err }()
		<-started
		a.Interrupt()
		require.ErrorIs(t, <-errCh, ErrDrainInterrupted)
		// the transcript stays well formed: the call has a result of some kind
		stored := toolResults(a.Snapshot())
		require.Len(t, stored, 1)
		assert.Equal(t, "c1", stored[0].ToolCallID)
	})

	t.Run("outer_cancel_propagates", func(t *testing.T) {
		p := newGatedProvider(gateTurn{})
		a := NewOpenAIAgent(OpenAIAgentConfig{Model: "m", Pool: NewClientPool(&loopClient{p, loopModel()}, 1)})
		a.Query("go")
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		errCh := make(chan error, 1)
		go func() { _, err := a.Drain(ctx); errCh <- err }()
		<-p.started
		cancel()
		require.ErrorIs(t, <-errCh, context.Canceled)
	})

	t.Run("outer_deadline_propagates", func(t *testing.T) {
		// a deadline on the caller's context is not a turn timeout; it must
		// surface as an error instead of feeding the stall counters
		p := newGatedProvider(gateTurn{})
		a := NewOpenAIAgent(OpenAIAgentConfig{Model: "m", Pool: NewClientPool(&loopClient{p, loopModel()}, 1)})
		a.Query("hi")
		ctx, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
		defer cancel()
		sum, err := a.Drain(ctx)
		require.ErrorIs(t, err, context.DeadlineExceeded)
		assert.False(t, sum.TimedOut)
	})

	t.Run("replace_history_during_drain", func(t *testing.T) {
		p := newGatedProvider(gateTurn{})
		a := NewOpenAIAgent(OpenAIAgentConfig{Model: "m", Pool: NewClientPool(&loopClient{p, loopModel()}, 1)})
		a.Query("go")
		errCh := make(chan error, 1)
		go func() { _, err := a.Drain(t.Context()); errCh <- err }()
		<-p.started
		a.ReplaceHistory([]Message{{Role: RoleUser, Content: "restart"}})
		require.ErrorIs(t, <-errCh, ErrDrainInterrupted)
	})
}

func TestDrain_Concurrency(t *testing.T) {
	t.Parallel()

	t.Run("set_tools_during_drain", func(t *testing.T) {
		defs := []ToolDef{{
			Name: "echo", Schema: map[string]any{"type": "object"},
			Handler: func(_ context.Context, _ json.RawMessage) ToolResult { return ToolResult{Text: "ok"} },
		}}
		pool, _ := scriptedPool(1, turnCalls(evCall("c1", "echo", `{}`)), turnText("done"))
		a := NewOpenAIAgent(OpenAIAgentConfig{Model: "m", Pool: pool})
		a.SetTools(defs)
		a.Query("go")

		stop := make(chan struct{})
		go func() {
			for {
				select {
				case <-stop:
					return
				default:
					a.SetTools(defs)
				}
			}
		}()
		sum, err := a.Drain(t.Context())
		close(stop)
		require.NoError(t, err)
		require.Len(t, sum.ToolCalls, 1)
		assert.False(t, sum.ToolCalls[0].IsError)
	})

	t.Run("stale_drain_keeps_new_handle", func(t *testing.T) {
		gates := []chan struct{}{make(chan struct{}), make(chan struct{})}
		p := newGatedProvider(gateTurn{gate: gates[0]}, gateTurn{gate: gates[1]})
		pool := NewClientPool(&loopClient{p, loopModel()}, 2)
		a := NewOpenAIAgent(OpenAIAgentConfig{Model: "m", Pool: pool})
		a.Query("go")

		first := make(chan struct{})
		go func() {
			defer close(first)
			_, _ = a.Drain(t.Context())
		}()
		<-p.started

		// Second Drain registers while the first is still winding down;
		// the first's cleanup must not drop the second's cancel handle.
		second := make(chan struct{})
		go func() {
			defer close(second)
			_, _ = a.Drain(t.Context())
		}()
		<-p.started

		// Release only the first Drain so its cleanup runs before Interrupt.
		close(gates[0])
		<-first
		a.Interrupt()

		select {
		case <-second:
		case <-time.After(2 * time.Second):
			t.Fatal("Interrupt did not cancel the newer Drain")
		}
	})
}

func TestDrain_StepLimit(t *testing.T) {
	t.Parallel()

	t.Run("cap_dispatches_every_round_then_fills", func(t *testing.T) {
		// one round of budget: its call runs, the next reply's calls are answered
		// with the step-limit text and never reach a handler
		pool, p := scriptedPool(1, turnCalls(evCall("c1", "echo", `{}`)), turnCalls(evCall("c2", "echo", `{}`)))
		var handlerCalls int
		a := NewOpenAIAgent(OpenAIAgentConfig{Model: "m", Pool: pool})
		a.SetTools([]ToolDef{{
			Name: "echo", Schema: map[string]any{"type": "object"},
			Handler: func(_ context.Context, _ json.RawMessage) ToolResult {
				handlerCalls++
				return ToolResult{Text: "ran"}
			},
		}})
		a.Query("go")
		sum, err := a.DrainBounded(t.Context(), 1)
		require.NoError(t, err)
		assert.True(t, sum.TimedOut)
		assert.Equal(t, escalationSilent, sum.EscalationReason)
		assert.Equal(t, 1, handlerCalls)
		require.Len(t, p.Requests(), 2) // the budgeted round, then the capped reply
		require.Len(t, sum.ToolCalls, 2)
		assert.Equal(t, "ran", sum.ToolCalls[0].ResultSummary)
		assert.False(t, sum.ToolCalls[0].IsError)
		assert.True(t, sum.ToolCalls[1].IsError)
		assert.Equal(t, loop.StepLimitText, sum.ToolCalls[1].ResultSummary)
		assert.Equal(t, `{}`, string(sum.ToolCalls[1].RawInput))
		stored := toolResults(a.Snapshot())
		require.Len(t, stored, 2)
		assert.Equal(t, "ran", stored[0].Content)
		assert.Equal(t, loop.StepLimitText, stored[1].Content)
	})
}

func TestDrain_Compactor(t *testing.T) {
	t.Parallel()

	t.Run("propagates_retire_sentinel", func(t *testing.T) {
		pool, p := scriptedPool(1)
		a := NewOpenAIAgent(OpenAIAgentConfig{Model: "m", SystemPrompt: "sys", Pool: pool,
			Compactor: &stubCompactor{err: ErrRetireOnPressure}})
		a.Query("go")
		sum, err := a.Drain(t.Context())
		require.NoError(t, err)
		assert.Equal(t, escalationContextExhausted, sum.EscalationReason)
		assert.Empty(t, p.Requests())
	})

	t.Run("propagates_context_exhausted", func(t *testing.T) {
		pool, p := scriptedPool(1)
		a := NewOpenAIAgent(OpenAIAgentConfig{Model: "m", SystemPrompt: "sys", Pool: pool,
			Compactor: &stubCompactor{err: ErrContextExhausted}})
		a.Query("go")
		sum, err := a.Drain(t.Context())
		require.NoError(t, err)
		assert.Equal(t, escalationContextExhausted, sum.EscalationReason)
		assert.Empty(t, p.Requests())
	})

	t.Run("nil_runs_normally", func(t *testing.T) {
		pool, p := scriptedPool(1, turnText("done"))
		c := &stubCompactor{}
		a := NewOpenAIAgent(OpenAIAgentConfig{Model: "m", SystemPrompt: "sys", Pool: pool, Compactor: c})
		a.Query("go")
		sum, err := a.Drain(t.Context())
		require.NoError(t, err)
		assert.NotEqual(t, escalationContextExhausted, sum.EscalationReason)
		assert.Len(t, p.Requests(), 1)
		assert.Positive(t, c.calls)
	})

	t.Run("non_pressure_error_escalates_silent", func(t *testing.T) {
		// today's outcome for a failed pass: silent escalation with the error kept
		pool, p := scriptedPool(1)
		boom := errors.New("boom")
		a := NewOpenAIAgent(OpenAIAgentConfig{Model: "m", Pool: pool, Compactor: &stubCompactor{err: boom}})
		a.Query("go")
		sum, err := a.Drain(t.Context())
		require.ErrorIs(t, err, boom)
		require.ErrorIs(t, err, errCompactionFailed)
		assert.Equal(t, escalationSilent, sum.EscalationReason)
		assert.Empty(t, p.Requests())
	})

	t.Run("in_place_compaction_reaches_next_request", func(t *testing.T) {
		// MaybeCompact mutates History in place; the kernel must rebuild the
		// request from the fresh view rather than send the pre-compaction one
		pool, p := scriptedPool(1, turnText("done"))
		a := NewOpenAIAgent(OpenAIAgentConfig{Model: "m", SystemPrompt: "sys", Pool: pool,
			Compactor: &droppingCompactor{}})
		a.history.Append(Message{Role: RoleUser, Content: "stale old message"})
		a.Query("go")
		_, err := a.Drain(t.Context())
		require.NoError(t, err)
		reqs := p.Requests()
		require.Len(t, reqs, 1)
		require.Len(t, reqs[0].Messages, 1)
		assert.Equal(t, "go", reqs[0].Messages[0].Text())
	})

	t.Run("gate_matches_compactor", func(t *testing.T) {
		// the predicate is the compactor's own gate: below the watermark no
		// pass runs, at it one does
		pool, _ := scriptedPool(1, turnText("done"))
		c := &gateCompactor{}
		a := NewOpenAIAgent(OpenAIAgentConfig{Model: "m", Pool: pool, Compactor: c, MaxContext: 8192})
		a.Query("go")
		_, err := a.Drain(t.Context())
		require.NoError(t, err)
		assert.False(t, c.asked)
		assert.Zero(t, c.calls)
	})
}

// gateCompactor answers ShouldCompact from the LayeredCompactor rule, so a
// history below the watermark never asks for a pass.
type gateCompactor struct {
	stubCompactor
	asked bool
}

func (c *gateCompactor) ShouldCompact(h *History) bool {
	c.asked = h.EstimateTokens() >= int(float64(h.EffectiveMaxContext())*0.8)
	return c.asked
}

func TestDrain_NoBinding(t *testing.T) {
	t.Parallel()

	t.Run("pool_without_provider_errors", func(t *testing.T) {
		a := NewOpenAIAgent(OpenAIAgentConfig{Model: "m", Pool: NewClientPool(stubClient{}, 1)})
		a.Query("go")
		sum, err := a.Drain(t.Context())
		require.ErrorIs(t, err, ErrNoLoopProvider)
		assert.Equal(t, escalationError, sum.EscalationReason)
	})
}

// TestReplaceHistoryWaitsForDrain pins the swap contract: ReplaceHistory
// cancels an active drain and waits for it to return, since the kernel appends
// the partial reply and its result fills only after a cancel. An earlier swap
// would store them in the fresh history.
func TestReplaceHistoryWaitsForDrain(t *testing.T) {
	t.Parallel()

	pool, _ := scriptedPool(1, turnCalls(evCall("c1", "probe", `{}`)))
	a := NewOpenAIAgent(OpenAIAgentConfig{Model: "m", Pool: pool})
	var mu sync.Mutex
	started, sawCancel := false, false
	a.SetTools([]ToolDef{{
		Name:   "probe",
		Schema: map[string]any{"type": "object"},
		Handler: func(ctx context.Context, _ json.RawMessage) ToolResult {
			mu.Lock()
			started = true
			mu.Unlock()
			<-ctx.Done() // the cancel lands while the handler is out
			mu.Lock()
			sawCancel = true
			mu.Unlock()
			return ToolResult{Text: "aborted"}
		},
	}})
	a.Query("go")
	errCh := make(chan error, 1)
	go func() { _, err := a.Drain(t.Context()); errCh <- err }()
	require.Eventually(t, func() bool {
		mu.Lock()
		defer mu.Unlock()
		return started
	}, 2*time.Second, time.Millisecond)

	a.ReplaceHistory([]Message{{Role: RoleUser, Content: "fresh"}})
	mu.Lock()
	assert.True(t, sawCancel) // the join held the swap open until the handler returned
	mu.Unlock()
	require.ErrorIs(t, <-errCh, ErrDrainInterrupted)

	// history equals the replacement: no assistant entry and no InterruptedText
	// result survived the swap, so a chronicle extract past the pre-drain
	// watermark records nothing from this drain
	snap := a.Snapshot()
	require.Len(t, snap, 1)
	assert.Equal(t, RoleUser, snap[0].Role)
	assert.Equal(t, "fresh", snap[0].Content)
}

func TestLoopToolNilSchema(t *testing.T) {
	t.Parallel()

	// a nil schema marshals as "null", which vendors reject: an MCP tool
	// registered without an inputSchema renders the object default instead
	a := &OpenAIAgent{}
	tool := a.loopTool(ToolDef{Name: "bare"})
	assert.JSONEq(t, `{"type":"object"}`, string(tool.Parameters))

	schema := map[string]any{
		"type":       "object",
		"properties": map[string]any{"x": map[string]any{"type": "string"}},
	}
	tool = a.loopTool(ToolDef{Name: "typed", Schema: schema})
	assert.JSONEq(t, `{"type":"object","properties":{"x":{"type":"string"}}}`, string(tool.Parameters))
}

func TestCompactNilCompactorManual(t *testing.T) {
	t.Parallel()

	pool, _ := scriptedPool(1)
	a := NewOpenAIAgent(OpenAIAgentConfig{Model: "m", Pool: pool, MaxContext: 4096})

	// OccasionManual is the host's to fire; with no compactor wired it reports
	// no change instead of dereferencing nil
	did, err := a.compact(t.Context(), loop.Transcript(nil), loop.OccasionManual)
	require.NoError(t, err)
	assert.False(t, did)

	// the overflow fast path still truncates without a compactor
	big := strings.Repeat("z", 1_500)
	for range 4 {
		a.history.Append(Message{
			Role:      RoleAssistant,
			Content:   big,
			ToolCalls: []ToolCall{{ID: "t", Function: ToolFunction{Name: "t", Arguments: "{}"}}},
		})
		a.history.Append(Message{Role: RoleTool, ToolCallID: "t", ToolName: "t", Content: big})
	}
	did, err = a.compact(t.Context(), loop.Transcript(nil), loop.OccasionOverflow)
	require.NoError(t, err)
	assert.True(t, did)
}

// incompleteTurn is a reply the provider blocked rather than finished: text and
// a call streamed before the content filter's stop.
func incompleteTurn() llm.ScriptedTurn {
	call := evCall("c1", "echo", `{}`)
	events := append(evText("blocked"),
		llm.Event{Type: llm.EventToolCallStart, Index: 1, ToolCallID: call.ID, ToolName: call.Name},
		llm.Event{Type: llm.EventToolCallDelta, Index: 1, Text: string(call.Input)},
		llm.Event{Type: llm.EventToolCallEnd, Index: 1, Block: call},
		llm.Event{Type: llm.EventDone, StopReason: llm.StopIncomplete, StopRaw: "content_filter"},
	)
	return llm.ScriptedTurn{Events: events}
}

func TestDrainRefusalEscalates(t *testing.T) {
	t.Parallel()

	// a content-filter refusal rides the kernel as EndError with
	// loop.ErrIncomplete: the drain escalates like a failed call, matching the
	// verdict chatResponse reaches for Complete
	pool, _ := scriptedPool(1, incompleteTurn())
	var handlerCalls int32
	a := NewOpenAIAgent(OpenAIAgentConfig{Model: "m", Pool: pool})
	a.SetTools([]ToolDef{{
		Name:   "echo",
		Schema: map[string]any{"type": "object"},
		Handler: func(_ context.Context, _ json.RawMessage) ToolResult {
			atomic.AddInt32(&handlerCalls, 1)
			return ToolResult{Text: "ran"}
		},
	}})
	a.Query("go")
	sum, err := a.Drain(t.Context())
	require.ErrorIs(t, err, loop.ErrIncomplete)
	assert.Equal(t, escalationError, sum.EscalationReason)

	// the partial reply persists and its calls were answered without running
	snap := a.Snapshot()
	require.Len(t, snap, 3)
	assert.Equal(t, RoleUser, snap[0].Role)
	assert.Equal(t, "blocked", snap[1].Content)
	require.Len(t, snap[1].ToolCalls, 1)
	assert.True(t, snap[2].IsErrorResult())
	assert.Contains(t, snap[2].Content, "incomplete")
	assert.Zero(t, atomic.LoadInt32(&handlerCalls))
}

func TestDrainEmptyStopIsSilent(t *testing.T) {
	t.Parallel()

	// a clean stop with no content ends the turn successfully: an empty final
	// reply on a Drain is a stop, not the failed call Complete reports. The two
	// shapes stay pinned apart — a refusal errors, a bare stop just sits silent.
	pool, _ := scriptedPool(1, llm.ScriptedTurn{Events: []llm.Event{
		{Type: llm.EventDone, StopReason: llm.StopEndTurn},
	}})
	a := NewOpenAIAgent(OpenAIAgentConfig{Model: "m", Pool: pool})
	a.Query("go")
	sum, err := a.Drain(t.Context())
	require.NoError(t, err)
	assert.Empty(t, sum.EscalationReason)
	assert.Equal(t, escalationSilent, ClassifyEscalation(sum, false))
}

func TestDrainHintedRateLimitWaits(t *testing.T) {
	t.Parallel()

	// a 429 carrying Retry-After still waits its hint in full: three hinted waits
	// run inside one step and the fourth attempt lands. Waits record through the
	// seam, no wall-clock.
	p := &streamProvider{turns: append(failingTurns(drainStallRetries, rateLimitErr()),
		billedTextTurn("ok", llm.Usage{Input: 5, Output: 3}))}
	// Model is test-unique: the success turn feeds the shared calibration EMA,
	// and this bucket must not skew other tests' estimates
	a := NewOpenAIAgent(OpenAIAgentConfig{Model: t.Name(), Pool: NewClientPool(&loopClient{p, loopModel()}, 1)})
	var waits []time.Duration
	a.sleep = func(_ context.Context, d time.Duration) error {
		waits = append(waits, d)
		return nil
	}
	a.Query("go")
	sum, err := a.Drain(t.Context())
	require.NoError(t, err)
	assert.Equal(t, "ok", sum.AssistantText)
	assert.Empty(t, sum.EscalationReason)
	assert.Equal(t, int32(drainStallRetries+1), p.next.Load())
	require.Len(t, waits, drainStallRetries) // one wait per failed attempt
	for _, d := range waits {
		assert.Equal(t, time.Second, d) // the hint wins over the ladder rung
	}
}

// TestDrainSendsNoReasoningDirective pins the wire bytes: a drain names no
// reasoning level, so the request carries no directive at all and the backend's
// own default depth applies. That includes compat models declaring an off
// spelling ("none"), which the zero used to spell for every request.
func TestDrainSendsNoReasoningDirective(t *testing.T) {
	t.Parallel()

	var body []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ = io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = w.Write([]byte(completionsSSE))
	}))
	t.Cleanup(srv.Close)

	client, err := NewChatClient(srv.URL, "key", "test-model", time.Minute, 0, false, nil)
	require.NoError(t, err)
	a := NewOpenAIAgent(OpenAIAgentConfig{Model: "test-model", Pool: NewClientPool(client, 1)})
	a.Query("go")
	_, err = a.Drain(t.Context())
	require.NoError(t, err)

	var wire map[string]any
	require.NoError(t, json.Unmarshal(body, &wire))
	_, present := wire["reasoning_effort"]
	assert.False(t, present, "drain requests must not carry reasoning_effort")
}

// rateLimitErr is a 429 the transport never spent: Retryable carries it to the
// kernel's ladder, which honours the one-second hint.
func rateLimitErr() error {
	return &llm.APIError{Status: 429, Message: "rate limited", Retryable: true, RetryAfter: time.Second}
}

func TestDrainStallRetriesThrice(t *testing.T) {
	t.Parallel()

	// with no per-request wall-clock cap, a dead upstream is bounded by the
	// kernel ladder alone: a server that never writes headers ends each attempt
	// at the header timeout, three waits at 30s, 60s and 2m (each rung may shrink
	// by its 20% jitter) run between them, and the fourth failure ends the step
	// EndError with the typed header-timeout error, which the Drain maps to a
	// TimedOut turn boundary. Sleep is stubbed, so no wait sleeps in wall-clock.
	release := make(chan struct{})
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		select {
		case <-r.Context().Done():
		case <-release:
		}
	}))
	t.Cleanup(srv.Close)
	t.Cleanup(func() { close(release) }) // registered after Close, so it runs first

	client, err := NewChatClient(srv.URL, "key", "test-model", 50*time.Millisecond, 0, false, nil)
	require.NoError(t, err)
	var attemptErrs []error
	a := NewOpenAIAgent(OpenAIAgentConfig{Model: "test-model", Pool: NewClientPool(client, 1),
		OnRequestEnd: func(_ int, _ time.Duration, _, _ int, _ string, err error) {
			attemptErrs = append(attemptErrs, err)
		}})
	var waits []time.Duration
	a.sleep = func(_ context.Context, d time.Duration) error {
		waits = append(waits, d)
		return nil
	}
	a.Query("go")
	sum, err := a.Drain(t.Context())
	// the typed error maps to a TimedOut turn boundary: no error escapes the
	// drain, the stall counters see a silent run
	require.NoError(t, err)
	assert.True(t, sum.TimedOut)
	assert.Equal(t, escalationSilent, sum.EscalationReason)
	assert.Equal(t, int32(drainStallRetries+1), hits.Load())
	// every attempt failed on the header timeout, never the deadline shape
	require.Len(t, attemptErrs, drainStallRetries+1)
	for _, err := range attemptErrs {
		require.ErrorIs(t, err, httputil.ErrHeaderTimeout)
		require.NotErrorIs(t, err, context.DeadlineExceeded)
		assert.Contains(t, err.Error(), "timeout awaiting response headers")
	}
	require.Len(t, waits, drainStallRetries)
	// Base 30s doubling per rung; jitter may shrink a wait by its 0.2 fraction
	rungs := []time.Duration{rateLimitBase, 2 * rateLimitBase, 4 * rateLimitBase}
	for i, d := range waits {
		assert.GreaterOrEqual(t, d, time.Duration(float64(rungs[i])*(1-retryJitter)))
		assert.LessOrEqual(t, d, rungs[i])
	}
}

func TestDrainStampsOrigin(t *testing.T) {
	t.Parallel()

	// Complete and Drain both mark rebuilt history same-model through
	// stampSameModel: an unstamped assistant turn would get foreign-endpoint
	// handling in Prepare, degrading kept thinking and normalizing call ids
	pool, p := scriptedPool(1, turnText("ok"))
	a := NewOpenAIAgent(OpenAIAgentConfig{Model: "m", Pool: pool})
	a.history.Append(Message{Role: RoleUser, Content: "first"})
	a.history.Append(Message{Role: RoleAssistant, Content: "answer"})
	// a drained reply is stamped the same way on the next request
	a.history.Append(Message{Role: RoleAssistant, Content: "second", ToolCalls: []ToolCall{
		{ID: "c1", Function: ToolFunction{Name: "echo", Arguments: `{}`}},
	}})
	a.Query("go")
	_, err := a.Drain(t.Context())
	require.NoError(t, err)
	reqs := p.Requests()
	require.Len(t, reqs, 1)
	model := loopModel()
	for _, m := range reqs[0].Messages {
		if m.Role != llm.RoleAssistant {
			continue
		}
		require.NotNil(t, m.Origin)
		assert.Equal(t, model.Provider, m.Origin.Provider)
		assert.Equal(t, model.ID, m.Origin.Model)
	}
}
