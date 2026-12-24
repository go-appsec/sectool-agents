package agent

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/jentfoo/ajent/llm"
	"github.com/jentfoo/ajent/llm/loop"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// newTranscript returns a transcript over fresh history with isolated calibration.
func newTranscript(t *testing.T, dialect llm.Dialect, msgs ...Message) transcript {
	t.Helper()
	h := NewHistoryForModel(8192, t.Name(), nil)
	for _, m := range msgs {
		h.Append(m)
	}
	a := &OpenAIAgent{cfg: OpenAIAgentConfig{Reasoning: NewReasoningHandler()}, history: h}
	acc := newTurnAccumulator(&a.cfg)
	return a.transcript(acc, dialect)
}

func TestTranscript_Messages(t *testing.T) {
	t.Parallel()

	t.Run("strips_system_and_field_reasoning", func(t *testing.T) {
		tr := newTranscript(t, llm.DialectOpenAICompletions,
			Message{Role: RoleSystem, Content: "sys"},
			Message{Role: RoleUser, Content: "one"},
			Message{Role: RoleAssistant, Content: "answer", ReasoningContent: "hidden"},
		)
		msgs := tr.Messages()
		require.Len(t, msgs, 2)
		assert.Equal(t, llm.RoleUser, msgs[0].Role)
		assert.Equal(t, "answer", msgs[1].Text())
		for _, b := range msgs[1].Content {
			_, isThinking := b.(llm.ThinkingBlock)
			assert.False(t, isThinking, "field reasoning never reaches a client")
		}
		require.Len(t, tr.system(), 1)
		assert.Equal(t, "sys", tr.system()[0].(llm.TextBlock).Text)
	})

	t.Run("no_system_block_without_system_message", func(t *testing.T) {
		tr := newTranscript(t, llm.DialectOpenAICompletions, Message{Role: RoleUser, Content: "one"})
		assert.Nil(t, tr.system())
		assert.Len(t, tr.Messages(), 1)
	})

	t.Run("pads_blank_content", func(t *testing.T) {
		tr := newTranscript(t, llm.DialectOpenAICompletions,
			Message{Role: RoleUser, Content: "  "},
			Message{Role: RoleTool, ToolCallID: "c1", Content: ""})
		msgs := tr.Messages()
		require.Len(t, msgs, 2)
		assert.Equal(t, " ", msgs[0].Text())
		tr2, ok := msgs[1].Content[0].(llm.ToolResultBlock)
		require.True(t, ok)
		assert.Equal(t, " ", tr2.Content[0].(llm.TextBlock).Text)
	})

	t.Run("maps_tool_results", func(t *testing.T) {
		tr := newTranscript(t, llm.DialectOpenAICompletions,
			Message{Role: RoleTool, ToolCallID: "c1", ToolName: "echo", Content: "ERROR: boom", IsError: true},
			Message{Role: RoleTool, ToolCallID: "c2", ToolName: "echo", Content: "ok"},
		)
		msgs := tr.Messages()
		require.Len(t, msgs, 2)
		first, ok := msgs[0].Content[0].(llm.ToolResultBlock)
		require.True(t, ok)
		assert.Equal(t, llm.RoleUser, msgs[0].Role)
		assert.Equal(t, "c1", first.CallID)
		assert.Equal(t, "echo", first.ToolName)
		assert.True(t, first.IsError)
		second := msgs[1].Content[0].(llm.ToolResultBlock)
		assert.Equal(t, "c2", second.CallID)
		assert.False(t, second.IsError)
		assert.Nil(t, msgs[1].Meta, "no result carries a meta mark anymore")
	})

	t.Run("tool_name_keeps_prepare_settled", func(t *testing.T) {
		// stored tool names stay Prepare-settled
		tr := newTranscript(t, llm.DialectOpenAICompletions,
			Message{Role: RoleUser, Content: "go"},
			Message{Role: RoleAssistant, ToolCalls: []ToolCall{{ID: "c1", Function: ToolFunction{Name: "echo", Arguments: `{}`}}}},
			Message{Role: RoleTool, ToolCallID: "c1", ToolName: "echo", Content: "ok"},
			Message{Role: RoleUser, Content: "again"},
		)
		req := llm.Request{Model: loopModel(), System: tr.system(), Messages: tr.Messages()}
		prepared, report := llm.PrepareWithReport(req)
		assert.True(t, report.Empty(), report.String())
		assert.Len(t, prepared.Messages, len(req.Messages))
		_, again := llm.PrepareWithReport(prepared)
		assert.True(t, again.Empty())
	})
}

func TestTranscript_Append(t *testing.T) {
	t.Run("anchors_before_assistant_append", func(t *testing.T) {
		tr := newTranscript(t, llm.DialectOpenAICompletions)
		tr.Append(loop.Appended{Message: llm.Text(llm.RoleAssistant, "a reply"), Usage: llm.Usage{Input: 100}})
		// prompt anchor precedes the reply
		assert.Greater(t, tr.h.EstimateTokens(), 100)
	})

	t.Run("results_append_keeps_anchor", func(t *testing.T) {
		// results do not update usage calibration
		h := NewHistoryForModel(8192, "results-append", nil)
		a := &OpenAIAgent{cfg: OpenAIAgentConfig{Reasoning: NewReasoningHandler()}, history: h}
		tr := a.transcript(newTurnAccumulator(&a.cfg), llm.DialectOpenAICompletions)
		results := llm.Message{Role: llm.RoleUser, Content: llm.BlockList{
			llm.ToolResultBlock{CallID: "c1", ToolName: "echo", Content: llm.BlockList{llm.TextBlock{Text: "ok"}}},
		}}
		tr.Append(loop.Appended{Message: results})
		assert.InDelta(t, 1.0, Calibration("results-append"), 0.001)
		assert.Zero(t, h.lastPromptTokens)
	})

	t.Run("three_results_three_entries", func(t *testing.T) {
		t.Parallel()
		tr := newTranscript(t, llm.DialectOpenAICompletions, Message{Role: RoleUser, Content: "go"})
		assistant := llm.Message{Role: llm.RoleAssistant, Content: llm.BlockList{
			llm.ToolCallBlock{ID: "c1", Name: "a", Input: json.RawMessage(`{}`)},
			llm.ToolCallBlock{ID: "c2", Name: "b", Input: json.RawMessage(`{}`)},
			llm.ToolCallBlock{ID: "c3", Name: "c", Input: json.RawMessage(`{}`)},
		}}
		results := llm.Message{Role: llm.RoleUser, Content: llm.BlockList{
			llm.ToolResultBlock{CallID: "c1", ToolName: "a", Content: llm.BlockList{llm.TextBlock{Text: "one"}}},
			llm.ToolResultBlock{CallID: "c2", ToolName: "b", Content: llm.BlockList{llm.TextBlock{Text: "two"}}},
			llm.ToolResultBlock{CallID: "c3", ToolName: "c", Content: llm.BlockList{llm.TextBlock{Text: "three"}}, IsError: true},
		}}
		tr.Append(loop.Appended{Message: assistant, Usage: llm.Usage{Input: 50}})
		tr.Append(loop.Appended{Message: results})

		snap := tr.h.Snapshot()
		require.Len(t, snap, 5)
		assert.Equal(t, RoleAssistant, snap[1].Role)
		require.Len(t, snap[1].ToolCalls, 3)
		for i, want := range []string{"c1", "c2", "c3"} {
			assert.Equal(t, RoleTool, snap[2+i].Role)
			assert.Equal(t, want, snap[2+i].ToolCallID)
			assert.Equal(t, Summarize120(snap[2+i].Content), snap[2+i].Summary120)
		}
		assert.Equal(t, "three", snap[4].Content)
		assert.True(t, snap[4].IsError)
		assert.False(t, snap[2].IsError)

		// wire form has three result-only user turns
		msgs := tr.Messages()
		require.Len(t, msgs, 5)
		for i, want := range []string{"c1", "c2", "c3"} {
			assert.Equal(t, llm.RoleUser, msgs[2+i].Role)
			require.Len(t, msgs[2+i].Content, 1)
			assert.Equal(t, want, msgs[2+i].Content[0].(llm.ToolResultBlock).CallID)
		}
	})

	t.Run("planned_entry_wins_over_block", func(t *testing.T) {
		t.Parallel()
		a := &OpenAIAgent{cfg: OpenAIAgentConfig{Reasoning: NewReasoningHandler()}, history: NewHistory(8192)}
		acc := newTurnAccumulator(&a.cfg)
		tr := a.transcript(acc, llm.DialectOpenAICompletions)
		acc.plan("c1", plannedCall{msg: Message{Role: RoleTool, ToolCallID: "c1", ToolName: "echo",
			Content: "ERROR: your arguments did not parse", IsError: true, IsRepairError: true}})
		results := llm.Message{Role: llm.RoleUser, Content: llm.BlockList{
			llm.ToolResultBlock{CallID: "c1", ToolName: "echo", Content: llm.BlockList{llm.TextBlock{Text: "ERROR: your arguments did not parse"}}, IsError: true},
			llm.ToolResultBlock{CallID: "c2", ToolName: "echo", Content: llm.BlockList{llm.TextBlock{Text: "ok"}}},
		}}
		tr.Append(loop.Appended{Message: results})
		snap := tr.h.Snapshot()
		require.Len(t, snap, 2)
		assert.True(t, snap[0].IsRepairError)
		assert.False(t, snap[1].IsRepairError)
	})
}

// roundTrip converts messages through the wire shape.
func roundTrip(msgs []Message) []Message {
	wire := toLLM(msgs)
	out := make([]Message, 0, len(wire))
	for _, m := range wire {
		out = append(out, fromLLM(m, llm.DialectOpenAICompletions)...)
	}
	return out
}

func TestTranscript_RoundTrip(t *testing.T) {
	t.Parallel()

	// reuse compaction fixtures
	big := strings.Repeat("x", 1000)
	fixtures := map[string][]Message{
		"fatty":        buildFattyHistory(8192, big).Snapshot(),
		"tool_calls":   buildToolCallHistory(8192, big, 3).Snapshot(),
		"error_streak": buildErrorStreakHistory(8192, 4).Snapshot(),
	}
	for name, msgs := range fixtures {
		t.Run(name, func(t *testing.T) {
			round := roundTrip(msgs)
			require.Len(t, round, len(msgs))
			for i := range msgs {
				want, got := msgs[i], round[i]
				// ignore regenerated IDs and summaries
				want.HistoryID, got.HistoryID = 0, 0
				want.Summary120, got.Summary120 = "", ""
				assert.Equal(t, want, got)
			}
		})
	}
}

func TestFromLLM_AssistantSplit(t *testing.T) {
	t.Parallel()

	t.Run("inline_span_stitches_back", func(t *testing.T) {
		m := llm.Message{Role: llm.RoleAssistant, Content: llm.BlockList{
			llm.ThinkingBlock{Text: "ponder"},
			llm.TextBlock{Text: "Hi"},
		}, Stop: llm.StopEndTurn}
		got := assistantFromLLM(m, llm.DialectOpenAICompletions)
		assert.Equal(t, "<think>ponder</think>\nHi", got.Content)
		assert.Empty(t, got.ReasoningContent)
	})

	t.Run("field_reasoning_stays_structured", func(t *testing.T) {
		m := llm.Message{Role: llm.RoleAssistant, Content: llm.BlockList{
			llm.ThinkingBlock{Text: "pondering", Field: "reasoning_content"},
			llm.TextBlock{Text: "line one"},
			llm.TextBlock{Text: ""},
			llm.ToolCallBlock{ID: "tc9", Name: "grep", Input: json.RawMessage(`{"q":"x"}`)},
		}}
		got := assistantFromLLM(m, llm.DialectOpenAICompletions)
		assert.Equal(t, "line one", got.Content)
		assert.Equal(t, "pondering", got.ReasoningContent)
		require.Len(t, got.ToolCalls, 1)
		assert.Equal(t, ToolCall{ID: "tc9", Function: ToolFunction{Name: "grep", Arguments: `{"q":"x"}`}}, got.ToolCalls[0])
	})

	t.Run("anthropic_thinking_stays_structured", func(t *testing.T) {
		m := llm.Message{Role: llm.RoleAssistant, Content: llm.BlockList{
			llm.ThinkingBlock{Text: "ponder"},
			llm.TextBlock{Text: "Hi"},
		}, Stop: llm.StopEndTurn}
		got := assistantFromLLM(m, llm.DialectAnthropic)
		assert.Equal(t, "Hi", got.Content)
		assert.Equal(t, "ponder", got.ReasoningContent)
	})

	t.Run("capped_tail_stays_open", func(t *testing.T) {
		// a span the cap cut mid-thought stays unclosed for tail salvage
		m := llm.Message{Role: llm.RoleAssistant, Content: llm.BlockList{
			llm.ThinkingBlock{Text: "cut off tho"},
		}, Stop: llm.StopMaxTokens}
		got := assistantFromLLM(m, llm.DialectOpenAICompletions)
		assert.Equal(t, "<think>cut off tho", got.Content)
		assert.True(t, HasLeadingThinkOpen(got.Content))
		assert.NotEmpty(t, TruncatedThinkTail(got.Content))

		// a closed span on a capped reply closes normally
		m.Content = append(m.Content, llm.TextBlock{Text: "after"})
		got = assistantFromLLM(m, llm.DialectOpenAICompletions)
		assert.Equal(t, "<think>cut off tho</think>\nafter", got.Content)
	})
}

func TestToLLM_AssistantDropsEmpty(t *testing.T) {
	t.Parallel()

	msgs := []Message{
		{Role: RoleUser, Content: "go"},
		{Role: RoleAssistant, ReasoningContent: "only reasoning"},
		{Role: RoleUser, Content: "again"},
	}
	out := toLLM(msgs)
	require.Len(t, out, 2)
	assert.Equal(t, llm.RoleUser, out[0].Role)
	assert.Equal(t, llm.RoleUser, out[1].Role)
}
