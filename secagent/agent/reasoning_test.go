package agent

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestReasoningHandler_Replay(t *testing.T) {
	t.Parallel()

	t.Run("keeps_last_n", func(t *testing.T) {
		h := NewReasoningHandler()
		msgs := []Message{
			{Role: RoleSystem, Content: "sys"},
			{Role: RoleAssistant, Content: "<think>turn1</think>done1"},
			{Role: RoleAssistant, Content: "<think>turn2</think>done2"},
			{Role: RoleAssistant, Content: "<think>turn3</think>done3", ReasoningContent: "r3"},
		}
		out := h.Replay(msgs, 1)
		assert.Equal(t, "done1", out[1].Content)
		assert.Equal(t, "done2", out[2].Content)
		assert.Equal(t, "<think>turn3</think>done3", out[3].Content)
	})

	t.Run("blanks_field_reasoning", func(t *testing.T) {
		h := NewReasoningHandler()
		msgs := []Message{
			{Role: RoleAssistant, Content: "a1", ReasoningContent: "r1"},
			{Role: RoleAssistant, Content: "a2", ReasoningContent: "r2"},
		}
		out := h.Replay(msgs, 5)
		assert.Empty(t, out[0].ReasoningContent)
		assert.Empty(t, out[1].ReasoningContent)
		// Replay must clone, not mutate
		assert.Equal(t, "r1", msgs[0].ReasoningContent)
	})

	t.Run("clones_not_mutates_inline", func(t *testing.T) {
		h := NewReasoningHandler()
		msgs := []Message{
			{Role: RoleAssistant, Content: "<think>a1</think>x"},
			{Role: RoleAssistant, Content: "<think>a2</think>y"},
		}
		out := h.Replay(msgs, 0)
		assert.Equal(t, "x", out[0].Content)
		assert.Equal(t, "<think>a1</think>x", msgs[0].Content)
	})

	t.Run("skips_non_assistant", func(t *testing.T) {
		h := NewReasoningHandler()
		msgs := []Message{
			{Role: RoleSystem, Content: "<think>sys"},
			{Role: RoleUser, Content: "<think>user"},
		}
		out := h.Replay(msgs, 0)
		assert.Equal(t, "<think>sys", out[0].Content)
		assert.Equal(t, "<think>user", out[1].Content)
	})
}

func TestReasoningHandler_ForSummary(t *testing.T) {
	t.Parallel()

	t.Run("inline_passes_through", func(t *testing.T) {
		h := NewReasoningHandler()
		msgs := []Message{{Role: RoleAssistant, Content: "<think>x</think>y"}}
		out := h.ForSummary(msgs)
		assert.Equal(t, msgs[0].Content, out[0].Content)
	})

	t.Run("field_reasoning_wraps_as_think", func(t *testing.T) {
		h := NewReasoningHandler()
		msgs := []Message{
			{Role: RoleSystem, Content: "sys"},
			{Role: RoleUser, Content: "assignment"},
			{Role: RoleAssistant, Content: "", ReasoningContent: "probing JWT"},
			{Role: RoleAssistant, Content: "final answer", ReasoningContent: "more reasoning"},
		}
		out := h.ForSummary(msgs)
		assert.Equal(t, "sys", out[0].Content)
		assert.Equal(t, "<think>probing JWT</think>", out[2].Content)
		assert.Empty(t, out[2].ReasoningContent)
		assert.Equal(t, "<think>more reasoning</think>\nfinal answer", out[3].Content)
	})

	t.Run("skips_empty_reasoning", func(t *testing.T) {
		h := NewReasoningHandler()
		msgs := []Message{
			{Role: RoleAssistant, Content: "kept"},
			{Role: RoleUser, Content: "u", ReasoningContent: "should not wrap"},
		}
		out := h.ForSummary(msgs)
		assert.Equal(t, "kept", out[0].Content)
		assert.Equal(t, "u", out[1].Content)
		assert.Equal(t, "should not wrap", out[1].ReasoningContent)
	})

	t.Run("clones_not_mutates", func(t *testing.T) {
		h := NewReasoningHandler()
		msgs := []Message{{Role: RoleAssistant, Content: "a", ReasoningContent: "r"}}
		out := h.ForSummary(msgs)
		assert.Equal(t, "<think>r</think>\na", out[0].Content)
		assert.Equal(t, "a", msgs[0].Content)
		assert.Equal(t, "r", msgs[0].ReasoningContent)
	})
}

func TestReasoningHandler_Extract(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name string
		resp ChatResponse
		want string
	}{
		{name: "strips_think_fence",
			resp: ChatResponse{Content: "<think>planning</think>```\nworker is scanning OAuth endpoints\n```"},
			want: "worker is scanning OAuth endpoints"},
		{name: "prefers_content_over_marker",
			resp: ChatResponse{Content: "the clean final answer.", ReasoningContent: "Final: something else"},
			want: "the clean final answer."},
		{name: "salvages_marker_from_field",
			resp: ChatResponse{
				ReasoningContent: "(14) -> 14 words. Matches all constraints. Output matches.\u2705 " +
					"Final: The agent just dispatched another test request and is currently evaluating the network response for security analysis. (16 words) ->",
			},
			want: "The agent just dispatched another test request and is currently evaluating the network response for security analysis."},
		{name: "no_marker_empty", resp: ChatResponse{ReasoningContent: "just meandering thoughts with no output marker"}, want: ""},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, NewReasoningHandler().Extract(tc.resp))
		})
	}
}

func TestReasoningHandler_Tail(t *testing.T) {
	t.Parallel()

	t.Run("truncates_unclosed_inline", func(t *testing.T) {
		h := NewReasoningHandler()
		assert.Equal(t, "I was investigating OAuth", h.Tail(ChatResponse{Content: "<think>I was investigating OAuth"}))
	})

	t.Run("falls_back_to_field", func(t *testing.T) {
		h := NewReasoningHandler()
		tail := h.Tail(ChatResponse{ReasoningContent: "planning to probe OAuth redirect validation next"})
		assert.Contains(t, tail, "OAuth redirect validation next")
	})

	t.Run("prefers_content_truncate", func(t *testing.T) {
		h := NewReasoningHandler()
		tail := h.Tail(ChatResponse{
			Content:          "<think>truncated content tail",
			ReasoningContent: "should not surface",
		})
		assert.Equal(t, "truncated content tail", tail)
	})

	t.Run("empty_without_thinking", func(t *testing.T) {
		h := NewReasoningHandler()
		assert.Empty(t, h.Tail(ChatResponse{Content: "plain prose, no thinking"}))
	})
}
