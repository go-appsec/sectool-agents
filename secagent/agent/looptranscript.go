package agent

import (
	"encoding/json"
	"strings"

	"github.com/jentfoo/ajent/llm"
	"github.com/jentfoo/ajent/llm/loop"
)

// transcript adapts History to loop.Transcript.
type transcript struct {
	h         *History
	repl      ReasoningHandler
	keepThink int
	// dialect controls thinking-block conversion
	dialect llm.Dialect
	sys     Message
	calls   *turnAccumulator
}

// transcript returns a loop transcript for one Drain.
func (a *OpenAIAgent) transcript(acc *turnAccumulator, dialect llm.Dialect) transcript {
	t := transcript{h: a.history, repl: a.cfg.Reasoning, keepThink: a.cfg.KeepThinkTurns,
		dialect: dialect, calls: acc}
	if snap := a.history.Snapshot(); len(snap) > 0 && snap[0].Role == RoleSystem {
		t.sys = snap[0]
	}
	return t
}

// system returns the history's system block, or nil.
func (t transcript) system() llm.BlockList {
	if t.sys.Role != RoleSystem {
		return nil
	}
	return llm.BlockList{llm.TextBlock{Text: padBlank(t.sys.Content)}}
}

// Messages returns replayed history without the system message.
func (t transcript) Messages() []llm.Message {
	msgs := t.repl.Replay(t.h.Snapshot(), t.keepThink)
	if len(msgs) > 0 && msgs[0].Role == RoleSystem {
		msgs = msgs[1:]
	}
	return toLLM(msgs)
}

// Append stores the kernel's reply and result blocks. Prompt usage is anchored
// before the reply so growth estimates include them.
func (t transcript) Append(app loop.Appended) {
	if p := app.Usage.Prompt(); p > 0 {
		t.h.SetPromptTokens(p)
	}
	for _, m := range fromLLM(app.Message, t.dialect) {
		if m.Role == RoleTool {
			if planned, ok := t.calls.plannedMessage(m.ToolCallID); ok {
				m = planned
			}
		}
		t.h.Append(m)
	}
}

// toLLM converts stored messages to wire messages, dropping empty assistant turns.
func toLLM(msgs []Message) []llm.Message {
	out := make([]llm.Message, 0, len(msgs))
	for _, m := range msgs {
		if lm, ok := toLLMMessage(m); ok {
			out = append(out, lm)
		}
	}
	return out
}

// toLLMMessage converts m. ok is false for an empty assistant turn.
func toLLMMessage(m Message) (llm.Message, bool) {
	switch m.Role {
	case RoleSystem:
		return llm.Text(llm.RoleSystem, padBlank(m.Content)), true
	case RoleAssistant:
		blocks := assistantBlocks(m.Content, m.ToolCalls)
		if len(blocks) == 0 {
			return llm.Message{}, false
		}
		return llm.Message{Role: llm.RoleAssistant, Content: blocks}, true
	case RoleTool:
		return llm.ToolResult(toolResultBlock(m)), true
	default:
		return llm.Text(llm.RoleUser, padBlank(m.Content)), true
	}
}

// assistantBlocks converts content and calls, dropping blank text.
func assistantBlocks(content string, calls []ToolCall) llm.BlockList {
	var blocks llm.BlockList
	if content != "" {
		blocks = append(blocks, llm.TextBlock{Text: content})
	}
	for _, tc := range calls {
		blocks = append(blocks, llm.ToolCallBlock{
			ID: tc.ID, Name: tc.Function.Name, Input: json.RawMessage(tc.Function.Arguments),
		})
	}
	return blocks
}

// toolResultBlock converts a stored tool result.
func toolResultBlock(m Message) llm.ToolResultBlock {
	return llm.ToolResultBlock{
		CallID:   m.ToolCallID,
		ToolName: m.ToolName,
		Content:  llm.BlockList{llm.TextBlock{Text: padBlank(m.Content)}},
		IsError:  m.IsError,
	}
}

// padBlank replaces blank content with a provider-safe placeholder.
func padBlank(content string) string {
	if strings.TrimSpace(content) == "" {
		return " "
	}
	return content
}

// fromLLM converts a kernel message to stored entries. Tool results become one
// entry per block.
func fromLLM(m llm.Message, dialect llm.Dialect) []Message {
	switch {
	case m.Role == llm.RoleAssistant:
		out := assistantFromLLM(m, dialect)
		if out.Content == "" && out.ReasoningContent == "" && len(out.ToolCalls) == 0 &&
			m.Stop == llm.StopAborted {
			return nil // a cancel before the first byte stores no empty entry
		}
		return []Message{out}
	case m.Role == llm.RoleUser && m.HasToolResults():
		return toolResultsFromLLM(m)
	default:
		return []Message{{Role: string(m.Role), Content: m.Text()}}
	}
}

// assistantFromLLM converts a kernel reply to a stored message.
func assistantFromLLM(m llm.Message, dialect llm.Dialect) Message {
	out := Message{Role: RoleAssistant}
	out.Content, out.ReasoningContent = splitThinking(m, dialect)
	for _, b := range m.Content {
		if v, ok := b.(llm.ToolCallBlock); ok {
			out.ToolCalls = append(out.ToolCalls, ToolCall{
				ID:       v.ID,
				Function: ToolFunction{Name: v.Name, Arguments: string(v.Input)},
			})
		}
	}
	return out
}

// toolResultsFromLLM converts result blocks to tool messages in order.
func toolResultsFromLLM(m llm.Message) []Message {
	var out []Message
	for _, b := range m.Content {
		tr, ok := b.(llm.ToolResultBlock)
		if !ok {
			continue
		}
		text := llm.BlocksText(tr.Content)
		out = append(out, Message{
			Role:       RoleTool,
			Content:    text,
			ToolCallID: tr.CallID,
			ToolName:   tr.ToolName,
			Summary120: Summarize120(text),
			IsError:    tr.IsError,
		})
	}
	return out
}
