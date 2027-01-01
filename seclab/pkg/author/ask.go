package author

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"

	"github.com/go-analyze/bulk"

	"github.com/go-appsec/sectool-agents/seclab/pkg/bringup"
)

// AskItem is one ask_user question: a gap-list topic, the question, optional
// options, and a default answer.
type AskItem struct {
	Topic    string   `json:"topic"`
	Question string   `json:"question"`
	Options  []string `json:"options,omitempty"`
	Default  string   `json:"default,omitempty"`
}

// AskGate enforces the ask_user stage gates. Stage A joins on the open
// gap list after a write_labdef attempt, Stage B joins on the failure
// kind the /smoke loop arms. Each stage spends one round.
type AskGate struct {
	mu         sync.Mutex
	wroteOnce  bool
	open       map[string]struct{}
	stageAUsed bool
	stageBUsed bool
	stageB     bringup.FailureKind // "" when no /smoke failure is active
}

// NoteWriteAttempt records a write_labdef attempt and refreshes the
// Stage A open set.
func (g *AskGate) NoteWriteAttempt(open []string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.wroteOnce = true
	g.open = bulk.SliceToSet(open)
}

// BeginStageB arms the Stage B gate for one failed stand-up attempt.
func (g *AskGate) BeginStageB(kind bringup.FailureKind) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.stageB = kind
}

// EndStageB disarms the Stage B gate.
func (g *AskGate) EndStageB() {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.stageB = ""
}

// Check validates a pending ask for the active stage and reserves the
// round atomically: the stage's flag is set here, so a concurrent ask
// cannot double-spend. Stage A drops topics outside the open set and
// refuses when nothing remains. Stage B refuses disallowed kinds and a
// spent round.
func (g *AskGate) Check(items []AskItem) ([]AskItem, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.stageB != "" {
		if g.stageBUsed {
			return nil, errors.New("the Stage B ask_user round is already spent: one round per stage")
		}
		if !g.stageB.AskAllowed() {
			return nil, fmt.Errorf("a %s failure never becomes a question: fix or report it", g.stageB)
		}
		g.stageBUsed = true
		return items, nil
	}
	if g.stageAUsed {
		return nil, errors.New("the Stage A ask_user round is already spent: one round per stage")
	}
	if !g.wroteOnce {
		return nil, errors.New("write a draft with write_labdef before ask_user")
	}
	open := bulk.SliceFilter(func(it AskItem) bool {
		_, ok := g.open[it.Topic]
		return ok
	}, items)
	if len(open) == 0 {
		return nil, fmt.Errorf("no item topic is open in the gap list (open: %s); fill or assume instead",
			strings.Join(bulk.MapKeysSlice(g.open), ", "))
	}
	g.stageAUsed = true
	return open, nil
}

// Rollback un-sets the active stage's reservation for a check that
// reserved the round but collected no answer.
func (g *AskGate) Rollback() {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.stageB != "" {
		g.stageBUsed = false
		return
	}
	g.stageAUsed = false
}

// Asks renders ask_user questions to the operator and collects the answers.
type Asks struct {
	out         io.Writer
	src         lineSource
	interactive bool
	gate        *AskGate
	// promptMu serializes the print+read loop with the approver.
	promptMu *sync.Mutex
}

// NewAsks wires the renderer to its gate. Interactive must be false
// when src is not a terminal, since asks are refused there. promptMu is the
// session's prompt lock.
func NewAsks(out io.Writer, src lineSource, interactive bool, gate *AskGate, promptMu *sync.Mutex) *Asks {
	return &Asks{
		out:         out,
		src:         src,
		interactive: interactive,
		gate:        gate,
		promptMu:    promptMu,
	}
}

// Ask checks the stage gate, which reserves the round, renders the items
// numbered, and returns the collected answers as tool result text. A
// refusal that collected no answer rolls the reservation back, so a
// failed interaction does not burn the stage's single round.
func (a *Asks) Ask(ctx context.Context, items []AskItem) (string, error) {
	allowed, err := a.gate.Check(items)
	if err != nil {
		return "", err
	}
	if !a.interactive {
		a.gate.Rollback()
		return "", errors.New("no terminal: ask_user skipped; Stage A proceeds on assumptions, Stage B fails with the evidence attached")
	}
	text, err := a.render(ctx, allowed)
	if err != nil {
		a.gate.Rollback()
		return "", err
	}
	return text, nil
}

// render prints the items numbered and reads one answer per item. An
// empty line takes the default, "defaults" takes every remaining
// default. EOF before the first answer is an error. A later EOF takes
// the remaining defaults.
func (a *Asks) render(ctx context.Context, items []AskItem) (string, error) {
	a.promptMu.Lock()
	defer a.promptMu.Unlock()
	_, _ = fmt.Fprintf(a.out, "The author asks %d question(s); empty answers take the default, \"defaults\" takes every default:\n", len(items))
	answers := make([]string, len(items))
	var defaultsAll bool
	for i, item := range items {
		if err := ctx.Err(); err != nil {
			return "", fmt.Errorf("ask cancelled: %w", err)
		}
		_, _ = fmt.Fprintf(a.out, " %d. [%s] %s\n", i+1, item.Topic, item.Question)
		if len(item.Options) > 0 {
			_, _ = fmt.Fprintf(a.out, "    options: %s\n", strings.Join(item.Options, " | "))
		}
		_, _ = fmt.Fprintf(a.out, "    answer [default: %s]: ", item.Default)
		if defaultsAll {
			answers[i] = item.Default
			continue
		}
		line, ok := a.src.Line()
		if !ok {
			if i == 0 {
				return "", errors.New("input ended before the first answer")
			}
			defaultsAll = true
			answers[i] = item.Default
			continue
		}
		switch strings.ToLower(strings.TrimSpace(line)) {
		case "":
			answers[i] = item.Default
		case "defaults":
			defaultsAll = true
			answers[i] = item.Default
		default:
			answers[i] = strings.TrimSpace(line)
		}
	}

	var b strings.Builder
	b.WriteString("answers:\n")
	for i, item := range items {
		_, _ = fmt.Fprintf(&b, "%d. [%s] %s\n", i+1, item.Topic, answers[i])
	}
	return b.String(), nil
}
