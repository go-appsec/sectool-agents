package author

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/go-appsec/sectool-agents/secagent/agent"
	"github.com/go-appsec/sectool-agents/seclab/pkg/bringup"
	"github.com/go-appsec/sectool-agents/seclab/pkg/labdef"
)

// fakeRunner is the SmokeRunner test double: it fails per a scripted
// error list, records every applied definition, and serves a canned log
// tail.
type fakeRunner struct {
	mu       sync.Mutex
	failures []error // per run, the last one repeats
	defs     []*labdef.Definition
	runs     int
	logTail  string
}

func (f *fakeRunner) Run(_ context.Context) (bringup.BringUpResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.runs++
	i := f.runs - 1
	if i >= len(f.failures) {
		i = len(f.failures) - 1
	}
	return bringup.BringUpResult{}, f.failures[i]
}

func (f *fakeRunner) SetDefinition(def *labdef.Definition) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.defs = append(f.defs, def)
}

func (f *fakeRunner) LogTail(_ string, _ int) string {
	return f.logTail
}

// newSmokeSession builds a session with a draft written and a fake
// runner wired, plus the scripted tool calls the agent makes per drain.
// The last call repeats for later drains. Prompt answering is forced on
// so ask_user rounds complete with defaults.
func newSmokeSession(t *testing.T, runner *fakeRunner, calls ...toolCall) (*testSession, *[]toolResult) {
	t.Helper()
	results := &[]toolResult{}
	ts := newTestSessionWithConfig(t, Config{
		NewRunner: func(_ context.Context, _ *labdef.Definition) (SmokeRunner, error) {
			return runner, nil
		},
	})
	ts.agent.Turns = scriptedTurns(MaxSmokeAttempts + 2)
	ts.agent.OnDrain = func(turnIndex int) {
		if len(calls) == 0 {
			return
		}
		i := turnIndex
		if i >= len(calls) {
			i = len(calls) - 1
		}
		call := calls[i]
		res := ts.call(call.name, call.args)
		*results = append(*results, toolResult{call.name, res})
	}
	ts.forceInteractive()
	ts.setLines()
	res := ts.writeDraft(t, minimalLabdef)
	require.False(t, res.IsError)
	return ts, results
}

// toolCall is one scripted tool invocation per agent turn.
type toolCall struct {
	name string
	args string
}

// toolResult records one scripted invocation's outcome.
type toolResult struct {
	name string
	res  agent.ToolResult
}

// changedLabdef renders minimalLabdef with a distinct name so a
// write_labdef call always changes the draft.
func changedLabdef(n int) string {
	return strings.Replace(minimalLabdef, "name: testlab", "name: testlab-v"+strconv.Itoa(n), 1)
}

// writeDraftCall is the JSON args for a write_labdef of changedLabdef(n).
func writeDraftCall(n int) string {
	return `{"yaml":` + quoteYAML(changedLabdef(n)) + `}`
}

func TestBudgetFor(t *testing.T) {
	t.Parallel()

	t.Run("build steps gates and overhead", func(t *testing.T) {
		def := &labdef.Definition{
			Build:  []labdef.Step{{Run: "make"}, {Run: "seed"}},
			Health: []labdef.HealthGate{{Timeout: 5 * time.Second}, {Timeout: 10 * time.Second}},
		}
		want := 2*15*time.Minute + 2*(5*time.Second+10*time.Second) + 5*time.Minute
		assert.Equal(t, want, BudgetFor(def))
	})

	t.Run("zero gate timeout uses the default", func(t *testing.T) {
		def := &labdef.Definition{Health: []labdef.HealthGate{{}}}
		assert.Equal(t, 2*labdef.DefaultGateTimeout+5*time.Minute, BudgetFor(def))
	})

	t.Run("empty labdef is the overhead", func(t *testing.T) {
		assert.Equal(t, 5*time.Minute, BudgetFor(&labdef.Definition{}))
	})
}

func TestSmokeLoop(t *testing.T) {
	t.Parallel()

	t.Run("success ends the loop", func(t *testing.T) {
		runner := &fakeRunner{failures: []error{
			&bringup.StepError{Step: "start", Err: errors.New("compose down")},
			nil,
		}}
		ts, _ := newSmokeSession(t, runner)
		// The author fixes the labdef between attempts, so the loop may
		// continue past attempt 1.
		ts.agent.OnDrain = func(turnIndex int) {
			ts.call("write_labdef", writeDraftCall(turnIndex))
		}
		require.NoError(t, ts.s.smoke(t.Context()))
		assert.Equal(t, 2, runner.runs)
		assert.Contains(t, ts.out.String(), "green on attempt 2")
	})

	t.Run("loop stops at eight", func(t *testing.T) {
		runner := &fakeRunner{failures: []error{
			&bringup.StepError{Step: "health", Err: errors.New("red")},
		}}
		ts, _ := newSmokeSession(t, runner)
		ts.agent.OnDrain = func(turnIndex int) {
			ts.call("write_labdef", writeDraftCall(turnIndex))
		}
		err := ts.s.smoke(t.Context())
		require.Error(t, err)
		assert.Contains(t, err.Error(), "still failing after 8 attempts")
		assert.Equal(t, MaxSmokeAttempts, runner.runs)
		assert.Len(t, runner.defs, MaxSmokeAttempts)
	})

	t.Run("unchanged draft stops the loop", func(t *testing.T) {
		runner := &fakeRunner{failures: []error{
			&bringup.StepError{Step: "health", Err: errors.New("red")},
		}}
		ts, _ := newSmokeSession(t, runner)
		// The author narrates without write_labdef: replaying the identical
		// definition would burn an attempt, so the loop hands control back.
		require.NoError(t, ts.s.smoke(t.Context()))
		assert.Equal(t, 1, runner.runs)
		assert.Contains(t, ts.out.String(),
			"smoke: labdef unchanged after attempt 1; fix it with write_labdef, then run /smoke again")
	})

	t.Run("substrate failure never asks", func(t *testing.T) {
		runner := &fakeRunner{failures: []error{
			&bringup.StepError{Step: "substrate", Err: errors.New("no box")},
		}}
		ts, _ := newSmokeSession(t, runner)
		var asks []agent.ToolResult
		ts.agent.OnDrain = func(turnIndex int) {
			ts.call("write_labdef", writeDraftCall(turnIndex))
			asks = append(asks, ts.call("ask_user", `{"items":[{"topic":"credentials","question":"box?"}]}`))
		}
		err := ts.s.smoke(t.Context())
		require.Error(t, err)
		assert.Contains(t, err.Error(), "still failing after 8 attempts")
		require.Len(t, asks, MaxSmokeAttempts)
		for _, r := range asks {
			assert.True(t, r.IsError)
			assert.Contains(t, r.Text, "never becomes a question")
		}
	})

	t.Run("health failure asks once", func(t *testing.T) {
		runner := &fakeRunner{failures: []error{
			&bringup.StepError{Step: "health", Err: errors.New("red")},
		}}
		ts, _ := newSmokeSession(t, runner)
		var asks []agent.ToolResult
		ts.agent.OnDrain = func(turnIndex int) {
			ts.call("write_labdef", writeDraftCall(turnIndex))
			asks = append(asks, ts.call("ask_user", `{"items":[{"topic":"health","question":"which URL?"}]}`))
		}
		// one scripted answer so the first ask collects it, then the
		// stage's round is spent
		ts.setLines("the real URL is /api/health")
		require.Error(t, ts.s.smoke(t.Context()))
		require.Len(t, asks, MaxSmokeAttempts)
		assert.False(t, asks[0].IsError)
		assert.Contains(t, asks[0].Text, "answers:")
		for _, r := range asks[1:] {
			assert.True(t, r.IsError)
			assert.Contains(t, r.Text, "Stage B ask_user round is already spent")
		}
	})

	t.Run("packet carries kind step tail and assumptions", func(t *testing.T) {
		runner := &fakeRunner{failures: []error{
			&bringup.StepError{Step: "health", Err: errors.New("red")},
		}, logTail: "curl: connection refused"}
		ts, _ := newSmokeSession(t, runner)
		// No write_labdef: the loop stops after one attempt with the packet
		// delivered.
		require.NoError(t, ts.s.smoke(t.Context()))
		packet := ts.agent.QueriedInputs[0] // the failure packet query
		assert.Contains(t, packet, "Failure kind: health")
		assert.Contains(t, packet, "Step: health")
		assert.Contains(t, packet, "curl: connection refused")
	})
}

func TestDiagPacket(t *testing.T) {
	t.Parallel()
	err := &bringup.StepError{Step: "start", Err: errors.New("compose up failed")}
	packet := DiagPacket(2, err, "log line", []string{"the health URL"})
	assert.Contains(t, packet, "attempt 2 failed")
	assert.Contains(t, packet, "Failure kind: start")
	assert.Contains(t, packet, "ask_user")
	assert.Contains(t, packet, "- the health URL")
	assert.Contains(t, packet, "log line")

	packet = DiagPacket(1, &bringup.StepError{Step: "substrate", Err: errors.New("x")}, "", nil)
	assert.Contains(t, packet, "never becomes a question")
}

func TestSmokeReacquiresRunnerPerAttempt(t *testing.T) {
	t.Parallel()

	runner := &fakeRunner{failures: []error{
		&bringup.StepError{Step: "health", Err: errors.New("red")},
	}}
	var acquisitions int
	ts := newTestSessionWithConfig(t, Config{
		NewRunner: func(_ context.Context, _ *labdef.Definition) (SmokeRunner, error) {
			acquisitions++
			return runner, nil
		},
	})
	ts.agent.Turns = scriptedTurns(MaxSmokeAttempts + 2)
	ts.agent.OnDrain = func(turnIndex int) {
		ts.call("write_labdef", writeDraftCall(turnIndex))
	}
	ts.forceInteractive()
	ts.setLines()
	res := ts.writeDraft(t, minimalLabdef)
	require.False(t, res.IsError)

	err := ts.s.smoke(t.Context())
	require.Error(t, err)
	assert.Equal(t, MaxSmokeAttempts, acquisitions, "every attempt replays through a re-acquired runner")
}
