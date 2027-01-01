package author

import (
	"bytes"
	"context"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/go-appsec/sectool-agents/seclab/pkg/bringup"
)

// askItems builds ask_user items from topic/question pairs.
func askItems(pairs ...string) []AskItem {
	items := make([]AskItem, 0, len(pairs)/2)
	for i := 0; i+1 < len(pairs); i += 2 {
		items = append(items, AskItem{Topic: pairs[i], Question: pairs[i+1], Default: "dflt"})
	}
	return items
}

// newAsks wires an Asks with an interactive flag and scripted input lines.
func newAsks(interactive bool, in ...string) (*Asks, *AskGate, *bytes.Buffer) {
	var out bytes.Buffer
	gate := &AskGate{}
	var mu sync.Mutex
	return NewAsks(&out, &sliceLines{lines: in}, interactive, gate, &mu), gate, &out
}

func TestAskGateStageA(t *testing.T) {
	t.Parallel()

	t.Run("refuses without a write attempt", func(t *testing.T) {
		asks, _, _ := newAsks(true)
		_, err := asks.Ask(context.Background(), askItems("accounts", "credentials?"))
		require.Error(t, err)
		assert.Contains(t, err.Error(), "write a draft")
	})

	t.Run("refuses when no topic is open", func(t *testing.T) {
		asks, gate, _ := newAsks(true)
		gate.NoteWriteAttempt([]string{"accounts"})
		_, err := asks.Ask(context.Background(), askItems("intentional", "weaknesses?"))
		require.Error(t, err)
		assert.Contains(t, err.Error(), "no item topic is open")
		assert.Contains(t, err.Error(), "accounts")
	})

	t.Run("filters topics outside the open set", func(t *testing.T) {
		asks, gate, _ := newAsks(true, "admin creds")
		gate.NoteWriteAttempt([]string{"accounts"})
		text, err := asks.Ask(context.Background(), askItems("description", "what app?", "accounts", "credentials?"))
		require.NoError(t, err)
		assert.Contains(t, text, "[accounts] admin creds")
		assert.NotContains(t, text, "[description]")
	})

	t.Run("round is spent after one ask", func(t *testing.T) {
		asks, gate, _ := newAsks(true, "admin creds")
		gate.NoteWriteAttempt([]string{"accounts"})
		_, err := asks.Ask(context.Background(), askItems("accounts", "credentials?"))
		require.NoError(t, err)
		_, err = asks.Ask(context.Background(), askItems("accounts", "more?"))
		require.Error(t, err)
		assert.Contains(t, err.Error(), "Stage A ask_user round is already spent")
	})
}

func TestAskGateStageB(t *testing.T) {
	t.Parallel()

	t.Run("substrate never asks", func(t *testing.T) {
		asks, gate, _ := newAsks(true)
		gate.BeginStageB(bringup.FailureSubstrate)
		_, err := asks.Ask(context.Background(), askItems("credentials", "which?"))
		require.Error(t, err)
		assert.Contains(t, err.Error(), "never becomes a question")
	})

	t.Run("unknown never asks", func(t *testing.T) {
		asks, gate, _ := newAsks(true)
		gate.BeginStageB(bringup.FailureUnknown)
		_, err := asks.Ask(context.Background(), askItems("credentials", "which?"))
		require.Error(t, err)
		assert.Contains(t, err.Error(), "never becomes a question")
	})

	t.Run("health asks once", func(t *testing.T) {
		asks, gate, _ := newAsks(true, "the real URL is /api/health")
		gate.BeginStageB(bringup.FailureHealth)
		text, err := asks.Ask(context.Background(), askItems("health", "which URL?"))
		require.NoError(t, err)
		assert.Contains(t, text, "the real URL is /api/health")
		_, err = asks.Ask(context.Background(), askItems("health", "which URL?"))
		require.Error(t, err)
		assert.Contains(t, err.Error(), "Stage B ask_user round is already spent")
	})

	t.Run("warmup and start allowed", func(t *testing.T) {
		for _, kind := range []bringup.FailureKind{bringup.FailureWarmup, bringup.FailureStart} {
			asks, gate, _ := newAsks(true, "it is in the vault")
			gate.BeginStageB(kind)
			_, err := asks.Ask(context.Background(), askItems("credentials", "missing secret?"))
			require.NoError(t, err)
			gate.EndStageB()
		}
	})

	t.Run("disarm restores stage a rules", func(t *testing.T) {
		asks, gate, _ := newAsks(true)
		gate.BeginStageB(bringup.FailureHealth)
		gate.EndStageB()
		_, err := asks.Ask(context.Background(), askItems("accounts", "credentials?"))
		require.Error(t, err)
		assert.Contains(t, err.Error(), "write a draft")
	})
}

func TestAsksUnattended(t *testing.T) {
	t.Parallel()
	asks, gate, _ := newAsks(false, "")
	gate.NoteWriteAttempt([]string{"accounts"})
	_, err := asks.Ask(context.Background(), askItems("accounts", "credentials?"))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "no terminal")
}

func TestAsksRendering(t *testing.T) {
	t.Parallel()

	t.Run("numbered items with options", func(t *testing.T) {
		var out bytes.Buffer
		gate := &AskGate{}
		gate.NoteWriteAttempt([]string{"accounts"})
		var mu sync.Mutex
		asks := NewAsks(&out, &sliceLines{lines: []string{"admin/admin"}}, true, gate, &mu)
		_, err := asks.Ask(context.Background(), []AskItem{{
			Topic:    "accounts",
			Question: "which credentials?",
			Options:  []string{"admin/user", "admin/admin"},
			Default:  "admin/admin",
		}})
		require.NoError(t, err)
		rendered := out.String()
		assert.Contains(t, rendered, " 1. [accounts] which credentials?")
		assert.Contains(t, rendered, "options: admin/user | admin/admin")
		assert.Contains(t, rendered, "default: admin/admin")
	})

	t.Run("defaults keyword accepts all", func(t *testing.T) {
		var out bytes.Buffer
		gate := &AskGate{}
		gate.NoteWriteAttempt([]string{"accounts", "health"})
		var mu sync.Mutex
		asks := NewAsks(&out, &sliceLines{lines: []string{"defaults"}}, true, gate, &mu)
		text, err := asks.Ask(context.Background(), askItems("accounts", "credentials?", "health", "which URL?"))
		require.NoError(t, err)
		assert.Contains(t, text, "1. [accounts] dflt")
		assert.Contains(t, text, "2. [health] dflt")
	})

	t.Run("eof after an answer takes defaults", func(t *testing.T) {
		asks, gate, _ := newAsks(true, "my answer")
		gate.NoteWriteAttempt([]string{"accounts", "health"})
		text, err := asks.Ask(context.Background(), askItems("accounts", "credentials?", "health", "which URL?"))
		require.NoError(t, err)
		assert.Contains(t, text, "1. [accounts] my answer")
		assert.Contains(t, text, "2. [health] dflt")
	})

	t.Run("eof before any answer rolls back", func(t *testing.T) {
		var out bytes.Buffer
		gate := &AskGate{}
		gate.NoteWriteAttempt([]string{"accounts"})
		var mu sync.Mutex
		asks := NewAsks(&out, &sliceLines{}, true, gate, &mu)
		_, err := asks.Ask(context.Background(), askItems("accounts", "credentials?"))
		require.Error(t, err)
		// the round was not burned, a retry with input goes through
		retry := NewAsks(&out, &sliceLines{lines: []string{"retry answer"}}, true, gate, &mu)
		text, err := retry.Ask(context.Background(), askItems("accounts", "credentials?"))
		require.NoError(t, err)
		assert.Contains(t, text, "retry answer")
	})
}

func TestAskGateCheckReservesStageAware(t *testing.T) {
	t.Parallel()
	gate := &AskGate{}
	gate.NoteWriteAttempt([]string{"accounts"})

	// Check itself reserves the round
	_, err := gate.Check(askItems("accounts", "q"))
	require.NoError(t, err)
	_, err = gate.Check(askItems("accounts", "q"))
	require.Error(t, err)

	// rollback frees the reservation for a failed interaction
	gate.Rollback()
	_, err = gate.Check(askItems("accounts", "q"))
	require.NoError(t, err)

	gate.BeginStageB(bringup.FailureHealth)
	_, err = gate.Check(askItems("anything", "q"))
	require.NoError(t, err)
	_, err = gate.Check(askItems("anything", "q"))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "Stage B ask_user round is already spent")
	gate.Rollback()
	_, err = gate.Check(askItems("anything", "q"))
	require.NoError(t, err)
}

func TestAskItemValidation(t *testing.T) {
	t.Parallel()
	ts := newTestSession(t)
	ts.writeDraft(t, minimalLabdef)

	res := ts.call("ask_user", `{"items":[]}`)
	assert.True(t, res.IsError)
	assert.Contains(t, res.Text, "at least one item")

	res = ts.call("ask_user", `{"items":[
		{"topic":"accounts","question":"a"},{"topic":"accounts","question":"b"},
		{"topic":"accounts","question":"c"},{"topic":"accounts","question":"d"},
		{"topic":"accounts","question":"e"},{"topic":"accounts","question":"f"}]}`)
	assert.True(t, res.IsError)
	assert.Contains(t, res.Text, "at most 5 items")

	res = ts.call("ask_user", `{"items":[{"topic":"","question":"x"}]}`)
	assert.True(t, res.IsError)
	assert.Contains(t, res.Text, "needs topic and question")
}
