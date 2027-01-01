package cli

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/go-appsec/sectool-agents/secagent/findings"
	"github.com/go-appsec/sectool-agents/seclab/pkg/box/boxtest"
	"github.com/go-appsec/sectool-agents/seclab/pkg/bringup"
	"github.com/go-appsec/sectool-agents/seclab/pkg/labdef"
	"github.com/go-appsec/sectool-agents/seclab/pkg/logx"
	"github.com/go-appsec/sectool-agents/seclab/pkg/operator"
	"github.com/go-appsec/sectool-agents/seclab/pkg/runstate"
)

func TestDumpUnvalidatedWritesPending(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	candidates := findings.NewCandidatePool()
	candidates.Add(findings.AddInput{WorkerID: 1, Title: "unvalidated note", Endpoint: "GET /a"})
	writer, err := findings.NewFindingWriter(filepath.Join(dir, "findings"))
	require.NoError(t, err)

	// A nil merger is the stalled-merge case: the pending dump must not
	// wait behind it.
	dumpUnvalidated(nil, writer, candidates, logx.WriterLogger{Writer: &assertNoop{}})

	paths, err := filepath.Glob(filepath.Join(dir, "findings", "unvalidated-*.md"))
	require.NoError(t, err)
	assert.Len(t, paths, 1, "the pending candidate is written without a merge wait")
}

// assertNoop is nothing; the writer logger only needs a destination.
type assertNoop struct{}

func (*assertNoop) Write(p []byte) (int, error) { return len(p), nil }

func TestWireOperatorWiresReapplyMutations(t *testing.T) {
	t.Parallel()

	fake := boxtest.NewFakeBox()
	ledger := runstate.NewLedger(t.TempDir())
	ledger.Append(runstate.Entry{
		ID:     "w1",
		Tier:   operator.TierWeakening,
		Op:     string(operator.OpSetEnv),
		Scope:  "app",
		Env:    map[string]string{"K": "v"},
		Active: true,
	})

	ex := &bringup.Executor{
		Box:         fake,
		Def:         &labdef.Definition{Start: labdef.Start{Compose: "compose.yaml", Project: "proj"}},
		RecreateBox: func(context.Context) error { return nil },
	}
	op := operator.NewExecutor(fake, ledger, "proj", "compose.yaml")
	wireOperator(ex, op)

	require.NotNil(t, ex.ReapplyMutations, "the recreate hook must be wired")
	require.NotNil(t, op.BringUp)

	// The hook re-applies the active entry through the same box.
	require.NoError(t, ex.ReapplyMutations(t.Context()))
}
