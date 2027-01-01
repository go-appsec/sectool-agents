package operator

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/go-appsec/sectool-agents/seclab/pkg/box"
	"github.com/go-appsec/sectool-agents/seclab/pkg/box/boxtest"
	"github.com/go-appsec/sectool-agents/seclab/pkg/runstate"
)

func TestDrainLimitZeroRejectsAll(t *testing.T) {
	t.Parallel()

	ex, _, _ := newTestExecutor(t)
	q := &Queue{}
	_, err := q.Enqueue(Request{Kind: OpRestartService, Args: json.RawMessage(`{"service":"app"}`), Tier: TierWeakening})
	require.NoError(t, err)
	_, err = q.Enqueue(Request{Kind: OpRestartService, Args: json.RawMessage(`{"service":"app"}`), Tier: TierWeakening})
	require.NoError(t, err)

	results := q.Drain(t.Context(), ex, 0)
	require.Len(t, results, 2)
	for _, r := range results {
		assert.False(t, r.OK)
		assert.True(t, r.Rejected, "budget rejections are flagged, not string-matched")
		assert.Contains(t, r.Err, "mutation budget exhausted")
		assert.Zero(t, r.Elapsed, "a rejected op was never attempted")
	}
	assert.Equal(t, 0, q.Len(), "rejected ops drop from the queue")
}

func TestNewExecutorSeedsLedgerSequences(t *testing.T) {
	t.Parallel()

	_, _, ledger := newTestExecutor(t)
	ledger.Append(runstate.Entry{ID: "mut-007", Op: string(OpSetEnv), Active: true})
	ledger.Append(runstate.Entry{ID: "res-003", Op: string(OpRecreate)})
	ledger.Append(runstate.Entry{ID: "base-1", Tier: TierBaseline, Active: true})

	seeded := NewExecutor(boxtest.NewFakeBox(), ledger, "proj", "compose.yaml")
	assert.Equal(t, "mut-008", seeded.mutationID(Request{}), "the next mutation id clears the ledger's highest")
	assert.Equal(t, 3, seeded.restoreSeq, "the restore sequence seeds too")
	assert.Equal(t, 0, seeded.Queue.Len(), "a fresh queue")
}

func TestDrainNegativeUnlimited(t *testing.T) {
	t.Parallel()

	ex, _, _ := newTestExecutor(t)
	q := &Queue{}
	for range 3 {
		_, err := q.Enqueue(Request{Kind: OpRestartService, Args: json.RawMessage(`{"service":"app"}`), Tier: TierWeakening})
		require.NoError(t, err)
	}

	results := q.Drain(t.Context(), ex, -1)
	require.Len(t, results, 3)
	for _, r := range results {
		assert.True(t, r.OK, r.Err)
	}
}

func TestDrainCountsFailedOps(t *testing.T) {
	t.Parallel()

	// A failing op still consumes a drain slot, the run budget counts only ok results
	ex, _, _ := newTestExecutor(t)
	ex.Box = failingOnceBox{next: ex.Box}
	q := &Queue{}
	_, err := q.Enqueue(Request{Kind: OpRestartService, Args: json.RawMessage(`{"service":"app"}`), Tier: TierWeakening})
	require.NoError(t, err)

	results := q.Drain(t.Context(), ex, 1)
	require.Len(t, results, 1)
	assert.False(t, results[0].OK)
}

// failingOnceBox fails the first exec, exercising the failed-op path.
type failingOnceBox struct {
	next boxBoxAPI
}

// boxBoxAPI is the surface the wrapper delegates to the next box.
type boxBoxAPI = box.BoxAPI

func (f failingOnceBox) Exec(ctx context.Context, cmd string) (box.ExecResult, error) {
	return box.ExecResult{ExitCode: 1, Stderr: "injected"}, nil
}

func (f failingOnceBox) ExecSudo(ctx context.Context, cmd string) (box.ExecResult, error) {
	return box.ExecResult{ExitCode: 1, Stderr: "injected"}, nil
}

func (f failingOnceBox) PushFile(ctx context.Context, local, remote string, mode uint32) error {
	return f.next.PushFile(ctx, local, remote, mode)
}

func (f failingOnceBox) PullFile(ctx context.Context, remote, local string) error {
	return f.next.PullFile(ctx, remote, local)
}

func (f failingOnceBox) Forward(ctx context.Context, guestAddr string, guestPort int) (int, error) {
	return f.next.Forward(ctx, guestAddr, guestPort)
}

func (f failingOnceBox) CloseForward(localPort int) error {
	return f.next.CloseForward(localPort)
}

func (f failingOnceBox) ApplyNetPolicy(ctx context.Context, p box.NetPolicy) error {
	return f.next.ApplyNetPolicy(ctx, p)
}

func TestEnqueueRejectsBaselineTier(t *testing.T) {
	t.Parallel()

	q := &Queue{}
	_, err := q.Enqueue(Request{Kind: OpSetEnv, Tier: TierBaseline, Args: json.RawMessage(`{"service":"app","env":{"K":"v"}}`)})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "baseline tier is labdef-only")
}

func TestEnqueueRejectsBadArgs(t *testing.T) {
	t.Parallel()

	q := &Queue{}
	_, err := q.Enqueue(Request{Kind: OpSetEnv, Args: json.RawMessage(`{}`), Tier: TierWeakening})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "set_env needs service and env")

	_, err = q.Enqueue(Request{Kind: OpPatchFile, Args: json.RawMessage(`{"path":"../escape","content":"x"}`), Tier: TierWeakening})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "must stay under")
}
