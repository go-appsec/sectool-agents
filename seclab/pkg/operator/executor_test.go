package operator

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/go-analyze/bulk"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/go-appsec/sectool-agents/seclab/pkg/box"
	"github.com/go-appsec/sectool-agents/seclab/pkg/box/boxtest"
	"github.com/go-appsec/sectool-agents/seclab/pkg/runstate"
)

// newTestExecutor wires an Executor against a FakeBox and a fresh ledger.
func newTestExecutor(t *testing.T) (*Executor, *boxtest.FakeBox, *runstate.Ledger) {
	t.Helper()
	fake := boxtest.NewFakeBox()
	dir := t.TempDir()
	ledger := runstate.NewLedger(dir)
	require.NoError(t, ledger.Save())
	ex := &Executor{
		Box:         fake,
		Ledger:      ledger,
		Project:     "proj",
		ComposeBase: "compose.yaml",
		Queue:       &Queue{},
	}
	return ex, fake, ledger
}

// op builds a Request with JSON args.
func op(kind Op, requester string, args any) Request {
	raw, err := json.Marshal(args)
	if err != nil {
		panic(err)
	}
	return Request{Kind: kind, Args: raw, Reason: "testing", Requester: requester, Tier: TierWeakening}
}

func TestEnqueueMintsTickets(t *testing.T) {
	t.Parallel()

	q := &Queue{}
	t1, err := q.Enqueue(Request{Kind: OpSetEnv, Args: json.RawMessage(`{"service":"app","env":{"K":"v"}}`)})
	require.NoError(t, err)
	t2, err := q.Enqueue(Request{Kind: OpRestartService, Args: json.RawMessage(`{"service":"app"}`)})
	require.NoError(t, err)
	assert.Equal(t, "m001", t1)
	assert.Equal(t, "m002", t2)
	assert.Equal(t, 2, q.Len())
	assert.Equal(t, t1, q.Pending()[0].Ticket)
}

func TestEnqueueRejectsUnknownOp(t *testing.T) {
	t.Parallel()

	q := &Queue{}
	_, err := q.Enqueue(Request{Kind: Op("rm_rf"), Args: json.RawMessage(`{}`)})
	require.Error(t, err)
	assert.Equal(t, 0, q.Len())

	_, err = q.Enqueue(Request{Kind: OpSetEnv, Tier: "chaotic", Args: json.RawMessage(`{}`)})
	require.Error(t, err)
}

func TestDrainOrderAndClear(t *testing.T) {
	t.Parallel()

	ex, fake, _ := newTestExecutor(t)
	q := &Queue{}
	_, err := q.Enqueue(Request{Kind: OpRestartService, Args: json.RawMessage(`{"service":"app"}`)})
	require.NoError(t, err)
	_, err = q.Enqueue(Request{Kind: OpRunInService, Args: json.RawMessage(`{"service":"app","cmd":"echo hi"}`)})
	require.NoError(t, err)

	results := q.Drain(t.Context(), ex, -1)
	require.Len(t, results, 2)
	assert.True(t, results[0].OK)
	assert.True(t, results[1].OK)
	assert.Equal(t, "m001", results[0].Request.Ticket)
	assert.Equal(t, "m002", results[1].Request.Ticket)
	assert.Equal(t, 0, q.Len())

	records := fake.ExecRecords()
	require.Len(t, records, 2)
	assert.Contains(t, records[0], "docker compose -f 'compose.yaml' -f 'seclab-mutation.yaml' -p 'proj' restart 'app'")
	assert.Contains(t, records[1], "docker compose -f 'compose.yaml' -f 'seclab-mutation.yaml' -p 'proj' exec -T 'app' sh -c 'echo hi'")
}

func TestDrainStopsOnContextCancel(t *testing.T) {
	t.Parallel()

	ex, _, _ := newTestExecutor(t)
	q := &Queue{}
	for i := 0; i < 3; i++ {
		_, err := q.Enqueue(Request{Kind: OpRestartService, Args: json.RawMessage(`{"service":"app"}`)})
		require.NoError(t, err)
	}

	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	results := q.Drain(ctx, ex, 0)
	assert.Empty(t, results)
	assert.Equal(t, 3, q.Len(), "cancelled drain requeues everything")
}

func TestSetEnvAppliesAndLedgers(t *testing.T) {
	t.Parallel()

	ex, fake, ledger := newTestExecutor(t)
	res := ex.Apply(t.Context(), op(OpSetEnv, "role:worker-1", setEnvArgs{
		Service: "app",
		Env:     map[string]string{"APP_DEBUG": "1"},
	}))
	require.True(t, res.OK, res.Err)

	// The mutation override file was pushed and compose up ran.
	require.Len(t, fake.PushedFiles, 1)
	for remote := range fake.PushedFiles {
		assert.Equal(t, "/lab/src/seclab-mutation.yaml", remote)
	}
	content := string(fake.PushedFiles["/lab/src/seclab-mutation.yaml"])
	assert.Contains(t, content, "APP_DEBUG: \"1\"")
	assert.Contains(t, content, "app:")

	active := ledger.Active()
	require.Len(t, active, 1)
	assert.Equal(t, "mut-001", active[0].ID)
	assert.Equal(t, TierWeakening, active[0].Tier)
	assert.Equal(t, "app", active[0].Scope)
	assert.Equal(t, string(OpSetEnv), active[0].Op)
	assert.Equal(t, map[string]string{"APP_DEBUG": "1"}, active[0].Env)
	assert.True(t, active[0].Active)
}

func TestSetEnvRollsBackOnComposeFailure(t *testing.T) {
	t.Parallel()

	ex, fake, ledger := newTestExecutor(t)

	res := ex.Apply(t.Context(), op(OpSetEnv, "role:worker-1", setEnvArgs{
		Service: "app",
		Env:     map[string]string{"A": "1"},
	}))
	require.True(t, res.OK)

	// Second apply fails: the compose up returns non-zero.
	fake.ScriptFunc = func(cmd string) (boxtest.ScriptedExec, bool) {
		if strings.Contains(cmd, "docker compose") && strings.Contains(cmd, "up") {
			return boxtest.ScriptedExec{Stderr: "compose exploded", ExitCode: 1}, true
		}
		return boxtest.ScriptedExec{}, false
	}
	res = ex.Apply(t.Context(), op(OpSetEnv, "role:worker-2", setEnvArgs{
		Service: "app",
		Env:     map[string]string{"B": "2"},
	}))
	assert.False(t, res.OK)
	assert.Contains(t, res.Err, "compose exploded")

	active := ledger.Active()
	require.Len(t, active, 1, "failed mutation is rolled back")
	assert.Equal(t, map[string]string{"A": "1"}, active[0].Env)

	// The rollback re-render pushed a file with only the surviving entry.
	content := string(fake.PushedFiles["/lab/src/seclab-mutation.yaml"])
	assert.Contains(t, content, "A: \"1\"")
	assert.NotContains(t, content, "B: \"2\"")
}

func TestRevertIntentionalDeactivates(t *testing.T) {
	t.Parallel()

	ex, fake, ledger := newTestExecutor(t)
	res := ex.Apply(t.Context(), op(OpSetEnv, "role:worker-1", setEnvArgs{
		Service: "app", Env: map[string]string{"APP_DEBUG": "1"},
	}))
	require.True(t, res.OK)

	res = ex.Apply(t.Context(), Request{
		Kind:   OpRevertIntentional,
		Args:   json.RawMessage(`{"id":"mut-001"}`),
		Reason: "done probing",
	})
	require.True(t, res.OK, res.Err)
	assert.Empty(t, ledger.Active())

	content := string(fake.PushedFiles["/lab/src/seclab-mutation.yaml"])
	assert.NotContains(t, content, "APP_DEBUG")
}

func TestRevertUnknownAndBaseline(t *testing.T) {
	t.Parallel()

	ex, _, ledger := newTestExecutor(t)
	ledger.Append(runstate.Entry{ID: "base", Tier: TierBaseline, Active: true})

	res := ex.Apply(t.Context(), Request{Kind: OpRevertIntentional, Args: json.RawMessage(`{"id":"nope"}`)})
	assert.False(t, res.OK)
	assert.Contains(t, res.Err, "no ledger entry")

	res = ex.Apply(t.Context(), Request{Kind: OpRevertIntentional, Args: json.RawMessage(`{"id":"base"}`)})
	assert.False(t, res.OK)
	assert.Contains(t, res.Err, "baseline tier")
}

func TestRevertEgressRestoresBootMode(t *testing.T) {
	t.Parallel()

	ex, fake, ledger := newTestExecutor(t)
	ex.Policy = recordingPolicy{fake: fake}
	ex.Run = runstate.NewRun(t.TempDir())
	ex.Run.NetworkMode = "isolate"
	require.NoError(t, ex.Run.Save())

	res := ex.Apply(t.Context(), Request{Kind: OpCutEgress, Reason: "contain"})
	require.True(t, res.OK, res.Err)
	assert.Equal(t, "isolate", ex.Run.NetworkMode)

	res = ex.Apply(t.Context(), Request{Kind: OpOpenEgress, Reason: "reach the IdP"})
	require.True(t, res.OK, res.Err)
	assert.Equal(t, "open", ex.Run.NetworkMode)
	assert.Len(t, bulk.SliceFilter(func(e runstate.Entry) bool { return e.Active }, ledger.Active()), 1,
		"only one egress entry stays active")

	opened := slices.IndexFunc(ledger.Entries, func(e runstate.Entry) bool { return Op(e.Op) == OpOpenEgress && e.Active })
	require.GreaterOrEqual(t, opened, 0)
	res = ex.Apply(t.Context(), Request{Kind: OpRevertIntentional, Args: json.RawMessage(`{"id":"` + ledger.Entries[opened].ID + `"}`)})
	require.True(t, res.OK, res.Err)
	assert.Empty(t, ledger.Active())
	assert.Equal(t, "isolate", ex.Run.NetworkMode, "the revert returns to the boot mode")
	applied := fake.AppliedPolicies()
	require.NotEmpty(t, applied)
	assert.Equal(t, box.NetCut, applied[len(applied)-1].Phase, "the standing post-bring-up cut was re-applied")
}

func TestCutAfterOpenUnderIsolate(t *testing.T) {
	t.Parallel()

	ex, fake, ledger := newTestExecutor(t)
	ex.Policy = recordingPolicy{fake: fake}
	ex.Run = runstate.NewRun(t.TempDir())
	ex.Run.NetworkMode = "isolate"
	require.NoError(t, ex.Run.Save())

	// The boot mode, not the live state, guards the ops: under isolate
	// egress can be opened and then re-closed through the vocabulary.
	_, err := ex.Queue.Enqueue(Request{Kind: OpOpenEgress, Args: json.RawMessage(`{}`), Reason: "reach the IdP", Requester: "worker", Tier: TierWeakening})
	require.NoError(t, err)
	_, err = ex.Queue.Enqueue(Request{Kind: OpCutEgress, Args: json.RawMessage(`{}`), Reason: "contain again", Requester: "worker", Tier: TierWeakening})
	require.NoError(t, err)

	results := ex.Queue.Drain(t.Context(), ex, 5)
	require.Len(t, results, 2)
	for _, r := range results {
		assert.True(t, r.OK, r.Err)
	}
	policies := fake.AppliedPolicies()
	require.Len(t, policies, 2)
	assert.Equal(t, box.NetWarm, policies[0].Phase)
	assert.Equal(t, box.NetCut, policies[1].Phase, "the second op re-closed egress")
	assert.Equal(t, "isolate", ex.Run.NetworkMode)
	active := ledger.Active()
	require.Len(t, active, 1, "only the cut stays active")
	assert.Equal(t, string(OpCutEgress), active[0].Op)
}

func TestApplyIntentionalFromVocabulary(t *testing.T) {
	t.Parallel()

	ex, _, ledger := newTestExecutor(t)
	ex.Intentionals = []Intentional{{
		ID: "debug-flag", Tier: TierWeakening, Description: "debug on",
		Apply: Target{Op: OpSetEnv, Service: "app", Env: map[string]string{"APP_DEBUG": "true"}},
	}}

	res := ex.Apply(t.Context(), Request{Kind: OpApplyIntentional, Args: json.RawMessage(`{"id":"debug-flag"}`)})
	require.True(t, res.OK, res.Err)

	// The labdef entry is ledgered under its own id, not a mutation ticket.
	active := ledger.Active()
	require.Len(t, active, 1)
	assert.Equal(t, "debug-flag", active[0].ID)
	assert.Equal(t, TierWeakening, active[0].Tier)
}

func TestApplyIntentionalBaselineRejected(t *testing.T) {
	t.Parallel()

	ex, _, _ := newTestExecutor(t)
	ex.Intentionals = []Intentional{{
		ID: "base-entry", Tier: TierBaseline,
		Apply: Target{Op: OpSetEnv, Service: "app", Env: map[string]string{"X": "y"}},
	}}
	res := ex.Apply(t.Context(), Request{Kind: OpApplyIntentional, Args: json.RawMessage(`{"id":"base-entry"}`)})
	assert.False(t, res.OK)
	assert.Contains(t, res.Err, "baseline tier")
}

func TestInvalidArgsRejected(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name string
		req  Request
	}{
		{"set_env_missing_env", Request{Kind: OpSetEnv, Args: json.RawMessage(`{"service":"app"}`)}},
		{"restart_missing_service", Request{Kind: OpRestartService, Args: json.RawMessage(`{}`)}},
		{"scale_negative", Request{Kind: OpScaleService, Args: json.RawMessage(`{"service":"a","replicas":-1}`)}},
		{"patch_escape", Request{Kind: OpPatchFile, Args: json.RawMessage(`{"path":"../../etc/passwd","content":"x"}`)}},
		{"run_in_service_no_cmd", Request{Kind: OpRunInService, Args: json.RawMessage(`{"service":"a"}`)}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			ex, _, _ := newTestExecutor(t)
			res := ex.Apply(t.Context(), c.req)
			assert.False(t, res.OK)
			assert.NotEmpty(t, res.Err)
		})
	}
}

func TestPatchFileConfined(t *testing.T) {
	t.Parallel()

	ex, fake, _ := newTestExecutor(t)
	ex.BackupDir = filepath.Join(t.TempDir(), "patches")
	res := ex.Apply(t.Context(), op(OpPatchFile, "role:builder", patchArgs{
		Path:    "app/main.py",
		Content: "print('patched')",
	}))
	require.True(t, res.OK, res.Err)
	content, ok := fake.PushedFiles["/lab/src/app/main.py"]
	require.True(t, ok, "patched file pushed under /lab/src")
	assert.Equal(t, "print('patched')", string(content))
}

func TestEgressOps(t *testing.T) {
	t.Parallel()

	ex, fake, _ := newTestExecutor(t)
	ex.Policy = recordingPolicy{fake: fake}

	res := ex.Apply(t.Context(), Request{Kind: OpCutEgress, Args: json.RawMessage(`{}`)})
	require.True(t, res.OK, res.Err)
	res = ex.Apply(t.Context(), Request{Kind: OpOpenEgress, Args: json.RawMessage(`{}`)})
	require.True(t, res.OK, res.Err)

	policies := fake.AppliedPolicies()
	require.Len(t, policies, 2)
	assert.Equal(t, box.NetCut, policies[0].Phase)
	assert.Equal(t, box.NetWarm, policies[1].Phase)
}

func TestRecreateCallsReplayAndLedgersEvent(t *testing.T) {
	t.Parallel()

	ex, _, ledger := newTestExecutor(t)
	var recreates int
	ex.BringUp = fakeRecreator{fn: func(ctx context.Context) error {
		recreates++
		return nil
	}}

	res := ex.Apply(t.Context(), Request{Kind: OpRecreate, Args: json.RawMessage(`{}`)})
	require.True(t, res.OK, res.Err)
	assert.Equal(t, 1, recreates)
	require.Len(t, ledger.Entries, 1)
	assert.False(t, ledger.Entries[0].Active, "a recreate is an event, not a variant")
	assert.Equal(t, string(OpRecreate), ledger.Entries[0].Op)
}

func TestRecreateWithoutHookFails(t *testing.T) {
	t.Parallel()

	ex, _, _ := newTestExecutor(t)
	res := ex.Apply(t.Context(), Request{Kind: OpRecreate, Args: json.RawMessage(`{}`)})
	assert.False(t, res.OK)
	assert.Contains(t, res.Err, "replay hook")
}

func TestReapplyMutationsAfterReplay(t *testing.T) {
	t.Parallel()

	ex, fake, ledger := newTestExecutor(t)
	var recreates int
	ex.BringUp = fakeRecreator{fn: func(ctx context.Context) error {
		recreates++
		return nil
	}}
	require.True(t, ex.Apply(t.Context(), op(OpSetEnv, "role:worker-1",
		setEnvArgs{Service: "app", Env: map[string]string{"A": "1"}})).OK)

	require.NoError(t, ex.ReapplyMutations(t.Context()))
	assert.Equal(t, 0, recreates, "re-apply does not recreate")
	content := string(fake.PushedFiles["/lab/src/seclab-mutation.yaml"])
	assert.Contains(t, content, "A: \"1\"")
	assert.NotEmpty(t, ledger.Active())
}

func TestRestoreResetsLedgerAndVerifiesDigests(t *testing.T) {
	t.Parallel()

	ex, fake, ledger := newTestExecutor(t)
	var recreates int
	ex.BringUp = fakeRecreator{fn: func(ctx context.Context) error {
		recreates++
		// A real replay re-applies the baseline ledger entries.
		ledger.Append(runstate.Entry{ID: "base-1", Tier: TierBaseline, Active: true})
		return nil
	}}
	ex.Baseline = func() (BaselineSnapshot, error) {
		return BaselineSnapshot{
			Variant: "abc123",
			Containers: []ContainerDigest{
				{Name: "app-1", ImageDigest: "sha256:1111"},
			},
			LedgerEntries: []runstate.Entry{
				{ID: "base-1", Tier: TierBaseline, Active: true},
			},
		}, nil
	}
	// docker inspect returns the matching digest.
	fake.ScriptFunc = func(cmd string) (boxtest.ScriptedExec, bool) {
		if strings.HasPrefix(cmd, "docker inspect") {
			return boxtest.ScriptedExec{
				Stdout: `[{"RepoDigests":["sha256:1111"]}]`,
			}, true
		}
		return boxtest.ScriptedExec{}, false
	}

	// A mutation active before the restore.
	ledger.Append(runstate.Entry{ID: "mut-001", Tier: TierWeakening, Active: true})

	result, err := ex.Restore(t.Context())
	require.NoError(t, err)
	assert.Equal(t, "abc123", result.Variant)
	assert.Equal(t, 1, result.Containers)
	assert.Equal(t, 1, recreates, "the restore replays once")

	// Mutations deactivated, baseline entries kept.
	active := ledger.Active()
	require.Len(t, active, 1)
	assert.Equal(t, "base-1", active[0].ID)
}

func TestRestoreDigestDriftFails(t *testing.T) {
	t.Parallel()

	ex, fake, _ := newTestExecutor(t)
	ex.BringUp = fakeRecreator{fn: func(ctx context.Context) error { return nil }}
	ex.Baseline = func() (BaselineSnapshot, error) {
		return BaselineSnapshot{
			Variant:    "abc123",
			Containers: []ContainerDigest{{Name: "app-1", ImageDigest: "sha256:1111"}},
		}, nil
	}
	fake.ScriptFunc = func(cmd string) (boxtest.ScriptedExec, bool) {
		if strings.HasPrefix(cmd, "docker inspect") {
			return boxtest.ScriptedExec{
				Stdout: `[{"RepoDigests":["sha256:deadbeef"]}]`,
			}, true
		}
		return boxtest.ScriptedExec{}, false
	}

	_, err := ex.Restore(t.Context())
	require.Error(t, err)
	assert.Contains(t, err.Error(), "drifted from baseline")
}

func TestRestoreMissingContainerFails(t *testing.T) {
	t.Parallel()

	ex, fake, _ := newTestExecutor(t)
	ex.BringUp = fakeRecreator{fn: func(ctx context.Context) error { return nil }}
	ex.Baseline = func() (BaselineSnapshot, error) {
		return BaselineSnapshot{
			Variant:    "abc123",
			Containers: []ContainerDigest{{Name: "app-1", ImageDigest: "sha256:1111"}},
		}, nil
	}
	fake.ScriptFunc = func(cmd string) (boxtest.ScriptedExec, bool) {
		if strings.HasPrefix(cmd, "docker inspect") {
			return boxtest.ScriptedExec{Stderr: "no such object", ExitCode: 1}, true
		}
		return boxtest.ScriptedExec{}, false
	}

	_, err := ex.Restore(t.Context())
	require.Error(t, err)
	assert.Contains(t, err.Error(), "missing after restore")
}

func TestRestoreNeedsHooks(t *testing.T) {
	t.Parallel()

	ex, _, _ := newTestExecutor(t)
	_, err := ex.Restore(t.Context())
	require.Error(t, err)
	assert.Contains(t, err.Error(), "bring-up replay hook")

	ex.BringUp = fakeRecreator{fn: func(ctx context.Context) error { return nil }}
	_, err = ex.Restore(t.Context())
	require.Error(t, err)
	assert.Contains(t, err.Error(), "baseline loader")
}

func TestOutputCap(t *testing.T) {
	t.Parallel()

	long := strings.Repeat("x", ResultOutputCap+10)
	capped := capOutput(long)
	assert.Len(t, strings.TrimSuffix(capped, "\n... (truncated)"), ResultOutputCap)
	assert.True(t, strings.HasSuffix(capped, "... (truncated)"))

	exact := capOutput(long[:ResultOutputCap])
	assert.Len(t, exact, ResultOutputCap)
	assert.False(t, strings.HasSuffix(exact, "truncated"))
}

func TestGuestSourceRel(t *testing.T) {
	t.Parallel()

	rel, err := guestSourceRel("app/main.py")
	require.NoError(t, err)
	assert.Equal(t, "app/main.py", rel)

	for _, bad := range []string{"../escape", "/absolute", "", "."} {
		_, err := guestSourceRel(bad)
		assert.Error(t, err, bad)
	}
}

func TestRenderMutationOverrideDeterministic(t *testing.T) {
	t.Parallel()

	entries := []runstate.Entry{
		{Scope: "app", Op: string(OpSetEnv), Env: map[string]string{"B": "2", "A": "1"}},
		{Scope: "worker", Op: string(OpComposeOverride), Override: map[string]any{"command": "sleep 1"}},
	}
	first, err := renderMutationOverride(entries)
	require.NoError(t, err)
	second, err := renderMutationOverride(entries)
	require.NoError(t, err)
	assert.Equal(t, string(first), string(second))
	assert.Contains(t, string(first), "A: \"1\"")
	assert.Contains(t, string(first), "command: sleep 1")
}

// fakeRecreator records Recreate calls.
type fakeRecreator struct {
	fn func(ctx context.Context) error
}

func (f fakeRecreator) Recreate(ctx context.Context) error {
	if f.fn == nil {
		return errors.New("no scripted recreate")
	}
	return f.fn(ctx)
}

// recordingPolicy is an EgressPolicy that applies through the FakeBox so
// the net policy calls are recorded.
type recordingPolicy struct {
	fake *boxtest.FakeBox
}

func (p recordingPolicy) ApplyWarm(ctx context.Context, b box.BoxAPI) error {
	return b.ApplyNetPolicy(ctx, box.NetPolicy{Phase: box.NetWarm})
}

func (p recordingPolicy) ApplyCut(ctx context.Context, b box.BoxAPI) error {
	return b.ApplyNetPolicy(ctx, box.NetPolicy{Phase: box.NetCut})
}

func (recordingPolicy) BootMode() string { return "isolate" }

func TestEveryOpLedgered(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name    string
		kind    Op
		args    string
		wantOp  Op
		wantAct bool
		wantSub func(t *testing.T, e runstate.Entry)
	}{
		{
			name: "restart_service", kind: OpRestartService, args: `{"service":"app"}`,
			// A restart is an event, not a config: inactive entry, variant hash unchanged
			wantOp: OpRestartService, wantAct: false,
			wantSub: func(t *testing.T, e runstate.Entry) { t.Helper(); assert.Equal(t, "app", e.Scope) },
		},
		{
			name: "scale_service", kind: OpScaleService, args: `{"service":"app","replicas":3}`,
			wantOp: OpScaleService, wantAct: true,
			wantSub: func(t *testing.T, e runstate.Entry) { t.Helper(); assert.Equal(t, 3, e.Replicas) },
		},
		{
			name: "run_in_service", kind: OpRunInService, args: `{"service":"app","cmd":"id"}`,
			wantOp: OpRunInService, wantAct: true,
			wantSub: func(t *testing.T, e runstate.Entry) { t.Helper(); assert.Equal(t, "id", e.Cmd) },
		},
		{
			name: "cut_egress", kind: OpCutEgress, args: `{}`,
			wantOp: OpCutEgress, wantAct: true,
			wantSub: func(t *testing.T, e runstate.Entry) { t.Helper(); assert.Equal(t, "isolate", e.Mode) },
		},
		{
			name: "open_egress", kind: OpOpenEgress, args: `{}`,
			wantOp: OpOpenEgress, wantAct: true,
			wantSub: func(t *testing.T, e runstate.Entry) { t.Helper(); assert.Equal(t, "open", e.Mode) },
		},
		{
			name: "recreate", kind: OpRecreate, args: `{}`,
			wantOp: OpRecreate, wantAct: false,
			wantSub: func(t *testing.T, e runstate.Entry) { t.Helper(); assert.Empty(t, e.Scope) },
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ex, _, ledger := newTestExecutor(t)
			ex.Policy = fakeEgress{}
			ex.BringUp = recRecreate{}
			// A real run dir: egress ops save run.json, and it must not
			// land in the package directory.
			ex.Run = runstate.NewRun(t.TempDir())
			ex.Run.NetworkMode = "isolate"

			res := ex.Apply(t.Context(), Request{Kind: tc.kind, Args: json.RawMessage(tc.args), Reason: "test", Ticket: "t1"})
			require.True(t, res.OK, res.Err)
			entries := ledger.Entries
			require.Len(t, entries, 1, "every op appends exactly one entry")
			entry := entries[0]
			assert.Equal(t, "mut-t1", entry.ID)
			assert.Equal(t, string(tc.wantOp), entry.Op)
			assert.Equal(t, TierWeakening, entry.Tier)
			assert.Equal(t, "test", entry.Description)
			assert.Equal(t, tc.wantAct, entry.Active)
			tc.wantSub(t, entry)
		})
	}
}

func TestApplyEgressNilPolicy(t *testing.T) {
	t.Parallel()

	ex, _, ledger := newTestExecutor(t)
	res := ex.Apply(t.Context(), Request{Kind: OpCutEgress, Args: json.RawMessage(`{}`), Reason: "x"})
	assert.False(t, res.OK)
	assert.Contains(t, res.Err, "need a Policy")
	assert.Empty(t, ledger.Entries)
}

func TestPatchFileLedgerAndRevert(t *testing.T) {
	t.Parallel()

	ex, fake, ledger := newTestExecutor(t)
	ex.BackupDir = filepath.Join(t.TempDir(), "patches")
	// A modeled compose makes a service-name mistake fail instead of
	// succeeding vacuously: only "app" is a service here
	fake.ComposeModel = boxtest.NewComposeModel()
	fake.ComposeModel.Services["app"] = true
	fake.ComposeModel.RegisterFile("/lab/src/compose.yaml")

	// Pre-patch file exists in the guest: stat answers its mode, the SFTP
	// pull reads the seeded content
	fake.PushedFiles["/lab/src/app/main.py"] = []byte("original")
	fake.ScriptFunc = func(cmd string) (boxtest.ScriptedExec, bool) {
		if strings.HasPrefix(cmd, "test -e ") {
			return boxtest.ScriptedExec{Stdout: "644"}, true
		}
		return boxtest.ScriptedExec{}, false
	}

	before := ledger.VariantHash()
	res := ex.Apply(t.Context(), Request{
		Kind: OpPatchFile, Reason: "patch",
		Args: json.RawMessage(`{"path":"app/main.py","content":"patched"}`),
	})
	require.True(t, res.OK, res.Err)

	entries := ledger.Entries
	require.Len(t, entries, 1)
	entry := entries[0]
	assert.Equal(t, "/lab/src/app/main.py", entry.Path)
	assert.Equal(t, "patched", entry.Content)
	assert.NotEmpty(t, entry.Backup)
	after := ledger.VariantHash()
	assert.NotEqual(t, before, after, "a patched file is a lab variant")

	data, err := os.ReadFile(entry.Backup)
	require.NoError(t, err)
	assert.Equal(t, "original", string(data))

	// Revert restores the pre-patch content through the staged push.
	fake.ScriptFunc = nil
	fake.PushedFiles = map[string][]byte{}
	fake.PushedFiles["/lab/src/app/main.py"] = []byte("patched")
	res = ex.Apply(t.Context(), Request{Kind: OpRevertIntentional, Args: json.RawMessage(`{"id":"` + entry.ID + `"}`)})
	require.True(t, res.OK, res.Err)
	assert.Equal(t, []byte("original"), fake.PushedFiles["/lab/src/app/main.py"])
	assert.False(t, ledger.Entries[len(ledger.Entries)-1].Active)
}

// recRecreate is the Recreator test double.
type recRecreate struct{}

func (recRecreate) Recreate(context.Context) error { return nil }

// fakeEgress is the EgressPolicy test double (pkg/labdef cannot be
// imported here: it imports operator for the op vocabulary).
type fakeEgress struct{}

func (fakeEgress) ApplyWarm(context.Context, box.BoxAPI) error { return nil }
func (fakeEgress) ApplyCut(context.Context, box.BoxAPI) error  { return nil }
func (fakeEgress) BootMode() string                            { return "isolate" }

func TestEntriesSinceAndRecreateEvents(t *testing.T) {
	t.Parallel()

	ex, _, _ := newTestExecutor(t)
	ex.Ledger.Append(runstate.Entry{ID: "old", Tier: TierWeakening, Op: string(OpSetEnv), Scope: "app", Active: true, AppliedIteration: 1})
	ex.Ledger.Append(runstate.Entry{ID: "new", Tier: TierWeakening, Op: string(OpSetEnv), Scope: "app", Active: true, AppliedIteration: 2})
	ex.Ledger.Append(runstate.Entry{ID: "rec", Tier: TierWeakening, Op: string(OpRecreate), Active: false, AppliedIteration: 2})
	ex.Ledger.Append(runstate.Entry{ID: "rec-old", Tier: TierWeakening, Op: string(OpRecreate), Active: false, AppliedIteration: 1})

	since := ex.EntriesSince(1)
	// EntriesSince is inclusive: entries applied in the given iteration or later
	assert.Equal(t, []string{"old", "new"}, idsOf(since))

	// Recreate events report the iteration they happened in: the context
	// block for iteration N asks for N-1
	assert.Equal(t, []string{"rec-old"}, idsOf(ex.RecreateEventsSince(1)))
	assert.Equal(t, []string{"rec"}, idsOf(ex.RecreateEventsSince(2)))
}

func idsOf(entries []runstate.Entry) []string {
	out := make([]string, 0, len(entries))
	for _, e := range entries {
		out = append(out, e.ID)
	}
	return out
}

func TestWriteGuestFileModeSkipsDirChmod(t *testing.T) {
	t.Parallel()

	ex, fake, _ := newTestExecutor(t)
	require.NoError(t, ex.writeGuestFileMode(t.Context(), "/lab/src/app/main.py", []byte("patched"), "0600"))

	for _, rec := range fake.ExecRecords() {
		if strings.HasPrefix(rec, "exec_sudo:chmod") {
			assert.NotContains(t, rec, "'/lab/src/app'",
				"chmod must never target the parent directory: it breaks directory traversal")
		}
	}
	assert.True(t, slices.ContainsFunc(fake.ExecRecords(), func(rec string) bool {
		return rec == "exec_sudo:chmod 0600 '/lab/src/app/main.py'"
	}), "the file itself keeps the requested mode")
}

func TestRestoreRecordsEvent(t *testing.T) {
	t.Parallel()

	ex, fake, ledger := newTestExecutor(t)
	ex.BringUp = fakeRecreator{fn: func(ctx context.Context) error { return nil }}
	ex.Baseline = func() (BaselineSnapshot, error) {
		return BaselineSnapshot{
			Variant: "abc123",
			Containers: []ContainerDigest{
				{Name: "app-1", ImageDigest: "sha256:1111"},
			},
		}, nil
	}
	fake.ScriptFunc = func(cmd string) (boxtest.ScriptedExec, bool) {
		if strings.HasPrefix(cmd, "docker inspect") {
			return boxtest.ScriptedExec{Stdout: `[{"RepoDigests":["sha256:1111"]}]`}, true
		}
		return boxtest.ScriptedExec{}, false
	}
	ex.Iteration = 3

	_, err := ex.Restore(t.Context())
	require.NoError(t, err)

	events := ex.RecreateEventsSince(3)
	require.Len(t, events, 1)
	assert.Contains(t, events[0].ID, "res-")
	assert.Equal(t, string(OpRecreate), events[0].Op)
	assert.False(t, events[0].Active)
	assert.Equal(t, 3, events[0].AppliedIteration)
	assert.NotEmpty(t, ledger.Snapshot())
}

func TestApplyRecordsElapsed(t *testing.T) {
	t.Parallel()

	ex, _, _ := newTestExecutor(t)
	res := ex.Apply(t.Context(), Request{Kind: OpRestartService, Args: json.RawMessage(`{"service":"app"}`), Reason: "test"})
	require.True(t, res.OK, res.Err)
	assert.Positive(t, res.Elapsed, "the defer lands on the returned value")
}
