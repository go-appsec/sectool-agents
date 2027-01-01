package bringup

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/go-appsec/sectool-agents/seclab/pkg/runstate"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestBaselineCapturesSnapshot(t *testing.T) {
	t.Parallel()

	env := newTestEnv(t, nil)
	env.runExec(t)

	baseline, err := LoadBaseline(env.runDir)
	require.NoError(t, err)

	assert.Equal(t, "myapp", baseline.Project)
	assert.NotEmpty(t, baseline.CapturedAt)
	assert.NotEmpty(t, baseline.Variant)
	assert.Equal(t, env.ex.State.Variant, baseline.Variant)

	require.Len(t, baseline.Containers, 1)
	container := baseline.Containers[0]
	assert.Equal(t, "myapp-app-1", container.Name)
	assert.Equal(t, "myapp@sha256:abc123", container.ImageDigest, "digest recorded for the ledger")
	assert.Equal(t, []string{"PATH=/usr/bin"}, container.Env)
	require.Len(t, container.Mounts, 1)
	assert.Equal(t, "app-data", container.Mounts[0].Source)
	assert.Equal(t, map[string]string{"edge": "172.21.0.2"}, container.Networks)

	assert.Equal(t, []string{"app-data"}, baseline.Volumes)
	require.NotEmpty(t, baseline.LedgerEntries)
	assert.Equal(t, "debug-flag", baseline.LedgerEntries[0].ID)
}

func TestBaselineSnapshotStable(t *testing.T) {
	t.Parallel()

	env := newTestEnv(t, nil)
	first, err := env.ex.captureBaseline(t.Context(), &stepLog{})
	require.NoError(t, err)
	second, err := env.ex.captureBaseline(t.Context(), &stepLog{})
	require.NoError(t, err)

	// Same inputs, identical snapshot (timestamps aside).
	first.CapturedAt = ""
	second.CapturedAt = ""
	assert.Equal(t, first, second)
}

func TestBaselineFileIsPrivate(t *testing.T) {
	t.Parallel()

	env := newTestEnv(t, nil)
	env.runExec(t)

	info, err := os.Stat(filepath.Join(env.runDir, "baseline.json"))
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o600), info.Mode().Perm(), "container env can hold secrets")
}

func TestBaselineOnlyBaselineTierApplied(t *testing.T) {
	t.Parallel()

	env := newTestEnv(t, nil)
	entries := baselineEntries(env.def)
	require.Len(t, entries, 1)
	assert.Equal(t, "debug-flag", entries[0].ID)
	assert.Equal(t, "baseline", entries[0].Tier)
	assert.Equal(t, map[string]string{"APP_DEBUG": "true"}, entries[0].Env)
	assert.True(t, entries[0].Active)
}

func TestApplyIntentionalRejectsUnsupportedOp(t *testing.T) {
	t.Parallel()

	env := newTestEnv(t, nil)
	err := env.ex.applyIntentional(t.Context(), &stepLog{}, []runstate.Entry{{
		ID: "x", Op: "restart_service", Scope: "app", Active: true,
	}})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "not applied during bring-up")
}

func TestApplyIntentionalIdempotentWithinRun(t *testing.T) {
	t.Parallel()

	env := newTestEnv(t, nil)
	env.ex.reset()
	entry := runstate.Entry{
		ID: "flag", Op: "set_env", Scope: "app",
		Env: map[string]string{"K": "v"}, Active: true,
	}
	require.NoError(t, env.ex.applyIntentional(t.Context(), &stepLog{}, []runstate.Entry{entry}))
	require.NoError(t, env.ex.applyIntentional(t.Context(), &stepLog{}, []runstate.Entry{entry}))

	require.Len(t, composeRecords(env, "up -d --no-deps"), 1, "applied once per run")
	require.Len(t, env.ex.Ledger.Active(), 1)
}

func TestApplyIntentionalSkipsMutationTierOnReplay(t *testing.T) {
	t.Parallel()

	env := newTestEnv(t, nil)
	err := env.ex.applyIntentional(t.Context(), &stepLog{}, []runstate.Entry{{
		ID: "mut-m001", Tier: "weakening", Op: "restart_service", Scope: "app", Active: true,
	}})
	require.NoError(t, err, "mutation-tier entries replay through the operator, not bring-up")
	err = env.ex.applyIntentional(t.Context(), &stepLog{}, []runstate.Entry{{
		ID: "mut-m002", Tier: "demo", Op: "patch_file", Scope: "app", Active: true,
	}})
	require.NoError(t, err)
}
