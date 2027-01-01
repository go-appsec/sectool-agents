package bringup_test

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/go-appsec/sectool-agents/seclab/pkg/box"
	"github.com/go-appsec/sectool-agents/seclab/pkg/box/kvmtest"
	"github.com/go-appsec/sectool-agents/seclab/pkg/bringup"
	"github.com/go-appsec/sectool-agents/seclab/pkg/evidence"
	"github.com/go-appsec/sectool-agents/seclab/pkg/labdef"
	"github.com/go-appsec/sectool-agents/seclab/pkg/operator"
	"github.com/go-appsec/sectool-agents/seclab/pkg/runstate"
)

func TestIntegrationSampleAppRestore(t *testing.T) {
	if !kvmtest.KVMCacheEnabled() {
		t.Skipf("set %s=1 required (boots a real box)", kvmtest.KVMTestEnv)
	}

	// Bring-up green, a set_env mutation, then a baseline restore that
	// deactivates the mutation and verifies image digests.
	raw, err := os.ReadFile(filepath.Join("..", "..", "examples", "sample-vulnerable-app", "labdef.yaml"))
	require.NoError(t, err)
	def, err := labdef.Parse(raw)
	require.NoError(t, err)

	runDir := t.TempDir()
	labdefCopy := filepath.Join(runDir, "labdef.yaml")
	require.NoError(t, os.WriteFile(labdefCopy, raw, 0o644))

	mgr, err := box.NewManager(box.ManagerConfig{
		CacheDir:  kvmtest.KVMCache(t),
		Published: bringup.BootPublishPorts(def),
		Progress:  os.Stderr,
	})
	require.NoError(t, err)
	defer mgr.Teardown(context.Background())
	require.NoError(t, mgr.Ensure(context.Background()))

	run := runstate.NewRun(runDir)
	run.RunID = "sample"
	run.NetworkMode = string(def.Network.Mode)
	require.NoError(t, run.Save())
	ledger := runstate.NewLedger(runDir)
	require.NoError(t, ledger.Save())
	ev, err := evidence.NewWriter(runDir)
	require.NoError(t, err)

	publish, err := bringup.PublishMappings(mgr.PublishedPorts(), def)
	require.NoError(t, err)
	ex := &bringup.Executor{
		Box:         mgr,
		Def:         def,
		State:       run,
		Ledger:      ledger,
		Evidence:    ev,
		Sectool:     bringup.DefaultSectoolConfig(),
		Publish:     publish,
		HostRoot:    filepath.Dir(labdefCopy),
		RecreateBox: mgr.Recreate,
	}
	ex.PollInterval = 500 * time.Millisecond
	result, err := ex.Run(context.Background())
	require.NoError(t, err, "bring-up must go green on the sample app")
	require.NotEmpty(t, result.Variant)

	// The operator applies a weakening mutation on top of the baseline.
	op := operator.NewExecutor(mgr, ledger, def.Start.Project, def.Start.Compose)
	op.ComposeFiles = ex.ComposeFiles
	op.Policy = ex.Policy
	op.BringUp = ex
	op.Log = testLogger{t}
	for _, in := range def.Intentional {
		op.Intentionals = append(op.Intentionals, operator.Intentional{
			ID: in.ID, Tier: string(in.Tier), Description: in.Description,
			Apply: operator.Target{Op: in.Apply.Op, Service: in.Apply.Service, Env: in.Apply.Env},
		})
	}

	res := op.Apply(context.Background(), operator.Request{
		Kind: operator.OpSetEnv, Reason: "e2e mutation", Requester: "test",
		Tier: operator.TierWeakening,
		Args: []byte(`{"service":"app","env":{"EXTRA_VAR":"1"}}`),
	})
	require.True(t, res.OK, res.Err)
	require.Len(t, ledger.Active(), 2, "baseline entry plus the mutation")

	// Restore drops the mutation and verifies the image digests.
	restored, err := op.Restore(context.Background())
	require.NoError(t, err)
	require.Len(t, ledger.Active(), 1, "only the baseline entry survives a restore")
	require.Equal(t, 1, restored.Containers)
}

// testLogger routes operator output through the test log.
type testLogger struct{ t *testing.T }

func (l testLogger) Log(_ string, msg string, _ map[string]any) {
	l.t.Log(msg)
}
