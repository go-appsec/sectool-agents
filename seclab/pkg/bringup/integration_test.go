package bringup

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/go-appsec/sectool-agents/seclab/pkg/box"
	"github.com/go-appsec/sectool-agents/seclab/pkg/box/kvmtest"
	"github.com/go-appsec/sectool-agents/seclab/pkg/evidence"
	"github.com/go-appsec/sectool-agents/seclab/pkg/labdef"
	"github.com/go-appsec/sectool-agents/seclab/pkg/netpolicy"
	"github.com/go-appsec/sectool-agents/seclab/pkg/oast"
	"github.com/go-appsec/sectool-agents/seclab/pkg/runstate"
)

// The integration suite boots real boxes, running only on a Linux host
// with KVM and a baked golden image (SECLAB_KVM_TEST=1).

type kvmTest struct {
	t        *testing.T
	manager  *box.Manager
	executor *Executor
	runDir   string
}

func kvmEnabled(t *testing.T) {
	t.Helper()
	if !kvmtest.KVMCacheEnabled() {
		t.Skipf("set %s=1", kvmtest.KVMTestEnv)
	}
}

// startKVM boots a box and wires the executor for the labdef, failing
// the test at the first problem. Teardown is registered on t.Cleanup.
func startKVM(t *testing.T, labdefPath, mode string) *kvmTest {
	t.Helper()

	def, err := labdef.ParseFile(labdefPath)
	require.NoError(t, err)

	mgr, err := box.NewManager(box.ManagerConfig{
		CacheDir:         kvmtest.KVMCache(t),
		Published:        BootPublishPorts(def),
		InitialNetPolicy: &box.NetPolicy{Mode: box.NetMode(mode), Allow: def.Network.Allow},
		Progress:         os.Stderr,
	})
	require.NoError(t, err)

	runDir := filepath.Join(t.TempDir(), "run-"+mgr.RunID())
	require.NoError(t, PrepareRunDir(runDir, labdefPath))

	publish, err := PublishMappings(mgr.PublishedPorts(), def)
	require.NoError(t, err)

	state := runstate.NewRun(runDir)
	state.RunID = mgr.RunID()
	ledger := runstate.NewLedger(runDir)
	writer, err := evidence.NewWriter(runDir)
	require.NoError(t, err)

	policy := netpolicy.FromLabdef(def)
	policy.Mode = labdef.NetworkMode(mode)

	executor := &Executor{
		Box:         mgr,
		Def:         def,
		State:       state,
		Ledger:      ledger,
		Evidence:    writer,
		Policy:      policy,
		Sectool:     DefaultSectoolConfig(),
		OAST:        oast.DefaultConfig(),
		Publish:     publish,
		HostRoot:    filepath.Dir(labdefPath),
		RecreateBox: mgr.Recreate,
	}
	executor.BuildStepTimeout = 10 * time.Minute

	kt := &kvmTest{t: t, manager: mgr, executor: executor, runDir: runDir}
	t.Cleanup(func() { kt.teardown() })

	require.NoError(t, mgr.Ensure(t.Context()))
	return kt
}

func (kt *kvmTest) bringUp() {
	kt.t.Helper()
	_, err := kt.executor.Run(kt.t.Context())
	require.NoError(kt.t, err)
}

func (kt *kvmTest) teardown() {
	kt.executor.StopEvidence()
	kt.manager.Teardown(context.WithoutCancel(kt.t.Context()))
}

func TestIntegrationBringUpComposeOnly(t *testing.T) {
	kvmEnabled(t)
	kt := startKVM(t, "../../examples/compose-only/labdef.yaml", "isolate")
	kt.bringUp()

	baseline, err := LoadBaseline(kt.runDir)
	require.NoError(t, err)
	require.NotEmpty(t, baseline.Containers, "compose app captured at green")
}

func TestIntegrationBringUpSourceBuild(t *testing.T) {
	kvmEnabled(t)
	kt := startKVM(t, "../../examples/source-built/labdef.yaml", "isolate")
	kt.bringUp()

	logPath := filepath.Join(kt.runDir, "evidence", "bringup", "build.log")
	data, err := os.ReadFile(logPath)
	require.NoError(t, err)
	require.Contains(t, string(data), "docker build")
}

func TestIntegrationCutoffIsolate(t *testing.T) {
	kvmEnabled(t)
	kt := startKVM(t, "../../examples/compose-only/labdef.yaml", "isolate")
	kt.bringUp()

	// Post-cutoff, an external IP is unreachable from the vantage.
	res, err := kt.executor.Box.ExecSudo(kt.t.Context(),
		"docker exec seclab-vantage-client curl -s -o /dev/null -m 5 http://93.184.216.34/")
	require.NoError(t, err)
	require.True(t, res.Failed(), "external egress must be denied after cutoff")

	// The in-box OAST answers over HTTP from the vantage network.
	res, err = kt.executor.Box.ExecSudo(kt.t.Context(),
		"docker exec seclab-vantage-client curl -s -o /dev/null -w '%{http_code}' http://"+kt.executor.oastIP+":80/")
	require.NoError(t, err)
	require.False(t, res.Failed(), "in-box OAST callback must land")
}

func TestIntegrationCutoffOpen(t *testing.T) {
	kvmEnabled(t)
	kt := startKVM(t, "../../examples/compose-only/labdef.yaml", "open")
	kt.bringUp()

	res, err := kt.executor.Box.ExecSudo(kt.t.Context(),
		"docker exec seclab-vantage-client curl -s -o /dev/null -m 5 http://93.184.216.34/")
	require.NoError(t, err)
	require.False(t, res.Failed(), "open mode keeps egress")
}

func TestIntegrationCutoffPreRun(t *testing.T) {
	kvmEnabled(t)
	// pre-run pulls nothing in the box: images are seeded from the host
	// docker daemon, so pull each image once on the host first.
	kt := startKVM(t, "../../examples/compose-only/labdef.yaml", "pre-run")
	kt.bringUp()
}

func TestIntegrationBaselineRestore(t *testing.T) {
	kvmEnabled(t)
	kt := startKVM(t, "../../examples/compose-only/labdef.yaml", "isolate")
	kt.bringUp()

	before, err := LoadBaseline(kt.runDir)
	require.NoError(t, err)

	// Recreate re-applies the baseline ledger, snapshot matches again
	require.NoError(t, kt.executor.Recreate(kt.t.Context()))
	after, err := LoadBaseline(kt.runDir)
	require.NoError(t, err)
	require.Equal(t, before.Containers, after.Containers)
}

func TestIntegrationEvidenceStreams(t *testing.T) {
	kvmEnabled(t)
	kt := startKVM(t, "../../examples/compose-only/labdef.yaml", "isolate")
	kt.bringUp()

	// Container logs stream to the host before teardown.
	require.Eventually(kt.t, func() bool {
		entries, err := os.ReadDir(filepath.Join(kt.runDir, "evidence", "container-logs"))
		return err == nil && len(entries) > 0
	}, 30*time.Second, 500*time.Millisecond)
}
