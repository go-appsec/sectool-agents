package box

import (
	"context"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/go-appsec/sectool-agents/seclab/pkg/box/kvmtest"
)

// bakeOnceMain bakes the golden image into the shared KVM test cache
// before any test runs, so parallel integration tests never race on the
// first bake. The bake pipeline itself is flock-guarded for cross-
// process safety.
func bakeOnceMain(m *testing.M) int {
	if !kvmtest.KVMCacheEnabled() {
		return m.Run()
	}
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Minute)
	defer cancel()
	cfg := BakeConfig{CacheDir: kvmtest.KVMCacheDir(), Progress: os.Stderr}
	if _, err := EnsureGoldenImage(ctx, cfg); err != nil {
		fmt.Fprintln(os.Stderr, "integration bake failed:", err)
		return 1
	}
	return m.Run()
}

func TestMain(m *testing.M) {
	os.Exit(bakeOnceMain(m))
}

// integrationGate skips unless the host can actually run VMs. These
// tests boot real QEMU boxes.
func integrationGate(t *testing.T) {
	t.Helper()
	if !kvmtest.KVMCacheEnabled() {
		t.Skipf("set %s=1", kvmtest.KVMTestEnv)
	}
	if err := CheckKVM(); err != nil {
		t.Skipf("host cannot run boxes: %v", err)
	}
	if err := CheckQEMU(); err != nil {
		t.Skipf("host cannot run boxes: %v", err)
	}
	if err := CheckQemuImg(); err != nil {
		t.Skipf("host cannot run boxes: %v", err)
	}
	if err := CheckISOTool(); err != nil {
		t.Skipf("host cannot run boxes: %v", err)
	}
}

// integrationManager boots one manager for an integration test. The
// golden image comes from the shared cache (TestMain baked it), the
// probe runs once per golden hash, and only the run directory is
// isolated per test.
func integrationManager(t *testing.T, mutate func(*ManagerConfig)) (*Manager, *Box) {
	t.Helper()
	cfg := ManagerConfig{
		CacheDir:      kvmtest.KVMCache(t),
		RunID:         integrationRunID(t),
		MemoryMB:      1024,
		CPUs:          1,
		Progress:      os.Stderr,
		SectoolBin:    "/bin/true",
		InteractshBin: "/bin/true",
	}
	if mutate != nil {
		mutate(&cfg)
	}
	m, err := NewManager(cfg)
	require.NoError(t, err)
	t.Cleanup(func() { m.Teardown(context.Background()) })
	require.NoError(t, m.Ensure(t.Context()))
	boxes := m.Boxes()
	require.Len(t, boxes, 1)
	return m, boxes[0]
}

// integrationRunID folds a test name into the run id charset and caps
// it at the registry's 64-character limit.
func integrationRunID(t *testing.T) string {
	t.Helper()
	id := "it-" + strings.ToLower(strings.ReplaceAll(t.Name(), "_", "-"))
	if len(id) > 64 {
		id = id[:64]
	}
	return id
}

func TestIntegration_BakeBootsToSSH(t *testing.T) {
	integrationGate(t)
	cache := kvmtest.KVMCache(t)
	bakeCfg := BakeConfig{CacheDir: cache, Progress: os.Stderr}
	golden, err := EnsureGoldenImage(t.Context(), bakeCfg)
	require.NoError(t, err)

	require.NoError(t, ProbeGoldenImage(t.Context(), bakeCfg, golden))
	assert.FileExists(t, golden.ProbedPath())
}

func TestIntegration_GuestCannotReachHostAlias(t *testing.T) {
	integrationGate(t)
	_, b := integrationManager(t, nil)

	// A listener on the host that the guest must not reach through the
	// slirp host alias.
	var listenerConfig net.ListenConfig
	listener, err := listenerConfig.Listen(context.Background(), "tcp4", "127.0.0.1:0")
	require.NoError(t, err)
	defer func() { _ = listener.Close() }()

	res, err := b.Exec(t.Context(), fmt.Sprintf("timeout 5 bash -c 'cat < /dev/null > /dev/tcp/10.0.2.2/%d' 2>&1", listener.Addr().(*net.TCPAddr).Port))
	require.NoError(t, err)
	assert.True(t, res.Failed())
}

func TestIntegration_NetPolicyIsolateCut(t *testing.T) {
	integrationGate(t)
	_, b := integrationManager(t, nil)

	t.Run("warm reaches external", func(t *testing.T) {
		require.NoError(t, b.ApplyNetPolicy(t.Context(), NetPolicy{Mode: NetIsolate, Phase: NetWarm}))
		res, err := b.Exec(t.Context(), "timeout 5 bash -c 'cat < /dev/null > /dev/tcp/1.1.1.1/443' 2>&1")
		require.NoError(t, err)
		assert.False(t, res.Failed())
	})

	t.Run("cut blocks external", func(t *testing.T) {
		require.NoError(t, b.ApplyNetPolicy(t.Context(), NetPolicy{Mode: NetIsolate, Phase: NetCut}))
		res, err := b.Exec(t.Context(), "timeout 5 bash -c 'cat < /dev/null > /dev/tcp/1.1.1.1/443' 2>&1")
		require.NoError(t, err)
		assert.True(t, res.Failed())
	})

	t.Run("allow-listed host reachable under cut", func(t *testing.T) {
		// The allow-list names one host that must survive the cut
		// while another external host stays blocked. A 0.0.0.0/0 list
		// would make the assertion vacuous.
		require.NoError(t, b.ApplyNetPolicy(t.Context(), NetPolicy{Mode: NetIsolate, Phase: NetCut, Allow: []string{"1.1.1.1/32"}}))
		res, err := b.Exec(t.Context(), "timeout 5 bash -c 'cat < /dev/null > /dev/tcp/1.1.1.1/443' 2>&1")
		require.NoError(t, err)
		assert.False(t, res.Failed(), "allow-listed host must stay reachable: %s", res.Stderr)

		res, err = b.Exec(t.Context(), "timeout 5 bash -c 'cat < /dev/null > /dev/tcp/9.9.9.9/53' 2>&1")
		require.NoError(t, err)
		assert.True(t, res.Failed(), "non-allow-listed host must stay blocked")
	})

	t.Run("cut keeps controller ssh alive", func(t *testing.T) {
		// The cutoff flushes conntrack. The controller's own session and
		// every hostfwd flow must survive (established/related accept).
		require.NoError(t, b.ApplyNetPolicy(t.Context(), NetPolicy{Mode: NetIsolate, Phase: NetCut}))
		res, err := b.Exec(t.Context(), "echo alive")
		require.NoError(t, err)
		assert.Equal(t, "alive", res.Stdout)
	})
}

func TestIntegration_NetPolicyOpenNeverCuts(t *testing.T) {
	integrationGate(t)
	_, b := integrationManager(t, nil)

	require.NoError(t, b.ApplyNetPolicy(t.Context(), NetPolicy{Mode: NetOpen}))
	res, err := b.Exec(t.Context(), "timeout 5 bash -c 'cat < /dev/null > /dev/tcp/1.1.1.1/443' 2>&1")
	require.NoError(t, err)
	assert.False(t, res.Failed(), "open mode must reach an external IP: %s", res.Stderr)
}

func TestIntegration_NetPolicyPreRun(t *testing.T) {
	integrationGate(t)
	// The initial policy applies before the substrate checks complete,
	// so the first poll already observes the cut.
	_, b := integrationManager(t, func(c *ManagerConfig) {
		c.InitialNetPolicy = &NetPolicy{Mode: NetPreRun}
	})

	res, err := b.Exec(t.Context(), "timeout 5 bash -c 'cat < /dev/null > /dev/tcp/1.1.1.1/443' 2>&1")
	require.NoError(t, err)
	assert.True(t, res.Failed())
}

func TestIntegration_ReplayAfterRecreate(t *testing.T) {
	integrationGate(t)
	m, b := integrationManager(t, nil)

	hostFile := filepath.Join(t.TempDir(), "pushed")
	require.NoError(t, os.WriteFile(hostFile, []byte("data"), 0o644))
	require.NoError(t, b.PushFile(t.Context(), hostFile, "/lab/x", 0o644))

	require.NoError(t, m.Recreate(t.Context()))

	res, err := b.Exec(t.Context(), "ls /lab/x 2>&1")
	require.NoError(t, err)
	assert.True(t, res.Failed(), "overlay content must not survive a recreate")

	res, err = b.ExecSudo(t.Context(), "docker info >/dev/null 2>&1")
	require.NoError(t, err)
	assert.False(t, res.Failed())

	// The lab replays after the recreate: a tiny compose project comes
	// up green.
	composeHost := filepath.Join(t.TempDir(), "compose.yaml")
	require.NoError(t, os.WriteFile(composeHost, []byte(
		"services:\n  it:\n    image: busybox:latest\n    command: sleep 60\n"), 0o644))
	require.NoError(t, b.PushFile(t.Context(), composeHost, "/tmp/it-compose.yaml", 0o644))

	res, err = b.ExecSudo(t.Context(), "docker compose -f /tmp/it-compose.yaml -p it-replay up -d 2>&1")
	require.NoError(t, err)
	require.False(t, res.Failed(), "compose up after recreate: %s", res.Stderr)

	res, err = b.ExecSudo(t.Context(), "docker inspect -f '{{.State.Running}}' it-replay-it-1")
	require.NoError(t, err)
	assert.Equal(t, "true", strings.TrimSpace(res.Stdout), "compose service must be running after replay")
}

func TestIntegration_TeardownLeavesNothing(t *testing.T) {
	integrationGate(t)
	m, b := integrationManager(t, nil)
	runDir := m.reg.Dir(m.RunID())
	pid := b.pidValue()
	require.Positive(t, pid)

	m.Teardown(context.Background())

	_, alive := procStartTime(pid)
	assert.False(t, alive)

	// Every disk artifact goes, including the seed ISO and pidfile. The
	// run dir stays with its evidence.
	for _, artifact := range []string{
		filepath.Join(runDir, "disks", b.Name()+"-boot.qcow2"),
		filepath.Join(runDir, "disks", b.Name()+"-data.qcow2"),
		filepath.Join(runDir, "disks", b.Name()+"-seed.iso"),
		filepath.Join(runDir, "disks", b.Name()+".pid"),
	} {
		_, err := os.Stat(artifact)
		assert.True(t, os.IsNotExist(err), artifact)
	}
	assert.DirExists(t, runDir)
}

func TestIntegration_ExecOutputCap(t *testing.T) {
	integrationGate(t)
	_, b := integrationManager(t, nil)

	res, err := b.Exec(t.Context(), "head -c 4M /dev/zero | tr '\\0' 'x'")
	require.NoError(t, err)
	assert.True(t, res.Truncated)
	assert.Len(t, res.Stdout, execOutputCapBytes)
	assert.NotEmpty(t, res.EvidenceLog)
}

func TestIntegration_SFTPPushPull(t *testing.T) {
	integrationGate(t)
	_, b := integrationManager(t, nil)

	hostFile := filepath.Join(t.TempDir(), "in")
	require.NoError(t, os.WriteFile(hostFile, []byte("payload"), 0o644))
	require.NoError(t, b.PushFile(t.Context(), hostFile, "/tmp/seclab-it/pushed", 0o600))

	out := filepath.Join(t.TempDir(), "out")
	require.NoError(t, b.PullFile(t.Context(), "/tmp/seclab-it/pushed", out))
	pulled, err := os.ReadFile(out)
	require.NoError(t, err)
	assert.Equal(t, "payload", string(pulled))
}

func TestIntegration_ForwardRoundTrip(t *testing.T) {
	integrationGate(t)
	_, b := integrationManager(t, nil)

	// Guest-side echo server, netcat-openbsd ships in the bake.
	res, err := b.ExecSudo(t.Context(), "sh -c 'nohup sh -c \"while true; do echo PONG | nc -l -p 9911 -q 1; done\" >/dev/null 2>&1 &'")
	require.NoError(t, err)
	require.False(t, res.Failed(), res.Stderr)

	port, err := b.Forward(t.Context(), "127.0.0.1", 9911)
	require.NoError(t, err)

	require.Eventually(t, func() bool {
		var dialer net.Dialer
		dialer.Timeout = time.Second
		conn, err := dialer.DialContext(context.Background(), "tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
		if err != nil {
			return false
		}
		defer func() { _ = conn.Close() }()
		buf := make([]byte, 5)
		_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
		_, err = conn.Read(buf)
		_ = conn.Close()
		return err == nil && string(buf) == "PONG\n"
	}, 30*time.Second, 500*time.Millisecond)
}
