package box

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestManagerConfigFillDefaults(t *testing.T) {
	t.Run("applies defaults", func(t *testing.T) {
		t.Parallel()
		cfg := ManagerConfig{CacheDir: t.TempDir()}
		require.NoError(t, cfg.fillDefaults())
		assert.NotEmpty(t, cfg.RunID)
		assert.Equal(t, DefaultBoxName, cfg.BoxName)
		assert.Equal(t, DefaultMemoryMB, cfg.MemoryMB)
		assert.Equal(t, DefaultCPUs, cfg.CPUs)
		assert.Equal(t, DefaultDataDiskGB, cfg.DataDiskGB)
		assert.Equal(t, DefaultBootTimeout, cfg.BootTimeout)
	})

	// Mutates process env, so the subtests stay serial.
	t.Run("resolves cache dir when empty", func(t *testing.T) {
		t.Setenv("SECLAB_CACHE", t.TempDir())
		cfg := ManagerConfig{}
		require.NoError(t, cfg.fillDefaults())
		assert.NotEmpty(t, cfg.CacheDir)
	})

	t.Run("rejects malformed run id", func(t *testing.T) {
		t.Parallel()
		for _, id := range []string{"UPPER", "with_underscore", "-lead"} {
			cfg := ManagerConfig{CacheDir: t.TempDir(), RunID: id}
			assert.Error(t, cfg.fillDefaults(), id)
		}
	})

	t.Run("accepts well formed run id", func(t *testing.T) {
		t.Parallel()
		cfg := ManagerConfig{CacheDir: t.TempDir(), RunID: "run-abc123"}
		require.NoError(t, cfg.fillDefaults())
		assert.Equal(t, "run-abc123", cfg.RunID)
	})

	t.Run("rejects invalid initial net policy", func(t *testing.T) {
		t.Parallel()
		cfg := ManagerConfig{CacheDir: t.TempDir(), InitialNetPolicy: &NetPolicy{Mode: "bogus"}}
		assert.Error(t, cfg.fillDefaults())
	})

	t.Run("normalizes initial net policy", func(t *testing.T) {
		t.Parallel()
		cfg := ManagerConfig{CacheDir: t.TempDir(), InitialNetPolicy: &NetPolicy{Mode: NetPreRun}}
		require.NoError(t, cfg.fillDefaults())
		require.NotNil(t, cfg.InitialNetPolicy)
		assert.Equal(t, NetCut, cfg.InitialNetPolicy.Phase)
	})
}

func TestNewRunID(t *testing.T) {
	t.Parallel()

	first, err := newRunID()
	require.NoError(t, err)
	assert.Regexp(t, runIDRe, first)

	second, err := newRunID()
	require.NoError(t, err)
	assert.NotEqual(t, first, second)
}

func TestNewManager(t *testing.T) {
	t.Parallel()

	t.Run("prepares without booting", func(t *testing.T) {
		m, err := NewManager(ManagerConfig{CacheDir: t.TempDir(), RunID: "run-1"})
		require.NoError(t, err)
		assert.Equal(t, "run-1", m.RunID())
		assert.Empty(t, m.Boxes())
	})

	t.Run("rejects bad config", func(t *testing.T) {
		_, err := NewManager(ManagerConfig{CacheDir: t.TempDir(), RunID: "BAD"})
		assert.Error(t, err)
	})
}

func TestManagerRecreateBeforeEnsure(t *testing.T) {
	t.Parallel()

	m, err := NewManager(ManagerConfig{CacheDir: t.TempDir(), RunID: "run-1"})
	require.NoError(t, err)
	require.Error(t, m.Recreate(t.Context()))
}

func TestManagerBoxAPIDelegation(t *testing.T) {
	t.Parallel()

	// Every delegation method must fail cleanly before Ensure ran.
	m, err := NewManager(ManagerConfig{CacheDir: t.TempDir(), RunID: "run-1"})
	require.NoError(t, err)

	_, err = m.Exec(t.Context(), "true")
	require.Error(t, err)
	_, err = m.ExecSudo(t.Context(), "true")
	require.Error(t, err)
	require.Error(t, m.PushFile(t.Context(), "a", "/b", 0o644))
	require.Error(t, m.PullFile(t.Context(), "/b", "a"))
	_, err = m.Forward(t.Context(), "127.0.0.1", 80)
	require.Error(t, err)
	require.Error(t, m.ApplyNetPolicy(t.Context(), NetPolicy{Mode: NetOpen}))

	var api BoxAPI = m
	_ = api
}

func TestValidateGuestPath(t *testing.T) {
	t.Parallel()

	t.Run("accepts absolute paths", func(t *testing.T) {
		clean, err := validateGuestPath("/var/log/app/x.log")
		require.NoError(t, err)
		assert.Equal(t, "/var/log/app/x.log", clean)
	})

	t.Run("normalizes dot components", func(t *testing.T) {
		clean, err := validateGuestPath("/var/log/./app/x.log")
		require.NoError(t, err)
		assert.Equal(t, "/var/log/app/x.log", clean)
	})

	t.Run("rejects relative paths", func(t *testing.T) {
		_, err := validateGuestPath("var/log")
		assert.Error(t, err)
	})

	t.Run("rejects traversal", func(t *testing.T) {
		for _, p := range []string{"/../etc/shadow", "/var/log/../../etc/shadow", "/.."} {
			_, err := validateGuestPath(p)
			assert.Error(t, err, p)
		}
	})

	t.Run("rejects root", func(t *testing.T) {
		_, err := validateGuestPath("/")
		assert.Error(t, err)
	})
}

func TestBoxEntrySnapshot(t *testing.T) {
	t.Parallel()

	b := &Box{name: "box1", runDir: "run", memMB: 1024, cpus: 1}
	b.sshPort = 2222
	b.published = []PublishedPort{{Host: 8080, Guest: 80}}
	entry := b.entry()
	assert.Equal(t, "box1", entry.Name)
	assert.Equal(t, 2222, entry.SSHPort)
	assert.Equal(t, map[string]int{"80": 8080}, entry.Published)
}

func TestBoxAccessors(t *testing.T) {
	t.Parallel()

	b := &Box{name: "box1", runDir: filepath.Join("cache", "runs", "run-1"), memMB: 1024, cpus: 1}
	assert.Equal(t, "box1", b.Name())
	assert.Equal(t, "127.0.0.1", b.SSHHost())
	assert.Equal(t, 0, b.SSHPort())
	assert.Equal(t, filepath.Join("cache", "runs", "run-1", "evidence", "exec", "1.log"), b.nextEvidencePath())
	assert.Equal(t, filepath.Join("cache", "runs", "run-1", "evidence", "exec", "2.log"), b.nextEvidencePath())
}

func TestBoxAllocatePorts(t *testing.T) {
	t.Parallel()

	b := &Box{name: "box1"}
	cfg := ManagerConfig{Published: []PublishedPort{{Guest: 80}, {Guest: 443}}}
	alloc := NewPortAllocator()
	require.NoError(t, b.allocatePorts(t.Context(), cfg, alloc))
	assert.NotZero(t, b.SSHPort())
	assert.Len(t, b.published, 2)

	// Idempotent within a box.
	require.NoError(t, b.allocatePorts(t.Context(), cfg, alloc))
	assert.Len(t, b.published, 2)

	// The accessor returns a copy, so callers cannot mutate the mapping.
	published := b.PublishedPorts()
	require.Len(t, published, 2)
	published[0].Guest = 1
	assert.Equal(t, 80, b.PublishedPorts()[0].Guest)
}

func TestBoxAPIInterface(t *testing.T) {
	t.Parallel()

	var _ BoxAPI = (*Box)(nil)
}

func TestLifecyclePhaseConstants(t *testing.T) {
	t.Parallel()

	// The registry contract relies on these phase strings.
	assert.Equal(t, "booting", PhaseBooting)
	assert.Equal(t, "ready", PhaseReady)
	assert.Equal(t, "recreating", PhaseRecreating)
	assert.Equal(t, "stopped", PhaseStopped)
}

func TestHeartbeatInterval(t *testing.T) {
	t.Parallel()

	assert.Less(t, heartbeatEvery, 2*time.Minute)
}

func TestHeartbeatRestart(t *testing.T) {
	t.Parallel()

	m, err := NewManager(ManagerConfig{CacheDir: t.TempDir(), RunID: "hb-restart"})
	require.NoError(t, err)
	_, err = m.reg.Create(m.RunID())
	require.NoError(t, err)

	m.mu.Lock()
	m.state, _ = m.reg.Load(m.RunID())
	m.startHeartbeatLocked()
	m.mu.Unlock()

	// Simulate Teardown followed by a fresh Ensure on the same manager.
	// The restarted goroutine must survive and a double stop must not
	// re-close the stop channel.
	m.stopHeartbeatGoroutine()
	m.mu.Lock()
	m.startHeartbeatLocked()
	m.mu.Unlock()
	m.stopHeartbeatGoroutine()
	m.stopHeartbeatGoroutine()

	// The registry still loads after the churn.
	_, err = m.reg.Load(m.RunID())
	require.NoError(t, err)
}

func TestManagerTeardownResetsState(t *testing.T) {
	t.Parallel()

	m, err := NewManager(ManagerConfig{CacheDir: t.TempDir(), RunID: "run-1"})
	require.NoError(t, err)

	// Simulate a previously ensured run. Teardown must leave no live
	// boxes behind and reset the ensured flag so Ensure boots again.
	m.mu.Lock()
	m.ensured = true
	m.mu.Unlock()

	m.Teardown(t.Context())
	assert.Empty(t, m.Boxes())
	m.mu.Lock()
	ensured := m.ensured
	m.mu.Unlock()
	assert.False(t, ensured)
	assert.Zero(t, m.RecreateCount())
}

func TestBoxPullFileLocalPathValidation(t *testing.T) {
	t.Parallel()

	b := &Box{name: "box1"}

	t.Run("rejects relative path", func(t *testing.T) {
		err := b.PullFile(t.Context(), "/tmp/x", "relative.log")
		require.ErrorContains(t, err, "must be absolute")
	})

	t.Run("rejects traversal", func(t *testing.T) {
		err := b.PullFile(t.Context(), "/tmp/x", "/tmp/../escape.log")
		require.ErrorContains(t, err, "escapes the root")
	})

	t.Run("clean absolute path accepted", func(t *testing.T) {
		clean, err := validateLocalPath(filepath.Join(t.TempDir(), "out.log"))
		require.NoError(t, err)
		assert.True(t, filepath.IsAbs(clean))
	})
}

func TestBoxAllocatePortsReleasesOnFailure(t *testing.T) {
	t.Parallel()

	b := &Box{name: "box1"}
	alloc := NewPortAllocator()
	calls := 0
	alloc.listenFn = func(ctx context.Context, network, addr string) (net.Listener, error) {
		calls++
		if calls > 2 {
			return nil, errors.New("simulated allocation failure")
		}
		var listenerConfig net.ListenConfig
		return listenerConfig.Listen(ctx, network, addr)
	}

	cfg := ManagerConfig{Published: []PublishedPort{{Guest: 80}, {Guest: 443}}}
	require.Error(t, b.allocatePorts(t.Context(), cfg, alloc))
	assert.Zero(t, b.SSHPort())
	assert.Empty(t, b.published)
	assert.Empty(t, alloc.held)
}

func TestWriteState(t *testing.T) {
	t.Parallel()

	m := &Manager{
		cfg:   ManagerConfig{CacheDir: t.TempDir(), RunID: "writestate"},
		reg:   NewRegistry(t.TempDir()),
		alloc: NewPortAllocator(),
	}
	state, err := m.reg.Create("writestate")
	require.NoError(t, err)
	m.state = state
	m.boxes = append(m.boxes, &Box{name: "box1"})

	m.writeState(func(s *RunState) { s.Phase = PhaseReady })

	loaded, err := m.reg.Load("writestate")
	require.NoError(t, err)
	require.Len(t, loaded.Boxes, 1)
	assert.Equal(t, "box1", loaded.Boxes[0].Name)
	assert.Equal(t, PhaseReady, loaded.Phase)
}

func TestRunDisksRemoveDropsEverything(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	d := runDisks{
		Boot:      filepath.Join(dir, "box1-boot.qcow2"),
		Data:      filepath.Join(dir, "box1-data.qcow2"),
		SeedISO:   filepath.Join(dir, "box1-seed.iso"),
		PIDFile:   filepath.Join(dir, "box1.pid"),
		SerialLog: filepath.Join(dir, "serial.log"),
	}
	for _, path := range []string{d.Boot, d.Data, d.SeedISO, d.PIDFile} {
		require.NoError(t, os.WriteFile(path, []byte("x"), 0o600))
	}

	require.NoError(t, d.Remove())
	for _, path := range []string{d.Boot, d.Data, d.SeedISO, d.PIDFile} {
		_, err := os.Stat(path)
		assert.True(t, os.IsNotExist(err), filepath.Base(path))
	}
}
