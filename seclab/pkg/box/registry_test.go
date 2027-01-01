package box

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRegistryCreateLoadSave(t *testing.T) {
	t.Parallel()

	reg := NewRegistry(t.TempDir())
	state, err := reg.Create("run-1")
	require.NoError(t, err)
	assert.WithinDuration(t, time.Now(), state.StartedAt, time.Minute)

	state.Phase = PhaseReady
	require.NoError(t, reg.Save(state))

	loaded, err := reg.Load("run-1")
	require.NoError(t, err)
	assert.Equal(t, PhaseReady, loaded.Phase)

	info, err := os.Stat(filepath.Join(reg.Dir("run-1"), "run.json"))
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o600), info.Mode().Perm())
}

func TestRegistryRunIDs(t *testing.T) {
	t.Parallel()

	reg := NewRegistry(t.TempDir())
	_, err := reg.Create("run-a")
	require.NoError(t, err)
	_, err = reg.Create("run-b")
	require.NoError(t, err)

	ids, err := reg.RunIDs()
	require.NoError(t, err)
	assert.ElementsMatch(t, []string{"run-a", "run-b"}, ids)
}

// writeStateAt persists run.json with an explicit heartbeat, bypassing
// the Save timestamp so tests can backdate runs.
func writeStateAt(t *testing.T, reg *Registry, state *RunState, heartbeat time.Time) {
	t.Helper()
	state.Heartbeat = heartbeat
	raw, err := json.Marshal(state)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(reg.Dir(state.RunID), "run.json"), raw, 0o600))
}

func TestSweep(t *testing.T) {
	t.Parallel()

	newRun := func(t *testing.T) (*Registry, *RunState) {
		t.Helper()
		reg := NewRegistry(t.TempDir())
		state, err := reg.Create("run-x")
		require.NoError(t, err)
		return reg, state
	}

	staleHeartbeat := time.Now().Add(-10 * time.Minute)

	t.Run("skips live runs", func(t *testing.T) {
		reg, state := newRun(t)
		state.Boxes = []BoxEntry{{Name: "box1", PID: os.Getpid(), StartTime: mustStartTime(t, os.Getpid())}}
		writeStateAt(t, reg, state, time.Now())

		result := reg.Sweep(t.Context(), time.Minute)
		assert.Equal(t, 1, result.Scanned)
		assert.Equal(t, 1, result.Live)
		assert.Zero(t, result.Killed)
	})

	t.Run("skips fresh runs with dead pid", func(t *testing.T) {
		reg, state := newRun(t)
		state.Boxes = []BoxEntry{{Name: "box1", PID: 999999}}
		writeStateAt(t, reg, state, time.Now())

		result := reg.Sweep(t.Context(), time.Minute)
		assert.Equal(t, 1, result.Live)
		assert.Zero(t, result.Killed)
	})

	t.Run("reaps stale run disks", func(t *testing.T) {
		reg, state := newRun(t)
		state.Boxes = []BoxEntry{{Name: "box1", PID: 999999}}
		writeStateAt(t, reg, state, staleHeartbeat)

		result := reg.Sweep(t.Context(), 2*time.Minute)
		assert.Equal(t, 1, result.Reaped)
		_, err := os.Stat(filepath.Join(reg.Dir("run-x"), "disks"))
		assert.True(t, os.IsNotExist(err))
	})

	t.Run("ignores reused pid of unrelated process", func(t *testing.T) {
		reg, state := newRun(t)
		// Pid 1 with a wrong start time is the reused-pid signature and
		// init's cmdline never names this run, so the sweep must not
		// signal it.
		state.Boxes = []BoxEntry{{Name: "box1", PID: 1, StartTime: mustStartTime(t, 1) + 999}}
		writeStateAt(t, reg, state, staleHeartbeat)

		result := reg.Sweep(t.Context(), 2*time.Minute)
		assert.Equal(t, 1, result.ReusedPIDs)
		assert.Zero(t, result.Killed)
	})

	t.Run("skips stale process with mismatched cmdline", func(t *testing.T) {
		reg, state := newRun(t)
		state.Boxes = []BoxEntry{{Name: "box1", PID: 1, StartTime: mustStartTime(t, 1)}}
		writeStateAt(t, reg, state, staleHeartbeat)

		result := reg.Sweep(t.Context(), 2*time.Minute)
		assert.Zero(t, result.Killed)
		assert.NotEmpty(t, result.Errors)
	})

	t.Run("kills stale matching process", func(t *testing.T) {
		// A shell tolerates any argv[0], so the renamed argv survives exec
		// and the shell lives as long as its child, like a real leaked
		// QEMU process.
		cmd := exec.CommandContext(t.Context(), "/bin/sh", "-c", "sleep 60")
		cmd.Args = []string{"qemu-system-x86_64-seclab-run-x", "-c", "sleep 60"}
		require.NoError(t, cmd.Start())
		t.Cleanup(func() {
			_ = cmd.Process.Kill()
			_, _ = cmd.Process.Wait()
		})

		reg, state := newRun(t)
		pid := cmd.Process.Pid
		// The child briefly carries the parent's cmdline between fork and
		// exec, so wait for the renamed argv before asserting.
		require.Eventually(t, func() bool {
			return procCmdlineMatches(pid, "seclab", "run-x")
		}, 5*time.Second, 10*time.Millisecond)
		state.Boxes = []BoxEntry{{Name: "box1", PID: pid, StartTime: mustStartTime(t, pid)}}
		writeStateAt(t, reg, state, staleHeartbeat)

		done := make(chan struct{})
		go func() {
			_ = cmd.Wait()
			close(done)
		}()

		result := reg.Sweep(t.Context(), 2*time.Minute)
		assert.Equal(t, 1, result.Killed)
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			t.Fatal("sweep did not kill the stale process")
		}
		_, ok := procStartTime(pid)
		assert.False(t, ok)
	})
}

func TestProcStartTime(t *testing.T) {
	t.Parallel()

	start, ok := procStartTime(os.Getpid())
	assert.True(t, ok)
	assert.Positive(t, start)

	_, ok = procStartTime(999999)
	assert.False(t, ok)
}

func TestProcCmdlineMatches(t *testing.T) {
	t.Parallel()

	assert.True(t, procCmdlineMatches(os.Getpid(), "go"))
	assert.False(t, procCmdlineMatches(os.Getpid(), "definitely-not-in-cmdline"))
}

func TestCleanRuns(t *testing.T) {
	t.Parallel()

	reg := NewRegistry(t.TempDir())
	_, err := reg.Create("run-old")
	require.NoError(t, err)
	_, err = reg.Create("run-new")
	require.NoError(t, err)

	old := time.Now().Add(-2 * time.Hour)
	require.NoError(t, os.Chtimes(reg.Dir("run-old"), old, old))

	removed, err := reg.CleanRuns(t.Context(), time.Hour)
	require.NoError(t, err)
	assert.Equal(t, []string{"run-old"}, removed)
	assert.DirExists(t, reg.Dir("run-new"))
}

// mustStartTime reads a process start time so the sweep sees a
// consistent live process.
func mustStartTime(t *testing.T, pid int) int64 {
	t.Helper()
	start, ok := procStartTime(pid)
	require.True(t, ok)
	return start
}

func TestSweepUnregistered(t *testing.T) {
	t.Parallel()

	// A shell tolerates any argv[0], so the renamed argv survives exec,
	// like a real leaked bake/probe QEMU process.
	startFake := func(t *testing.T) *exec.Cmd {
		t.Helper()
		cmd := exec.CommandContext(t.Context(), "/bin/sh", "-c", "sleep 60")
		cmd.Args = []string{"qemu-system-x86_64 -name seclab-bake-bake", "-c", "sleep 60"}
		require.NoError(t, cmd.Start())
		t.Cleanup(func() {
			_ = cmd.Process.Kill()
			_, _ = cmd.Process.Wait()
		})
		pid := cmd.Process.Pid
		require.Eventually(t, func() bool {
			name, ok := bakeProbeCmdlineName(pid)
			return ok && name == "bake"
		}, 5*time.Second, 10*time.Millisecond)
		return cmd
	}

	writeHeartbeat := func(t *testing.T, tmpDir string, name string, at time.Time) {
		t.Helper()
		require.NoError(t, os.MkdirAll(tmpDir, 0o755))
		require.NoError(t, os.WriteFile(filepath.Join(tmpDir, name+".heartbeat"), []byte(at.UTC().Format(time.RFC3339)+"\n"), 0o644))
	}

	t.Run("kills stale heartbeat", func(t *testing.T) {
		tmpDir := t.TempDir()
		writeHeartbeat(t, tmpDir, "bake", time.Now().Add(-10*time.Minute))
		cmd := startFake(t)

		done := make(chan struct{})
		go func() {
			_ = cmd.Wait()
			close(done)
		}()
		result := SweepResult{}
		sweepUnregistered(t.Context(), tmpDir, time.Minute, &result)
		assert.Equal(t, 1, result.Killed)
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			t.Fatal("sweep did not kill the stale bake process")
		}
	})

	t.Run("spares fresh heartbeat", func(t *testing.T) {
		tmpDir := t.TempDir()
		writeHeartbeat(t, tmpDir, "bake", time.Now())
		startFake(t)

		result := SweepResult{}
		sweepUnregistered(t.Context(), tmpDir, time.Minute, &result)
		assert.Zero(t, result.Killed)
		assert.Equal(t, 1, result.Live)
	})

	t.Run("ignores non matching argv", func(t *testing.T) {
		tmpDir := t.TempDir()
		writeHeartbeat(t, tmpDir, "bake", time.Now().Add(-10*time.Minute))
		cmd := exec.CommandContext(t.Context(), "/bin/sh", "-c", "sleep 60")
		cmd.Args = []string{"qemu-system-x86_64 -name seclab-something-else", "-c", "sleep 60"}
		require.NoError(t, cmd.Start())
		t.Cleanup(func() {
			_ = cmd.Process.Kill()
			_, _ = cmd.Process.Wait()
		})

		result := SweepResult{}
		sweepUnregistered(t.Context(), tmpDir, time.Minute, &result)
		assert.Zero(t, result.Killed)
	})
}

func TestSweepReusedPidFreshHeartbeat(t *testing.T) {
	t.Parallel()

	reg := NewRegistry(t.TempDir())
	state, err := reg.Create("run-y")
	require.NoError(t, err)
	// Pid 1 with a wrong start time is the reused-pid signature, but the
	// heartbeat is fresh: nothing may be signaled.
	state.Boxes = []BoxEntry{{Name: "box1", PID: 1, StartTime: mustStartTime(t, 1) + 999}}
	writeStateAt(t, reg, state, time.Now())

	result := reg.Sweep(t.Context(), 2*time.Minute)
	assert.Zero(t, result.Killed)
	assert.Equal(t, 1, result.ReusedPIDs)
}
