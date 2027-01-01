package box

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/go-analyze/bulk"
)

// Phases recorded in run.json as the run moves through its lifecycle.
const (
	PhaseBooting      = "booting"
	PhaseProvisioning = "provisioning"
	PhaseReady        = "ready"
	PhaseRecreating   = "recreating"
	PhaseStopped      = "stopped"
)

// BoxEntry is one QEMU process recorded in the run registry.
type BoxEntry struct {
	Name      string         `json:"name"`
	PID       int            `json:"pid"`
	StartTime int64          `json:"starttime"`
	SSHPort   int            `json:"ssh_port"`
	Published map[string]int `json:"published,omitempty"`
	Disks     []string       `json:"disks,omitempty"`
}

// RunState is the on-disk run.json document. Writes are atomic and the
// file carries credentials-adjacent data, so it is 0600.
type RunState struct {
	RunID     string            `json:"run_id"`
	Boxes     []BoxEntry        `json:"boxes"`
	Phase     string            `json:"phase"`
	Heartbeat time.Time         `json:"heartbeat"`
	StartedAt time.Time         `json:"started_at"`
	UpdatedAt time.Time         `json:"updated_at"`
	Versions  map[string]string `json:"versions,omitempty"`
}

// SweepResult summarizes one Sweep pass.
type SweepResult struct {
	Scanned    int
	Live       int
	Killed     int
	ReusedPIDs int
	Reaped     int
	Errors     []string
}

func (r *SweepResult) errf(format string, args ...any) {
	r.Errors = append(r.Errors, fmt.Sprintf(format, args...))
}

// Registry owns <cache>/runs and the run.json documents inside it.
type Registry struct {
	root string
}

// NewRegistry returns a registry rooted at <cache>/runs.
func NewRegistry(cacheDir string) *Registry {
	return &Registry{root: filepath.Join(cacheDir, "runs")}
}

// Dir is the run directory for a run id.
func (r *Registry) Dir(runID string) string {
	return filepath.Join(r.root, runID)
}

// Create makes the run directory and the initial run.json.
func (r *Registry) Create(runID string) (*RunState, error) {
	dir := r.Dir(runID)
	if err := os.MkdirAll(filepath.Join(dir, "disks"), 0o755); err != nil {
		return nil, fmt.Errorf("create run dir: %w", err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "evidence"), 0o755); err != nil {
		return nil, fmt.Errorf("create evidence dir: %w", err)
	}
	now := time.Now()
	state := &RunState{RunID: runID, Heartbeat: now, StartedAt: now, UpdatedAt: now}
	if err := r.Save(state); err != nil {
		return nil, err
	}
	return state, nil
}

// Load reads run.json for a run id.
func (r *Registry) Load(runID string) (*RunState, error) {
	path := filepath.Join(r.Dir(runID), "run.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	state := &RunState{}
	if err := json.Unmarshal(raw, state); err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	return state, nil
}

// Save writes run.json atomically (tmp + rename, 0600).
func (r *Registry) Save(state *RunState) error {
	now := time.Now()
	state.Heartbeat = now
	state.UpdatedAt = now
	raw, err := json.MarshalIndent(state, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal run state: %w", err)
	}
	dir := r.Dir(state.RunID)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("create run dir: %w", err)
	}
	tmp, err := os.CreateTemp(dir, ".run.json-*")
	if err != nil {
		return fmt.Errorf("write run state: %w", err)
	}
	tmpName := tmp.Name()
	_, writeErr := tmp.Write(raw)
	if writeErr == nil {
		writeErr = tmp.Chmod(0o600)
	}
	if closeErr := tmp.Close(); writeErr == nil {
		writeErr = closeErr
	}
	if writeErr == nil {
		writeErr = os.Rename(tmpName, filepath.Join(dir, "run.json"))
	}
	if writeErr != nil {
		_ = os.Remove(tmpName)
		return fmt.Errorf("write run state: %w", writeErr)
	}
	return nil
}

// RunIDs lists run ids present under the registry root.
func (r *Registry) RunIDs() ([]string, error) {
	entries, err := os.ReadDir(r.root)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read runs dir: %w", err)
	}
	ids := bulk.SliceFilter(func(e os.DirEntry) bool {
		return e.IsDir()
	}, entries)
	names := make([]string, len(ids))
	for i, e := range ids {
		names[i] = e.Name()
	}
	return names, nil
}

// SweepStaleAfter is the heartbeat age at which a run is considered
// dead and eligible for sweep.
const SweepStaleAfter = 2 * time.Minute

// Sweep kills QEMU processes left behind by dead runs and reaps the
// disks of runs that no longer have a live process. A box is a sweep
// candidate when its heartbeat is older than staleAfter or its recorded
// pid no longer matches /proc. Before any kill the sweep verifies the
// process cmdline mentions both "seclab" and the run id, so a reused pid
// belonging to an unrelated process is never signaled.
func (r *Registry) Sweep(ctx context.Context, staleAfter time.Duration) SweepResult {
	result := SweepResult{}
	ids, err := r.RunIDs()
	if err != nil {
		result.errf("%v", err)
		return result
	}
	for _, id := range ids {
		if ctx.Err() != nil {
			return result
		}
		state, err := r.Load(id)
		if err != nil {
			if !errors.Is(err, os.ErrNotExist) {
				result.errf("run %s: %v", id, err)
			}
			continue
		}
		result.Scanned++
		r.sweepRun(ctx, id, state, staleAfter, &result)
	}
	return result
}

// SweepAll sweeps registered runs and then any unregistered bake or
// probe VM left behind in tmpDir. tmpDir is the cache's tmp directory
// holding the <bake|probe>.heartbeat files.
func (r *Registry) SweepAll(ctx context.Context, tmpDir string, staleAfter time.Duration) SweepResult {
	result := r.Sweep(ctx, staleAfter)
	sweepUnregistered(ctx, tmpDir, staleAfter, &result)
	return result
}

func (r *Registry) sweepRun(ctx context.Context, id string, state *RunState, staleAfter time.Duration, result *SweepResult) {
	stale := time.Since(state.Heartbeat) > staleAfter
	var alive bool
	for _, box := range state.Boxes {
		if box.PID <= 0 {
			continue
		}
		start, ok := procStartTime(box.PID)
		if !ok {
			// Process is gone. Fresh heartbeat means the controller owns
			// this run right now, e.g. mid-teardown. Leave it alone.
			if !stale {
				alive = true
				result.Live++
			}
			continue
		}
		if start != box.StartTime {
			// Pid was reused by another process. Only signal it when the
			// cmdline still names this seclab run and the run is stale.
			if stale && procCmdlineMatches(box.PID, "seclab", id) {
				result.Killed += killPID(box.PID, id, result)
			} else {
				result.ReusedPIDs++
			}
			continue
		}
		if stale {
			if !procCmdlineMatches(box.PID, "seclab", id) {
				result.errf("run %s box %s: pid %d is stale but cmdline does not match, not killing", id, box.Name, box.PID)
				continue
			}
			result.Killed += killPID(box.PID, id, result)
			continue
		}
		alive = true
		result.Live++
	}
	if !alive && stale {
		// Nobody owns this run anymore. Its disks are dead weight.
		if err := os.RemoveAll(filepath.Join(r.Dir(id), "disks")); err != nil {
			result.errf("run %s: remove disks: %v", id, err)
		} else {
			result.Reaped++
		}
	}
}

func killPID(pid int, runID string, result *SweepResult) int {
	if err := syscall.Kill(pid, syscall.SIGKILL); err != nil && !errors.Is(err, syscall.ESRCH) {
		result.errf("run %s: kill pid %d: %v", runID, pid, err)
		return 0
	}
	return 1
}

// sweepUnregistered kills bake and probe VMs that have no run.json and
// would otherwise be invisible to Sweep. A candidate is a process whose
// cmdline mentions both "seclab-<name>-" and "qemu-system" for name
// bake or probe. It is killed only when its heartbeat in tmpDir is
// older than staleAfter or missing. A fresh heartbeat means a live
// bake or probe owns it.
func sweepUnregistered(ctx context.Context, tmpDir string, staleAfter time.Duration, result *SweepResult) {
	pids, err := os.ReadDir("/proc")
	if err != nil {
		result.errf("sweep unregistered: read /proc: %v", err)
		return
	}
	for _, entry := range pids {
		if ctx.Err() != nil {
			return
		}
		pid, err := strconv.Atoi(entry.Name())
		if err != nil {
			continue
		}
		name, ok := bakeProbeCmdlineName(pid)
		if !ok {
			continue
		}
		result.Scanned++
		stale, err := bakeProbeHeartbeatStale(tmpDir, name, staleAfter)
		if err != nil {
			result.errf("sweep unregistered %s pid %d: %v", name, pid, err)
			continue
		}
		if !stale {
			result.Live++
			continue
		}
		if err := syscall.Kill(pid, syscall.SIGKILL); err != nil && !errors.Is(err, syscall.ESRCH) {
			result.errf("sweep unregistered %s: kill pid %d: %v", name, pid, err)
			continue
		}
		result.Killed++
	}
}

// bakeProbeCmdlineName reports whether the pid is a seclab bake or probe
// QEMU process, returning the name. The QEMU argv carries "qemu-system"
// and the -name value "seclab-<name>-<name>". Matching is substring
// based so a renamed-argv shell in tests reads the same way.
func bakeProbeCmdlineName(pid int) (string, bool) {
	raw, err := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", pid))
	if err != nil {
		return "", false
	}
	cmdline := string(raw)
	if !strings.Contains(cmdline, "qemu-system") {
		return "", false
	}
	for _, name := range []string{"bake", "probe"} {
		if strings.Contains(cmdline, "seclab-"+name+"-"+name) {
			return name, true
		}
	}
	return "", false
}

// bakeProbeHeartbeatStale reports whether the heartbeat for name is
// missing or older than staleAfter.
func bakeProbeHeartbeatStale(tmpDir, name string, staleAfter time.Duration) (bool, error) {
	raw, err := os.ReadFile(filepath.Join(tmpDir, name+".heartbeat"))
	if os.IsNotExist(err) {
		return true, nil
	}
	if err != nil {
		return false, err
	}
	stamp, err := time.Parse(time.RFC3339, strings.TrimSpace(string(raw)))
	if err != nil {
		// An unparseable heartbeat cannot prove liveness.
		return true, nil
	}
	return time.Since(stamp) > staleAfter, nil
}

// killAndWait signals the process and polls /proc until it is gone,
// the timeout elapses, or the context is done. A canceled context
// escalates to the caller's SIGKILL path immediately.
func killAndWait(ctx context.Context, pid int, timeout time.Duration) error {
	if err := syscall.Kill(pid, syscall.SIGTERM); err != nil {
		if errors.Is(err, syscall.ESRCH) {
			return nil
		}
		return fmt.Errorf("signal pid %d: %w", pid, err)
	}
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if _, alive := procStartTime(pid); !alive {
			return nil
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("stop pid %d: %w", pid, ctx.Err())
		case <-time.After(100 * time.Millisecond):
		}
	}
	return fmt.Errorf("pid %d still alive after %s", pid, timeout)
}

// CleanRuns removes run directories older than retention. Sweep should
// run first so no killed process still references them.
func (r *Registry) CleanRuns(ctx context.Context, retention time.Duration) ([]string, error) {
	ids, err := r.RunIDs()
	if err != nil {
		return nil, err
	}
	var removed []string
	for _, id := range ids {
		if ctx.Err() != nil {
			break
		}
		info, err := os.Stat(r.Dir(id))
		if err != nil {
			continue
		}
		if time.Since(info.ModTime()) <= retention {
			continue
		}
		if err := os.RemoveAll(r.Dir(id)); err != nil {
			return removed, fmt.Errorf("remove run %s: %w", id, err)
		}
		removed = append(removed, id)
	}
	return removed, nil
}

// procStartTime reports the process start time in clock ticks as
// recorded in /proc/<pid>/stat (field 22). The second return is false
// when the process does not exist or the field cannot be parsed.
func procStartTime(pid int) (int64, bool) {
	raw, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return 0, false
	}
	stat := string(raw)
	// The comm field may contain spaces and parentheses. Everything
	// after the final ')' is positional.
	idx := strings.LastIndexByte(stat, ')')
	if idx < 0 || idx+2 >= len(stat) {
		return 0, false
	}
	fields := strings.Fields(stat[idx+2:])
	// Fields start at state (field 3) and starttime is field 22.
	const starttimeOffset = 22 - 3
	if len(fields) <= starttimeOffset {
		return 0, false
	}
	start, err := strconv.ParseInt(fields[starttimeOffset], 10, 64)
	if err != nil {
		return 0, false
	}
	return start, true
}

// procCmdlineMatches reports whether the process cmdline contains every
// needle. Needles must be non-empty.
func procCmdlineMatches(pid int, needles ...string) bool {
	raw, err := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", pid))
	if err != nil {
		return false
	}
	cmdline := string(raw)
	return !slices.ContainsFunc(needles, func(n string) bool {
		return n == "" || !strings.Contains(cmdline, n)
	})
}
