package box

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/go-analyze/bulk"
)

// BoxAPI is the seam FakeBox implements. *Box satisfies it and
// executor code drives it, so controller logic tests run without QEMU.
type BoxAPI interface {
	Exec(ctx context.Context, cmd string) (ExecResult, error)
	ExecSudo(ctx context.Context, cmd string) (ExecResult, error)
	PushFile(ctx context.Context, local, remote string, mode uint32) error
	PullFile(ctx context.Context, remote, local string) error
	Forward(ctx context.Context, guestAddr string, guestPort int) (int, error)
	CloseForward(localPort int) error
	ApplyNetPolicy(ctx context.Context, p NetPolicy) error
}

// Lifecycle defaults for a box.
const (
	DefaultMemoryMB = 4096
	DefaultCPUs     = 2
	DefaultBoxName  = "box1"
	heartbeatEvery  = 30 * time.Second
	dockerInfoWait  = 60 * time.Second
	runIDPattern    = `^[a-z0-9][a-z0-9-]{0,63}$`
)

var runIDRe = regexp.MustCompile(runIDPattern)

// errDockerdDown marks the one boot failure that Ensure answers with a
// single recreate before giving up.
var errDockerdDown = errors.New("dockerd did not come up")

// ManagerConfig configures a Manager. Zero values pick defaults except
// CacheDir, which falls back to DefaultCacheDir.
type ManagerConfig struct {
	CacheDir string
	RunID    string // generated when empty
	BoxName  string // exactly one box per run

	MemoryMB    int
	CPUs        int
	DataDiskGB  int
	BootTimeout time.Duration

	// NoAutoBake fails when the golden image is missing instead of
	// baking it. --auto-bake (default on) clears it.
	NoAutoBake bool

	// Published lists guest ports to forward to host loopback. Host
	// ports are allocated from the ephemeral range and held for the run.
	Published []PublishedPort

	// SectoolBin and InteractshBin are explicit host binary paths.
	// Empty resolves co-located or PATH.
	SectoolBin    string
	InteractshBin string

	// InitialNetPolicy is applied as soon as SSH is up, before the
	// substrate checks. Pre-run mode relies on this.
	InitialNetPolicy *NetPolicy

	// Progress receives human-readable progress lines.
	Progress io.Writer
}

func (c *ManagerConfig) fillDefaults() error {
	if c.CacheDir == "" {
		dir, err := DefaultCacheDir()
		if err != nil {
			return err
		}
		c.CacheDir = dir
	}
	if c.RunID == "" {
		id, err := newRunID()
		if err != nil {
			return err
		}
		c.RunID = id
	}
	if !runIDRe.MatchString(c.RunID) {
		return fmt.Errorf("run id %q must match %s", c.RunID, runIDPattern)
	}
	if c.BoxName == "" {
		c.BoxName = DefaultBoxName
	}
	if c.MemoryMB <= 0 {
		c.MemoryMB = DefaultMemoryMB
	}
	if c.CPUs <= 0 {
		c.CPUs = DefaultCPUs
	}
	if c.DataDiskGB <= 0 {
		c.DataDiskGB = DefaultDataDiskGB
	}
	if c.BootTimeout <= 0 {
		c.BootTimeout = DefaultBootTimeout
	}
	if c.InitialNetPolicy != nil {
		normalized, err := c.InitialNetPolicy.Normalize()
		if err != nil {
			return err
		}
		c.InitialNetPolicy = &normalized
	}
	return nil
}

func newRunID() (string, error) {
	raw := make([]byte, 8)
	if _, err := rand.Read(raw); err != nil {
		return "", fmt.Errorf("generate run id: %w", err)
	}
	return hex.EncodeToString(raw), nil
}

// Manager owns every box in a run. A run uses exactly one box but the
// manager keeps the N-box shape.
type Manager struct {
	cfg   ManagerConfig
	reg   *Registry
	alloc *PortAllocator

	// lifecycleMu serializes Ensure, Recreate, and Teardown: a teardown
	// racing a recreate would leave a running VM that no registry entry
	// names, invisible to Sweep.
	lifecycleMu sync.Mutex

	mu            sync.Mutex
	boxes         []*Box
	state         *RunState
	ensured       bool
	stopHeartbeat chan struct{} // nil when no heartbeat runs

	recreates atomic.Uint64
}

// NewManager validates the config and prepares the registry without
// touching QEMU. Boot happens in Ensure.
func NewManager(cfg ManagerConfig) (*Manager, error) {
	if err := cfg.fillDefaults(); err != nil {
		return nil, err
	}
	return &Manager{
		cfg:           cfg,
		reg:           NewRegistry(cfg.CacheDir),
		alloc:         NewPortAllocator(),
		stopHeartbeat: make(chan struct{}),
	}, nil
}

// RunID is the run this manager owns.
func (m *Manager) RunID() string {
	return m.cfg.RunID
}

// Boxes returns the live boxes in placement order.
func (m *Manager) Boxes() []*Box {
	m.mu.Lock()
	defer m.mu.Unlock()
	return slices.Clone(m.boxes)
}

// Ensure boots or reuses boxes so the substrate is ready. It is
// idempotent within a manager: a second call waits for the first and
// then returns without changes. A dockerd that fails to come up
// triggers exactly one recreate before the error turns fatal.
func (m *Manager) Ensure(ctx context.Context) error {
	m.lifecycleMu.Lock()
	defer m.lifecycleMu.Unlock()

	m.mu.Lock()
	ensured := m.ensured
	m.mu.Unlock()
	if ensured {
		return nil
	}

	if err := CheckKVM(); err != nil {
		return err
	}
	golden, err := m.ensureGolden(ctx)
	if err != nil {
		return err
	}
	if golden.Arch != HostArch() {
		return fmt.Errorf("guest arch %s does not match host arch %s", golden.Arch, HostArch())
	}
	state, err := m.reg.Create(m.cfg.RunID)
	if err != nil {
		return err
	}
	m.mu.Lock()
	m.state = state
	m.mu.Unlock()

	b, err := m.newBox(golden)
	if err != nil {
		return err
	}
	m.mu.Lock()
	m.boxes = []*Box{b}
	m.mu.Unlock()

	bootErr := m.bootBox(ctx, b)
	if bootErr != nil {
		// Stop the VM so nothing leaks. Disks are kept for the retry and
		// dropped on final failure. Evidence (serial, exec logs) survives.
		b.teardown(ctx)
		if !errors.Is(bootErr, errDockerdDown) {
			m.cleanupFailedBoot(ctx, b)
			return bootErr
		}
		m.cfg.note("%s after boot, recreating once", errDockerdDown)
		if rerr := m.recreateBox(ctx, b); rerr != nil {
			m.cleanupFailedBoot(ctx, b)
			return fmt.Errorf("%w and recreate failed: %w", errDockerdDown, rerr)
		}
	}
	m.mu.Lock()
	m.ensured = true
	m.stopHeartbeatGoroutine()
	m.startHeartbeatLocked()
	m.mu.Unlock()
	return nil
}

// cleanupFailedBoot stops a box whose boot failed, drops its disks, and
// clears the ensured flag so the next Ensure boots again. The run
// directory and its evidence are kept.
func (m *Manager) cleanupFailedBoot(ctx context.Context, b *Box) {
	b.teardown(ctx)
	if err := b.disks.Remove(); err != nil {
		m.cfg.note("cleanup: %v", err)
	}
	m.mu.Lock()
	m.ensured = false
	m.mu.Unlock()
}

// Recreate discards the boot overlay and the data disk, reboots, and
// waits for SSH. Nothing survives, images included: the single-disk
// design keeps recreate the one clean-slate verb.
func (m *Manager) Recreate(ctx context.Context) error {
	m.lifecycleMu.Lock()
	defer m.lifecycleMu.Unlock()
	boxes := m.Boxes()
	if len(boxes) == 0 {
		return errors.New("recreate: Ensure has not run")
	}
	for _, b := range boxes {
		if err := m.recreateBox(ctx, b); err != nil {
			m.cleanupFailedBoot(ctx, b)
			return err
		}
	}
	return nil
}

// Teardown stops QEMU, removes per-run disks, and closes channels.
// Teardown is cleanup: it never returns an error. The run directory is
// kept with its evidence. Afterward the manager is not ensured, so a
// fresh Ensure boots a new box.
func (m *Manager) Teardown(ctx context.Context) {
	m.lifecycleMu.Lock()
	defer m.lifecycleMu.Unlock()
	m.mu.Lock()
	boxes := slices.Clone(m.boxes)
	state := m.state
	if state != nil {
		state.Boxes = nil
		state.Phase = PhaseStopped
	}
	m.stopHeartbeatGoroutine()
	m.mu.Unlock()

	for _, b := range boxes {
		b.teardown(ctx)
		if err := b.disks.Remove(); err != nil {
			m.cfg.note("teardown: %v", err)
		}
	}
	m.alloc.ReleaseAll()
	if state != nil {
		_ = m.reg.Save(state)
	}
	m.mu.Lock()
	m.boxes = nil
	m.ensured = false
	m.mu.Unlock()
}

// RecreateCount counts completed recreates. The MCP
// forward local port changes across a recreate, so callers compare the
// count and re-establish the forward when it moves.
func (m *Manager) RecreateCount() uint64 {
	return m.recreates.Load()
}

// ConnectionGeneration sums the SSH connection generations of every
// live box. It moves on every recreate or reconnect that rebinds the
// forwards, so callers can detect a changed MCP forward port.
func (m *Manager) ConnectionGeneration() uint64 {
	var total uint64
	for _, b := range m.Boxes() {
		b.mu.Lock()
		client := b.client
		b.mu.Unlock()
		if client != nil {
			total += client.Generation()
		}
	}
	return total
}

func (m *Manager) ensureGolden(ctx context.Context) (GoldenImage, error) {
	bakeCfg := BakeConfig{
		CacheDir:    m.cfg.CacheDir,
		MemoryMB:    m.cfg.MemoryMB,
		CPUs:        m.cfg.CPUs,
		BootTimeout: DefaultBakeBootTimeout,
		Progress:    m.cfg.Progress,
	}
	golden, err := ResolveGoldenImage(bakeCfg)
	if err == nil {
		return golden, m.probeGolden(ctx, bakeCfg, golden)
	}
	if !errors.Is(err, os.ErrNotExist) {
		return GoldenImage{}, err
	}
	if m.cfg.NoAutoBake {
		return GoldenImage{}, fmt.Errorf("golden image missing: %w (run seclab bake)", err)
	}
	golden, err = EnsureGoldenImage(ctx, bakeCfg)
	if err != nil {
		return GoldenImage{}, err
	}
	return golden, m.probeGolden(ctx, bakeCfg, golden)
}

// probeGolden runs the once-per-hash capability probe. It returns
// immediately when the .probed marker already exists.
func (m *Manager) probeGolden(ctx context.Context, cfg BakeConfig, golden GoldenImage) error {
	if err := ProbeGoldenImage(ctx, cfg, golden); err != nil {
		return fmt.Errorf("golden image probe: %w", err)
	}
	return nil
}

// newBox builds the single box: it resolves the run keypair and the
// pinned host key but allocates nothing yet.
func (m *Manager) newBox(golden GoldenImage) (*Box, error) {
	runDir := m.reg.Dir(m.cfg.RunID)
	signer, err := m.ensureRunKey(runDir)
	if err != nil {
		return nil, err
	}
	hostKey, err := LoadPinnedHostKey(golden.HostKeyPath)
	if err != nil {
		return nil, fmt.Errorf("pin host key: %w", err)
	}
	return &Box{
		name:      m.cfg.BoxName,
		runDir:    runDir,
		disks:     newRunDisks(runDir, m.cfg.BoxName),
		golden:    golden,
		runSigner: signer,
		hostKey:   hostKey,
		progress:  m.cfg.Progress,
		memMB:     m.cfg.MemoryMB,
		cpus:      m.cfg.CPUs,
	}, nil
}

// bootBox takes a box from nothing to ready: ports, disks, seed, QEMU,
// SSH, initial net policy, substrate checks, binary push.
func (m *Manager) bootBox(ctx context.Context, b *Box) error {
	m.writeState(func(s *RunState) { s.Phase = PhaseBooting })
	if err := b.allocatePorts(ctx, m.cfg, m.alloc); err != nil {
		return err
	}
	m.cfg.note("booting %s (ssh on 127.0.0.1:%d)", b.name, b.sshPort)
	if err := CreateOverlay(ctx, b.golden.Path, b.disks.Boot); err != nil {
		return err
	}
	if err := CreateDataDisk(ctx, b.disks.Data, m.cfg.DataDiskGB); err != nil {
		return err
	}
	if err := m.writeRunSeed(ctx, b); err != nil {
		return err
	}
	if err := b.launch(ctx, m.alloc); err != nil {
		return err
	}
	m.writeState(func(s *RunState) { s.Phase = PhaseProvisioning })

	client, err := waitForSSH(ctx, b.pidValue(), b.sshPort, b.runSigner, b.hostKey, pinHostKeyCallback(b.hostKey), m.cfg.BootTimeout, b.disks.SerialLog)
	if err != nil {
		return err
	}
	b.setClient(client)

	if m.cfg.InitialNetPolicy != nil {
		if err := b.ApplyNetPolicy(ctx, *m.cfg.InitialNetPolicy); err != nil {
			return err
		}
	}
	if err := m.waitSubstrate(ctx, b); err != nil {
		return err
	}
	if err := m.pushBinaries(ctx, b); err != nil {
		return err
	}
	m.writeState(func(s *RunState) { s.Phase = PhaseReady })
	return nil
}

// recreateBox boots the box from a fresh boot overlay and data disk.
// Nothing from the previous life survives.
func (m *Manager) recreateBox(ctx context.Context, b *Box) error {
	m.writeState(func(s *RunState) { s.Phase = PhaseRecreating })
	b.teardown(ctx)
	if err := b.disks.Remove(); err != nil {
		return fmt.Errorf("recreate: %w", err)
	}
	if err := CreateOverlay(ctx, b.golden.Path, b.disks.Boot); err != nil {
		return err
	}
	if err := CreateDataDisk(ctx, b.disks.Data, m.cfg.DataDiskGB); err != nil {
		return err
	}
	if err := m.writeRunSeed(ctx, b); err != nil {
		return err
	}
	if err := b.launch(ctx, m.alloc); err != nil {
		return err
	}
	// The registry records the new pid now, not at the next heartbeat: a
	// controller dying mid-recreate must leave a sweepable run.json.
	m.writeState(func(s *RunState) { s.Phase = PhaseProvisioning })

	client, err := waitForSSH(ctx, b.pidValue(), b.sshPort, b.runSigner, b.hostKey, pinHostKeyCallback(b.hostKey), m.cfg.BootTimeout, b.disks.SerialLog)
	if err != nil {
		return err
	}
	b.setClient(client)

	if m.cfg.InitialNetPolicy != nil {
		if err := b.ApplyNetPolicy(ctx, *m.cfg.InitialNetPolicy); err != nil {
			return err
		}
	}
	if err := m.waitSubstrate(ctx, b); err != nil {
		return err
	}
	if err := m.pushBinaries(ctx, b); err != nil {
		return err
	}
	m.recreates.Add(1)
	m.writeState(func(s *RunState) { s.Phase = PhaseReady })
	return nil
}

// waitSubstrate confirms dockerd and dnsmasq are running (60s poll). A
// dockerd failure is reported as errDockerdDown so Ensure can soft
// recreate once. Dnsmasq missing is a bake bug and always fatal.
// Transport errors are never classified as a dockerd outage: only a
// docker info that actually ran and failed means dockerd is down.
func (m *Manager) waitSubstrate(ctx context.Context, b *Box) error {
	deadline := time.Now().Add(dockerInfoWait)
	for {
		res, err := b.ExecSudo(ctx, "docker info >/dev/null 2>&1")
		if err != nil {
			return fmt.Errorf("substrate: docker info: %w", err)
		}
		if !res.Failed() {
			break
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("%w within %s (serial log: %s)", errDockerdDown, dockerInfoWait, b.disks.SerialLog)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(2 * time.Second):
		}
	}
	res, err := b.Exec(ctx, "pgrep -x dnsmasq >/dev/null 2>&1")
	if err != nil {
		return fmt.Errorf("check dnsmasq: %w", err)
	}
	if res.Failed() {
		return errors.New("dnsmasq is not running in the box; the golden image is missing it (bake bug)")
	}
	return nil
}

func (m *Manager) pushBinaries(ctx context.Context, b *Box) error {
	sectoolPath, err := ResolveSectool(m.cfg.SectoolBin)
	if err != nil {
		return err
	}
	interactshPath, err := ResolveInteractsh(m.cfg.InteractshBin, sectoolPath)
	if err != nil {
		return err
	}
	bins, err := ResolveBinaries(sectoolPath, interactshPath)
	if err != nil {
		return err
	}
	versions, err := PushBinaries(ctx, b, bins)
	if err != nil {
		return err
	}
	m.writeState(func(s *RunState) { s.Versions = versions })
	m.cfg.note("pushed binaries: %s", strings.Join(bulk.MapKeysSlice(versions), ", "))
	return nil
}

// singleBox returns the one box for the BoxAPI delegation methods.
func (m *Manager) singleBox() (*Box, error) {
	boxes := m.Boxes()
	if len(boxes) != 1 {
		return nil, errors.New("box: Ensure has not completed")
	}
	return boxes[0], nil
}

// PublishedPorts returns the hostfwd mappings allocated for the single
// box: host loopback port to guest port. Bring-up wiring joins these
// with the labdef publish list.
func (m *Manager) PublishedPorts() []PublishedPort {
	b, err := m.singleBox()
	if err != nil {
		return nil
	}
	return b.PublishedPorts()
}

// Exec runs a command on the single box (BoxAPI delegation).
func (m *Manager) Exec(ctx context.Context, cmd string) (ExecResult, error) {
	b, err := m.singleBox()
	if err != nil {
		return ExecResult{}, err
	}
	return b.Exec(ctx, cmd)
}

// ExecSudo runs a command as root on the single box (BoxAPI delegation).
func (m *Manager) ExecSudo(ctx context.Context, cmd string) (ExecResult, error) {
	b, err := m.singleBox()
	if err != nil {
		return ExecResult{}, err
	}
	return b.ExecSudo(ctx, cmd)
}

// PushFile copies a host file to the single box (BoxAPI delegation).
func (m *Manager) PushFile(ctx context.Context, local, remote string, mode uint32) error {
	b, err := m.singleBox()
	if err != nil {
		return err
	}
	return b.PushFile(ctx, local, remote, mode)
}

// PullFile copies a guest file from the single box (BoxAPI delegation).
func (m *Manager) PullFile(ctx context.Context, remote, local string) error {
	b, err := m.singleBox()
	if err != nil {
		return err
	}
	return b.PullFile(ctx, remote, local)
}

// Forward opens a local forward on the single box (BoxAPI delegation).
func (m *Manager) Forward(ctx context.Context, guestAddr string, guestPort int) (int, error) {
	b, err := m.singleBox()
	if err != nil {
		return 0, err
	}
	return b.Forward(ctx, guestAddr, guestPort)
}

// CloseForward closes one forward on the single box (BoxAPI delegation).
func (m *Manager) CloseForward(localPort int) error {
	b, err := m.singleBox()
	if err != nil {
		return err
	}
	return b.CloseForward(localPort)
}

// ApplyNetPolicy applies the policy on the single box (BoxAPI delegation).
func (m *Manager) ApplyNetPolicy(ctx context.Context, p NetPolicy) error {
	b, err := m.singleBox()
	if err != nil {
		return err
	}
	return b.ApplyNetPolicy(ctx, p)
}

var _ BoxAPI = (*Manager)(nil)

// startHeartbeatLocked launches the run.json heartbeat goroutine. The
// caller holds m.mu. A previous goroutine must already be stopped.
func (m *Manager) startHeartbeatLocked() {
	m.stopHeartbeat = make(chan struct{})
	stop := m.stopHeartbeat
	go func() {
		ticker := time.NewTicker(heartbeatEvery)
		defer ticker.Stop()
		for {
			select {
			case <-stop:
				return
			case <-ticker.C:
				// Touch saves the current state through writeState so the
				// heartbeat never regresses phase or box entries from a
				// concurrent phase write.
				m.writeState(func(*RunState) {})
			}
		}
	}()
}

// stopHeartbeatGoroutine stops a running heartbeat, if any. The caller
// holds m.mu.
func (m *Manager) stopHeartbeatGoroutine() {
	stop := m.stopHeartbeat
	m.stopHeartbeat = nil
	if stop != nil {
		close(stop)
	}
}

// writeState applies fn to the run state under the lock, then persists
// a copy outside the lock. Phase writes and the heartbeat share it so
// a stale snapshot can never regress what was already saved.
func (m *Manager) writeState(fn func(*RunState)) {
	m.mu.Lock()
	if m.state == nil {
		m.mu.Unlock()
		return
	}
	fn(m.state)
	snapshot := *m.state
	snapshot.Boxes = make([]BoxEntry, len(m.boxes))
	for i, b := range m.boxes {
		snapshot.Boxes[i] = b.entry()
	}
	m.mu.Unlock()
	_ = m.reg.Save(&snapshot)
}

var _ BoxAPI = (*Box)(nil)

// note emits a progress line for non-fatal conditions, such as the
// defense-in-depth DOCKER-USER jump failing to install.
func (b *Box) note(format string, args ...any) {
	if b.progress != nil {
		_, _ = fmt.Fprintf(b.progress, format+"\n", args...)
	}
}

func (c *ManagerConfig) note(format string, args ...any) {
	if c.Progress != nil {
		_, _ = fmt.Fprintf(c.Progress, format+"\n", args...)
	}
}
