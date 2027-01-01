package box

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// QEMUBin returns the qemu-system binary name for an architecture.
// QEMU ships aarch64 as qemu-system-aarch64, not qemu-system-arm64.
func QEMUBin(arch string) string {
	if arch == "arm64" {
		arch = "aarch64"
	}
	return "qemu-system-" + arch
}

// qemuTermGrace is how long stopQEMU waits for a clean exit after
// SIGTERM before escalating to SIGKILL.
const qemuTermGrace = 10 * time.Second

// QEMUMachine returns the default machine type for an architecture. The
// amd64 genericcloud image boots via BIOS on the i440fx machine. Arm64
// needs the virt machine with UEFI firmware.
func QEMUMachine(arch string) string {
	if arch == "arm64" || arch == "aarch64" {
		return "virt"
	}
	return "pc"
}

// PublishedPort is one hostfwd rule exposing a guest port on host
// loopback.
type PublishedPort struct {
	Host  int
	Guest int
	Proto string // "tcp" (default) or "udp"
}

// LaunchConfig carries everything needed to start one QEMU box.
type LaunchConfig struct {
	Arch      string
	MemoryMB  int
	CPUs      int
	BootDisk  string
	DataDisk  string
	SeedISO   string
	SSHPort   int
	Published []PublishedPort
	SerialLog string
	PIDFile   string
	RunID     string
	BoxName   string
}

// Validate reports a missing required field.
func (c LaunchConfig) Validate() error {
	required := map[string]string{
		"arch":       c.Arch,
		"boot disk":  c.BootDisk,
		"seed iso":   c.SeedISO,
		"serial log": c.SerialLog,
		"pidfile":    c.PIDFile,
		"run id":     c.RunID,
		"box name":   c.BoxName,
	}
	for name, value := range required {
		if value == "" {
			return fmt.Errorf("qemu: %s is required", name)
		}
	}
	if c.MemoryMB <= 0 || c.CPUs <= 0 || c.SSHPort <= 0 {
		return errors.New("qemu: memory, cpus, and ssh port must be positive")
	}
	return nil
}

// BuildArgs renders the QEMU command line. Egress is never restricted at
// the slirp layer: in-guest nftables owns the network policy.
// Every forward binds host loopback only. Commas in the -drive and
// -chardev file paths are doubled because QEMU's option parser treats a
// comma as a separator there.
func (c LaunchConfig) BuildArgs() []string {
	machine := QEMUMachine(c.Arch)
	args := []string{
		"-name", "seclab-" + c.RunID + "-" + c.BoxName,
		"-accel", "kvm",
		"-cpu", "host",
		"-machine", machine,
		"-m", strconv.Itoa(c.MemoryMB),
		"-smp", strconv.Itoa(c.CPUs),
		"-drive", "file=" + escapeQemuPath(c.BootDisk) + ",if=virtio,format=qcow2",
	}
	if c.DataDisk != "" {
		args = append(args, "-drive", "file="+escapeQemuPath(c.DataDisk)+",if=virtio,format=qcow2")
	}
	args = append(args,
		"-netdev", c.netdevArg(),
		"-device", "virtio-net-pci,netdev=n0",
		"-drive", "file="+escapeQemuPath(c.SeedISO)+",if=virtio,media=cdrom,format=raw",
		"-chardev", "file,id=seclabser,path="+escapeQemuPath(c.SerialLog)+",append=on",
		"-serial", "chardev:seclabser",
		"-display", "none",
		"-daemonize",
		"-pidfile", c.PIDFile,
	)
	return args
}

// escapeQemuPath doubles commas so QEMU's -drive and -chardev option
// parsers keep the full path intact.
func escapeQemuPath(p string) string {
	return strings.ReplaceAll(p, ",", ",,")
}

func (c LaunchConfig) netdevArg() string {
	var b strings.Builder
	b.WriteString("user,id=n0,restrict=off")
	b.WriteString(",hostfwd=tcp:127.0.0.1:" + strconv.Itoa(c.SSHPort) + "-:22")
	for _, p := range c.Published {
		proto := p.Proto
		if proto == "" {
			proto = "tcp"
		}
		b.WriteString(",hostfwd=" + proto + ":127.0.0.1:" + strconv.Itoa(p.Host) + "-:" + strconv.Itoa(p.Guest))
	}
	return b.String()
}

// LaunchQEMU starts the daemonized QEMU process and returns the pid of
// the running VM read back from the pidfile. A stale pidfile from a
// previous VM is removed first, and post-fork QEMU errors land in
// <pidfile>.qemu.log so a lost daemon leaves evidence.
func LaunchQEMU(ctx context.Context, cfg LaunchConfig) (int, error) {
	if err := cfg.Validate(); err != nil {
		return 0, err
	}
	for _, dir := range []string{cfg.SerialLog, cfg.PIDFile} {
		if err := os.MkdirAll(filepath.Dir(dir), 0o755); err != nil {
			return 0, fmt.Errorf("qemu: create %s dir: %w", dir, err)
		}
	}
	if err := os.Remove(cfg.PIDFile); err != nil && !os.IsNotExist(err) {
		return 0, fmt.Errorf("qemu: remove stale pidfile: %w", err)
	}
	qemuLog := cfg.PIDFile + ".qemu.log"
	cmd := exec.CommandContext(ctx, QEMUBin(cfg.Arch), append(cfg.BuildArgs(), "-D", qemuLog)...)
	// A context cancel during the daemonize handshake must not kill the
	// parent before the pidfile lands: the daemonized child would leak
	// with no pid recorded.
	cmd.Cancel = func() error { return nil }
	var stderr strings.Builder
	cmd.Stderr = &stderr
	cmd.Stdout = &stderr
	if err := cmd.Run(); err != nil {
		// One non-blocking pidfile read: QEMU may have recorded the pid
		// before failing, so the VM is stopped instead of leaked.
		if pid, ok := tryReadPIDFile(cfg.PIDFile); ok {
			StopQEMU(ctx, pid)
		}
		return 0, fmt.Errorf("qemu: launch: %w: %s", err, strings.TrimSpace(stderr.String()))
	}
	pid, err := readPIDFile(cfg.PIDFile)
	if err != nil {
		return 0, fmt.Errorf("qemu: launch: %w", err)
	}
	if _, alive := procStartTime(pid); !alive {
		return 0, fmt.Errorf("qemu: launch: process %d exited immediately: %s", pid, strings.TrimSpace(fileTail(qemuLog, 2*1024)))
	}
	return pid, nil
}

// fileTail returns the last chunk of a file for failure messages.
func fileTail(path string, max int64) string {
	f, err := os.Open(path)
	if err != nil {
		return "no log"
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil {
		return "no log"
	}
	offset := info.Size() - max
	if offset < 0 {
		offset = 0
	}
	raw := make([]byte, info.Size()-offset)
	if _, err := f.ReadAt(raw, offset); err != nil && err != io.EOF {
		return "no log"
	}
	return string(raw)
}

func readPIDFile(path string) (int, error) {
	deadline := time.Now().Add(5 * time.Second)
	for {
		pid, ok := tryReadPIDFile(path)
		if ok {
			return pid, nil
		}
		if time.Now().After(deadline) {
			return 0, fmt.Errorf("read pidfile %s: no usable pid recorded", path)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// tryReadPIDFile makes one non-blocking read of a recorded pidfile.
func tryReadPIDFile(path string) (int, bool) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return 0, false
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(raw)))
	if err != nil || pid <= 0 {
		return 0, false
	}
	return pid, true
}

// StopQEMU terminates the VM process, escalating to SIGKILL when the
// context is done. It is cleanup, so it reports failure without failing
// the caller.
func StopQEMU(ctx context.Context, pid int) bool {
	return stopQEMU(ctx, pid, 0)
}

// stopQEMU signals pid only when it still names the launched VM: a
// process whose /proc starttime differs from the recorded one, or whose
// cmdline is not QEMU, is left alone so a recycled pid is never killed.
func stopQEMU(ctx context.Context, pid int, wantStart int64) bool {
	if pid <= 0 {
		return true
	}
	start, alive := procStartTime(pid)
	if !alive {
		return true
	}
	if wantStart > 0 && start != wantStart {
		return true
	}
	if !procCmdlineMatches(pid, "qemu-system") {
		return true
	}
	if err := killAndWait(ctx, pid, qemuTermGrace); err != nil {
		_ = syscall.Kill(pid, syscall.SIGKILL)
	}
	_, alive = procStartTime(pid)
	return !alive
}

// HostArch is the architecture boxes are built and booted for. Guest
// arch must equal host arch.
func HostArch() string {
	arch := runtime.GOARCH
	if arch == "386" {
		return "i386"
	}
	return arch
}
