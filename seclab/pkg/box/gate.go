package box

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"time"
)

// kvmDevice is the KVM character device QEMU needs for acceleration.
// There is no TCG fallback, KVM acceleration is required.
const kvmDevice = "/dev/kvm"

// CheckKVM fails with the exact missing item when /dev/kvm does not
// exist or cannot be opened.
func CheckKVM() error {
	f, err := os.OpenFile(kvmDevice, os.O_RDWR, 0)
	if err != nil {
		if os.IsNotExist(err) {
			return fmt.Errorf("capability gate: %s does not exist; KVM is required", kvmDevice)
		}
		return fmt.Errorf("capability gate: %s exists but cannot be opened (add your user to the kvm group): %w", kvmDevice, err)
	}
	_ = f.Close()
	return nil
}

// CheckQEMU fails when the qemu-system binary for the host arch is not
// on PATH.
func CheckQEMU() error {
	bin := QEMUBin(HostArch())
	if _, err := lookPath(bin); err != nil {
		return fmt.Errorf("capability gate: %s not found on PATH", bin)
	}
	return nil
}

// CheckQemuImg fails when qemu-img is not on PATH.
func CheckQemuImg() error {
	if _, err := lookPath("qemu-img"); err != nil {
		return errors.New("capability gate: qemu-img not found on PATH")
	}
	return nil
}

// CheckISOTool fails when no seed ISO generator is installed.
func CheckISOTool() error {
	if FindISOTool() == "" {
		return errors.New("capability gate: genisoimage or xorriso not found on PATH (install genisoimage)")
	}
	return nil
}

// DoctorResult reports one capability gate outcome.
type DoctorResult struct {
	Check string
	Err   error
	// Advisory marks a result that never fails the command: it prints as
	// a warning, for checks only some workflows need.
	Advisory bool
}

// OK reports whether the check passed.
func (r DoctorResult) OK() bool {
	return r.Err == nil
}

// DoctorOptions carries the optional explicit binary paths RunDoctor
// checks. Zero values resolve from PATH.
type DoctorOptions struct {
	SectoolBin    string
	InteractshBin string
}

// ToolkitImage is the vantage image the examples and author-written
// labdefs reference. It is built locally and exists in no registry.
const ToolkitImage = "seclab/toolkit:latest"

// RunDoctor runs every static capability check. The golden-image boot
// probe is separate (ProbeGoldenImage) and runs once per hash. The host
// docker and toolkit checks are advisory: isolate-mode runs against
// registry images need neither.
func RunDoctor(opts DoctorOptions) []DoctorResult {
	host := HostArch()
	sectoolPath, sectoolErr := ResolveSectool(opts.SectoolBin)
	dockerErr := CheckHostDocker()
	return []DoctorResult{
		{"kvm", CheckKVM(), false},
		{"qemu-" + host, CheckQEMU(), false},
		{"qemu-img", CheckQemuImg(), false},
		{"iso-tool", CheckISOTool(), false},
		{"host-arch-supported", checkBaseImagePinned(host), false},
		{"sectool", sectoolErr, false},
		{"interactsh-srv", CheckInteractsh(opts.InteractshBin, sectoolPath), false},
		{"docker", dockerErr, true},
		{"toolkit-image", checkToolkitImage(dockerErr, dockerImageInspect), true},
	}
}

// CheckHostDocker fails when the docker CLI is missing or its daemon is
// unreachable. Pre-run image seeding and the toolkit build run through
// it on the host.
func CheckHostDocker() error {
	return checkHostDocker(lookPath, dockerInfo)
}

// checkHostDocker is CheckHostDocker over injectable lookups.
func checkHostDocker(look func(string) (string, error), info func(bin string) error) error {
	bin, err := look("docker")
	if err != nil {
		return errors.New("docker not found on PATH (pre-run image seeding and the toolkit build need it)")
	}
	if err := info(bin); err != nil {
		return fmt.Errorf("docker daemon unreachable: %w", err)
	}
	return nil
}

// dockerInfo probes the daemon behind the docker CLI.
func dockerInfo(bin string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if out, err := exec.CommandContext(ctx, bin, "info", "--format", "{{.ServerVersion}}").CombinedOutput(); err != nil {
		return fmt.Errorf("%w: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

// dockerImageInspect reports whether image is in the host daemon.
func dockerImageInspect(image string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return exec.CommandContext(ctx, "docker", "image", "inspect", image).Run()
}

// checkToolkitImage reports the toolkit image missing from the host
// daemon, or skipped when docker itself is unavailable.
func checkToolkitImage(dockerErr error, inspect func(image string) error) error {
	if dockerErr != nil {
		return fmt.Errorf("skipped: %w", dockerErr)
	}
	if err := inspect(ToolkitImage); err != nil {
		return fmt.Errorf("%s not in the host docker daemon; build it once: docker build -t %s seclab/images/toolkit", ToolkitImage, ToolkitImage)
	}
	return nil
}

// CheckInteractsh fails when no usable interactsh-srv binary resolves.
// sectoolPath, when non-empty, narrows the co-located lookup.
func CheckInteractsh(explicit, sectoolPath string) error {
	_, err := ResolveInteractsh(explicit, sectoolPath)
	return err
}

// checkBaseImagePinned reports whether the host arch has a pinned base
// image. arm64 is pinned but not bootable.
func checkBaseImagePinned(arch string) error {
	if arch == "arm64" {
		return errors.New("arm64 is not bootable in v1 (no UEFI firmware wiring); supported: amd64")
	}
	if _, ok := baseImages[arch]; ok {
		return nil
	}
	return fmt.Errorf("no pinned base image for host arch %s (supported: amd64; running %s)", arch, runtime.GOARCH)
}
