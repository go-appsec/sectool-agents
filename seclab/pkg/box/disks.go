package box

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// DefaultDataDiskGB is the size of the per-run docker data disk.
const DefaultDataDiskGB = 20

// runDisks holds the on-disk paths for one box's disks and seed.
type runDisks struct {
	Boot      string
	Data      string
	SeedISO   string
	PIDFile   string
	SerialLog string
}

func newRunDisks(runDir, boxName string) runDisks {
	dir := filepath.Join(runDir, "disks")
	return runDisks{
		Boot:      filepath.Join(dir, boxName+"-boot.qcow2"),
		Data:      filepath.Join(dir, boxName+"-data.qcow2"),
		SeedISO:   filepath.Join(dir, boxName+"-seed.iso"),
		PIDFile:   filepath.Join(dir, boxName+".pid"),
		SerialLog: filepath.Join(runDir, "evidence", "serial-"+boxName+".log"),
	}
}

// Remove deletes every disk and seed artifact for the box. The serial
// log is evidence and is kept.
func (d runDisks) Remove() error {
	for _, path := range []string{d.Boot, d.Data, d.SeedISO, d.PIDFile} {
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("remove %s: %w", filepath.Base(path), err)
		}
	}
	return nil
}

// CreateOverlay stacks a fresh qcow2 overlay on top of a backing image.
func CreateOverlay(ctx context.Context, backing, overlay string) error {
	if err := os.MkdirAll(filepath.Dir(overlay), 0o755); err != nil {
		return fmt.Errorf("overlay: %w", err)
	}
	if err := os.Remove(overlay); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("overlay: remove stale: %w", err)
	}
	args := []string{"create", "-f", "qcow2", "-b", backing, "-F", "qcow2", overlay}
	if out, err := runQemuImg(ctx, args); err != nil {
		return fmt.Errorf("overlay: %w: %s", err, out)
	}
	return nil
}

// CreateDataDisk produces a fresh qcow2 data disk of the given size. It
// is created raw first so an allocation failure surfaces before any
// qcow2 metadata is written, then converted. Data disks are per-run
// and dropped at teardown.
func CreateDataDisk(ctx context.Context, path string, sizeGB int) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return fmt.Errorf("data disk: %w", err)
	}
	raw := path + ".tmp"
	if err := os.Remove(raw); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("data disk: %w", err)
	}
	size := fmt.Sprintf("%dG", sizeGB)
	if out, err := runQemuImg(ctx, []string{"create", "-f", "raw", raw, size}); err != nil {
		return fmt.Errorf("data disk: %w: %s", err, out)
	}
	if out, err := runQemuImg(ctx, []string{"convert", "-f", "raw", "-O", "qcow2", raw, path}); err != nil {
		_ = os.Remove(raw)
		return fmt.Errorf("data disk: %w: %s", err, out)
	}
	if err := os.Remove(raw); err != nil {
		return fmt.Errorf("data disk: %w", err)
	}
	return nil
}

func runQemuImg(ctx context.Context, args []string) (string, error) {
	cmd := exec.CommandContext(ctx, "qemu-img", args...)
	var stderr strings.Builder
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("qemu-img %s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(stderr.String()))
	}
	return string(out), nil
}
