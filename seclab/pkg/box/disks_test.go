package box

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRunDisksLayout(t *testing.T) {
	t.Parallel()

	disks := newRunDisks("/run", "box1")
	assert.Equal(t, filepath.Join("/run", "disks", "box1-boot.qcow2"), disks.Boot)
	assert.Equal(t, filepath.Join("/run", "disks", "box1-data.qcow2"), disks.Data)
	assert.Equal(t, filepath.Join("/run", "disks", "box1-seed.iso"), disks.SeedISO)
	assert.Equal(t, filepath.Join("/run", "disks", "box1.pid"), disks.PIDFile)
	assert.Equal(t, filepath.Join("/run", "evidence", "serial-box1.log"), disks.SerialLog)
}

func TestRunDisksRemove(t *testing.T) {
	t.Parallel()

	root := t.TempDir()
	disks := newRunDisks(root, "box1")
	require.NoError(t, os.MkdirAll(filepath.Join(root, "disks"), 0o755))
	require.NoError(t, os.MkdirAll(filepath.Dir(disks.SerialLog), 0o755))
	for _, path := range []string{disks.Boot, disks.Data, disks.SeedISO, disks.PIDFile, disks.SerialLog} {
		require.NoError(t, os.WriteFile(path, []byte("x"), 0o644))
	}

	require.NoError(t, disks.Remove())

	for _, path := range []string{disks.Boot, disks.Data, disks.SeedISO, disks.PIDFile} {
		_, err := os.Stat(path)
		assert.True(t, os.IsNotExist(err))
	}
	// The serial log is evidence and survives.
	assert.FileExists(t, disks.SerialLog)
}

func TestRunDisksRemoveIdempotent(t *testing.T) {
	t.Parallel()

	disks := newRunDisks(t.TempDir(), "box1")
	assert.NoError(t, disks.Remove())
}

func TestCreateDataDisk(t *testing.T) {
	t.Parallel()

	if _, err := lookPath("qemu-img"); err != nil {
		t.Skip("qemu-img not on PATH")
	}

	path := filepath.Join(t.TempDir(), "data.qcow2")
	require.NoError(t, CreateDataDisk(t.Context(), path, 1))
	info, err := os.Stat(path)
	require.NoError(t, err)
	assert.Positive(t, info.Size())

	// Recreating over an existing file works.
	require.NoError(t, CreateDataDisk(t.Context(), path, 1))
}

func TestCreateOverlay(t *testing.T) {
	t.Parallel()

	if _, err := lookPath("qemu-img"); err != nil {
		t.Skip("qemu-img not on PATH")
	}

	// A tiny real backing image: qemu-img validates the backing format
	// before creating the overlay.
	backing := filepath.Join(t.TempDir(), "golden.qcow2")
	if out, err := runQemuImg(t.Context(), []string{"create", "-f", "qcow2", backing, "1M"}); err != nil {
		t.Fatalf("qemu-img create backing: %v: %s", err, out)
	}
	overlay := filepath.Join(t.TempDir(), "boot.qcow2")
	require.NoError(t, CreateOverlay(t.Context(), backing, overlay))
	assert.FileExists(t, overlay)

	// Recreating over an existing overlay replaces it.
	require.NoError(t, CreateOverlay(t.Context(), backing, overlay))
	assert.FileExists(t, overlay)
}
