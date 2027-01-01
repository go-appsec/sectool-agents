package box

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// snapshotDir env var redirects snapshot storage. Empty disables
// snapshot comparison entirely (CI without the fixtures).
const snapshotDirEnv = "SECLAB_SNAPSHOT_DIR"

// assertSnapshot compares output against a checked-in snapshot file
// under $SECLAB_SNAPSHOT_DIR/<group>/<name>. Snapshots are opt-in via
// the env var so the repo does not carry platform-dependent fixtures.
func assertSnapshot(t *testing.T, output, group, name string) {
	t.Helper()
	dir := os.Getenv(snapshotDirEnv)
	if dir == "" {
		return
	}
	path := filepath.Join(dir, group, name)
	existing, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o755))
		require.NoError(t, os.WriteFile(path, []byte(output), 0o644))
		return
	}
	require.NoError(t, err)
	assert.Equal(t, string(existing), output, "snapshot %s", path)
}
