package box

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDefaultCacheDir(t *testing.T) {
	// Mutates process env, so serial.
	t.Run("env var wins", func(t *testing.T) {
		dir := t.TempDir()
		t.Setenv("SECLAB_CACHE", dir)
		resolved, err := DefaultCacheDir()
		require.NoError(t, err)
		assert.Equal(t, dir, resolved)
	})

	t.Run("falls back to user cache dir", func(t *testing.T) {
		t.Setenv("SECLAB_CACHE", "")
		t.Setenv("XDG_CACHE_HOME", t.TempDir())
		resolved, err := DefaultCacheDir()
		require.NoError(t, err)
		assert.Contains(t, resolved, "seclab")
	})

	t.Run("creates the directory", func(t *testing.T) {
		base := t.TempDir()
		t.Setenv("SECLAB_CACHE", filepath.Join(base, "nested", "cache"))
		resolved, err := DefaultCacheDir()
		require.NoError(t, err)
		info, err := os.Stat(resolved)
		require.NoError(t, err)
		assert.True(t, info.IsDir())
	})
}
