package cli

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestMainDispatch(t *testing.T) {
	t.Run("version exits zero", func(t *testing.T) {
		assert.Equal(t, 0, Main([]string{"version"}))
	})

	t.Run("help exits zero", func(t *testing.T) {
		assert.Equal(t, 0, Main([]string{"help"}))
		assert.Equal(t, 0, Main([]string{"--help"}))
	})

	t.Run("no args exits two", func(t *testing.T) {
		assert.Equal(t, 2, Main(nil))
	})

	t.Run("passthrough after double dash is ignored", func(t *testing.T) {
		assert.Equal(t, 0, Main([]string{"version", "--", "--future-flag"}))
		assert.Equal(t, 2, Main([]string{"bogus", "--", "--future-flag"}))
	})

	t.Run("unknown command exits two", func(t *testing.T) {
		assert.Equal(t, 2, Main([]string{"bogus"}))
	})

	t.Run("help command prints per-command usage", func(t *testing.T) {
		assert.Equal(t, 0, Main([]string{"help", "run"}))
		assert.Equal(t, 0, Main([]string{"help", "clean"}))
		assert.Equal(t, 2, Main([]string{"help", "bogus"}))
	})

	t.Run("subcommand help flag exits zero", func(t *testing.T) {
		assert.Equal(t, 0, Main([]string{"run", "-h"}))
		assert.Equal(t, 0, Main([]string{"clean", "--help"}))
	})
}

func TestMainDoctor(t *testing.T) {
	// The exit code depends on host capabilities, either outcome is valid.
	code := Main([]string{"doctor"})
	assert.Contains(t, []int{0, 1}, code)
}

func TestMainBakeRejectsPositional(t *testing.T) {
	assert.Equal(t, 2, Main([]string{"bake", "stray"}))
}

func TestMainCleanRejectsPositional(t *testing.T) {
	assert.Equal(t, 2, Main([]string{"clean", "stray"}))
}

func TestResolveCacheDir(t *testing.T) {
	t.Run("explicit wins", func(t *testing.T) {
		resolved, err := resolveCacheDir("/tmp/explicit")
		require.NoError(t, err)
		assert.Equal(t, "/tmp/explicit", resolved)
	})
}
