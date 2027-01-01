package labdef

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// refsDef returns a local-dir definition whose references resolve
// against the layout refsLayout writes.
func refsDef() *Definition {
	def := validDef()
	def.Source = Source{Kind: SourceLocalDir, Path: ".", Copy: []string{"compose.yaml", "scripts"}}
	def.Health = []HealthGate{{
		Name:    "up",
		From:    "vantage:client",
		Script:  "./scripts/check.sh",
		Timeout: DefaultGateTimeout,
	}}
	def.Examples = []string{"docs/walkthrough.md"}
	return def
}

// refsLayout writes the host files a local-dir labdef references.
func refsLayout(t *testing.T, root string) {
	t.Helper()
	require.NoError(t, os.MkdirAll(filepath.Join(root, "scripts"), 0o755))
	require.NoError(t, os.MkdirAll(filepath.Join(root, "docs"), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(root, "compose.yaml"), []byte("services: {}\n"), 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(root, "scripts", "check.sh"), []byte("#!/bin/sh\n"), 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(root, "docs", "walkthrough.md"), []byte("doc"), 0o644))
}

func TestCheckHostRefs(t *testing.T) {
	t.Parallel()

	t.Run("all present", func(t *testing.T) {
		root := t.TempDir()
		refsLayout(t, root)
		assert.NoError(t, CheckHostRefs(refsDef(), root))
	})

	t.Run("missing compose", func(t *testing.T) {
		root := t.TempDir()
		refsLayout(t, root)
		require.NoError(t, os.Remove(filepath.Join(root, "compose.yaml")))
		err := CheckHostRefs(refsDef(), root)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "start.compose")
	})

	t.Run("missing copy entry", func(t *testing.T) {
		root := t.TempDir()
		refsLayout(t, root)
		require.NoError(t, os.RemoveAll(filepath.Join(root, "scripts")))
		err := CheckHostRefs(refsDef(), root)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "source.copy scripts")
	})

	t.Run("compose not covered by copy", func(t *testing.T) {
		root := t.TempDir()
		refsLayout(t, root)
		def := refsDef()
		def.Source.Copy = []string{"scripts"}
		err := CheckHostRefs(def, root)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "is not covered by source.copy")
	})

	t.Run("missing script", func(t *testing.T) {
		root := t.TempDir()
		refsLayout(t, root)
		require.NoError(t, os.Remove(filepath.Join(root, "scripts", "check.sh")))
		err := CheckHostRefs(refsDef(), root)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "health[0].script")
	})

	t.Run("missing example", func(t *testing.T) {
		root := t.TempDir()
		refsLayout(t, root)
		require.NoError(t, os.Remove(filepath.Join(root, "docs", "walkthrough.md")))
		err := CheckHostRefs(refsDef(), root)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "examples[0]")
	})

	t.Run("images kind missing compose", func(t *testing.T) {
		root := t.TempDir()
		def := validDef()
		def.Source = Source{Kind: SourceImages}
		err := CheckHostRefs(def, root)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "start.compose")
	})

	t.Run("images kind rejects script gates", func(t *testing.T) {
		root := t.TempDir()
		refsLayout(t, root)
		def := refsDef()
		def.Source = Source{Kind: SourceImages}
		err := CheckHostRefs(def, root)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "images source carries only compose files")
	})

	t.Run("git kind skips compose and script", func(t *testing.T) {
		root := t.TempDir()
		def := refsDef()
		def.Source = Source{Kind: SourceGit, Path: "https://example.com/app.git"}
		err := CheckHostRefs(def, root)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "examples[0]")
		assert.NotContains(t, err.Error(), "start.compose")
		assert.NotContains(t, err.Error(), "health[0].script")
	})

	t.Run("source path parent resolves", func(t *testing.T) {
		appRoot := t.TempDir()
		refsLayout(t, appRoot)
		// The labdef sits one level below the app root it references; the
		// example stays labdef-relative.
		labdefDir := filepath.Join(appRoot, ".seclab")
		require.NoError(t, os.MkdirAll(filepath.Join(labdefDir, "docs"), 0o755))
		require.NoError(t, os.WriteFile(filepath.Join(labdefDir, "docs", "walkthrough.md"), []byte("doc"), 0o644))
		def := refsDef()
		def.Source.Path = ".."
		assert.NoError(t, CheckHostRefs(def, labdefDir))
	})
}

func TestCheckHostRefsAbsoluteSourcePath(t *testing.T) {
	t.Parallel()

	appRoot := t.TempDir()
	refsLayout(t, appRoot)
	labdefDir := t.TempDir()
	// Examples stay labdef-relative, so the layout needs one here too.
	require.NoError(t, os.MkdirAll(filepath.Join(labdefDir, "docs"), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(labdefDir, "docs", "walkthrough.md"), []byte("doc"), 0o644))
	def := refsDef()
	def.Source.Path = appRoot
	assert.NoError(t, CheckHostRefs(def, labdefDir))
}
