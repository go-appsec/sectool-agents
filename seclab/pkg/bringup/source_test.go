package bringup

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/go-appsec/sectool-agents/seclab/pkg/labdef"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSourceCopyRespectsCopyList(t *testing.T) {
	t.Parallel()

	env := newTestEnv(t, nil)
	hostRoot := env.ex.HostRoot
	require.NoError(t, os.WriteFile(filepath.Join(hostRoot, "extra.txt"), []byte("ignored"), 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(hostRoot, "scripts", "other.sh"), []byte("#!/bin/sh\n"), 0o755))

	_, err := env.ex.stepSource(t.Context(), &stepLog{})
	require.NoError(t, err)

	pushed := make(map[string][]byte)
	for path, content := range env.fb.PushedFiles {
		pushed[path] = content
	}
	assert.Contains(t, pushed, "/lab/src/compose.yaml")
	assert.Contains(t, pushed, "/lab/src/scripts/check-login.sh")
	assert.Contains(t, pushed, "/lab/src/scripts/other.sh", "trees are copied whole")
	assert.NotContains(t, pushed, "/lab/src/extra.txt", "entries outside copy are skipped")
}

func TestSourceGitClone(t *testing.T) {
	t.Parallel()

	env := newTestEnv(t, func(def *labdef.Definition) {
		def.Source = labdef.Source{Kind: labdef.SourceGit, Path: "https://example.com/app.git"}
		def.Examples = nil
	})

	detail, err := env.ex.stepSource(t.Context(), &stepLog{})
	require.NoError(t, err)
	assert.Contains(t, detail, "examples only")

	var clone string
	for _, rec := range env.fb.ExecRecords() {
		if strings.HasPrefix(rec, "exec:git clone") {
			clone = rec
		}
	}
	require.NotEmpty(t, clone)
	assert.Contains(t, clone, "--depth 1 'https://example.com/app.git' /lab/src")
}

func TestSourceImagesCopiesExamplesOnly(t *testing.T) {
	t.Parallel()

	env := newTestEnv(t, func(def *labdef.Definition) {
		def.Source = labdef.Source{Kind: labdef.SourceImages}
		def.Examples = []string{"docs/walkthrough.md"}
	})
	require.NoError(t, os.MkdirAll(filepath.Join(env.ex.HostRoot, "docs"), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(env.ex.HostRoot, "docs", "walkthrough.md"), []byte("doc"), 0o644))

	_, err := env.ex.stepSource(t.Context(), &stepLog{})
	require.NoError(t, err)

	// Relative path kept, same-named files never collide
	content, ok := env.fb.PushedFiles["/lab/examples/docs/walkthrough.md"]
	require.True(t, ok)
	assert.Equal(t, "doc", string(content))
	assert.NotContains(t, env.fb.PushedFiles, "/lab/src/scripts/check-login.sh", "images source copies no source tree")
}

func TestStepSourceImagesPushesCompose(t *testing.T) {
	t.Parallel()

	env := newTestEnv(t, func(def *labdef.Definition) {
		def.Source = labdef.Source{Kind: labdef.SourceImages}
	})
	require.NoError(t, os.WriteFile(filepath.Join(env.ex.HostRoot, "compose.override.yaml"), []byte("services: {}\n"), 0o644))

	_, err := env.ex.stepSource(t.Context(), &stepLog{})
	require.NoError(t, err)

	assert.Contains(t, env.fb.PushedFiles, "/lab/src/compose.yaml")
	assert.Contains(t, env.fb.PushedFiles, "/lab/src/compose.override.yaml")
}

func TestStepSourceGitCopiesExamples(t *testing.T) {
	t.Parallel()

	env := newTestEnv(t, func(def *labdef.Definition) {
		def.Source = labdef.Source{Kind: labdef.SourceGit, Path: "https://example.com/app.git"}
		def.Examples = []string{"docs/walkthrough.md"}
	})
	require.NoError(t, os.MkdirAll(filepath.Join(env.ex.HostRoot, "docs"), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(env.ex.HostRoot, "docs", "walkthrough.md"), []byte("doc"), 0o644))

	_, err := env.ex.stepSource(t.Context(), &stepLog{})
	require.NoError(t, err)
	assert.Contains(t, env.fb.PushedFiles, "/lab/examples/docs/walkthrough.md")
}

func TestSourceCopySkipsSymlinks(t *testing.T) {
	t.Parallel()

	env := newTestEnv(t, nil)
	target := filepath.Join(env.ex.HostRoot, "compose.yaml")
	require.NoError(t, os.Remove(target))
	require.NoError(t, os.Symlink("/etc/shadow", target))

	// Symlinks skipped with a note, box confinement never follows them
	detail, err := env.ex.stepSource(t.Context(), &stepLog{})
	require.NoError(t, err)
	assert.Contains(t, detail, "1 skipped")
	assert.NotContains(t, env.fb.PushedFiles, "/lab/src/compose.yaml")
}

func TestSourceCopyRejectsOverCapTree(t *testing.T) {
	env := newTestEnv(t, func(def *labdef.Definition) {
		def.Source.Copy = []string{"big"}
	})
	big := filepath.Join(env.ex.HostRoot, "big")
	require.NoError(t, os.MkdirAll(big, 0o755))
	for i := range MaxCopyFiles + 1 {
		require.NoError(t, os.WriteFile(filepath.Join(big, fmt.Sprintf("f%06d", i)), []byte("x"), 0o644))
	}

	_, err := env.ex.stepSource(t.Context(), &stepLog{})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "over-cap tree rejected")
}

func TestSourcePreparesLabDirs(t *testing.T) {
	t.Parallel()

	env := newTestEnv(t, nil)
	_, err := env.ex.stepSource(t.Context(), &stepLog{})
	require.NoError(t, err)

	var mkdir bool
	for _, rec := range env.fb.ExecRecords() {
		if strings.Contains(rec, "mkdir -p /lab/src /lab/examples") {
			mkdir = true
		}
	}
	assert.True(t, mkdir, "/lab is prepared before any push")
}
