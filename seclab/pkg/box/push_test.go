package box

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// pushTestFake is the minimal BoxAPI double for the push tests.
type pushTestFake struct {
	pushed     map[string][]byte
	installCmd []string
	installOK  bool
}

func newPushTestFake() *pushTestFake {
	return &pushTestFake{pushed: make(map[string][]byte), installOK: true}
}

// installCmds returns every sudo command recorded so far.
func (f *pushTestFake) installCmds() []string {
	return f.installCmd
}

func (f *pushTestFake) Exec(_ context.Context, cmd string) (ExecResult, error) {
	return ExecResult{}, nil
}

func (f *pushTestFake) ExecSudo(_ context.Context, cmd string) (ExecResult, error) {
	f.installCmd = append(f.installCmd, cmd)
	if !f.installOK {
		return ExecResult{ExitCode: 1, Stderr: "install: permission denied\n"}, nil
	}
	return ExecResult{}, nil
}

func (f *pushTestFake) PushFile(_ context.Context, local, remote string, _ uint32) error {
	content, err := os.ReadFile(local)
	if err != nil {
		return err
	}
	f.pushed[remote] = content
	return nil
}

func (f *pushTestFake) PullFile(_ context.Context, _, _ string) error {
	return errors.New("not implemented")
}

func (f *pushTestFake) Forward(_ context.Context, _ string, _ int) (int, error) {
	return 0, errors.New("not implemented")
}

func (f *pushTestFake) CloseForward(int) error { return nil }

func (f *pushTestFake) ApplyNetPolicy(_ context.Context, _ NetPolicy) error {
	return errors.New("not implemented")
}

var _ BoxAPI = (*pushTestFake)(nil)

func writeBinary(t *testing.T, dir, name, content string) string {
	t.Helper()
	path := filepath.Join(dir, name)
	require.NoError(t, os.WriteFile(path, []byte(content), 0o755))
	return path
}

func TestPushBinaries(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	sectool := writeBinary(t, dir, "sectool", "sectool-bin")
	interactsh := writeBinary(t, dir, "interactsh-srv", "interactsh-bin")

	box := newPushTestFake()
	versions, err := PushBinaries(t.Context(), box, []Binary{
		{Name: "sectool", Path: sectool},
		{Name: "interactsh-srv", Path: interactsh},
	})
	require.NoError(t, err)

	t.Run("records content hashes as versions", func(t *testing.T) {
		require.Len(t, versions, 2)
		assert.Len(t, versions["sectool"], 64)
		assert.Len(t, versions["interactsh-srv"], 64)
	})

	t.Run("stages then installs as root", func(t *testing.T) {
		assert.Contains(t, box.pushed, pushStagingPath+"/sectool")
		assert.Contains(t, box.pushed, pushStagingPath+"/interactsh-srv")
		cmds := strings.Join(box.installCmds(), "\n")
		assert.Contains(t, cmds, "install -m 0755 -o root -g root "+pushStagingPath+"/sectool /usr/local/bin/sectool")
	})

	t.Run("install failure fails the push", func(t *testing.T) {
		failing := newPushTestFake()
		failing.installOK = false
		_, err := PushBinaries(t.Context(), failing, []Binary{{Name: "sectool", Path: sectool}})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "permission denied")
	})

	t.Run("missing name or path rejected", func(t *testing.T) {
		_, err := PushBinaries(t.Context(), newPushTestFake(), []Binary{{Path: sectool}})
		require.Error(t, err)
		_, err = PushBinaries(t.Context(), newPushTestFake(), []Binary{{Name: "sectool"}})
		require.Error(t, err)
	})
}

func TestResolveSectool(t *testing.T) {
	t.Parallel()

	t.Run("explicit path wins", func(t *testing.T) {
		dir := t.TempDir()
		explicit := writeBinary(t, dir, "sectool", "x")
		resolved, err := ResolveSectool(explicit)
		require.NoError(t, err)
		assert.Equal(t, explicit, resolved)
	})

	t.Run("explicit path must be executable", func(t *testing.T) {
		dir := t.TempDir()
		path := filepath.Join(dir, "sectool")
		require.NoError(t, os.WriteFile(path, []byte("x"), 0o644))
		_, err := ResolveSectool(path)
		assert.Error(t, err)
	})
}

func TestResolveInteractsh(t *testing.T) {
	t.Parallel()

	t.Run("explicit path wins", func(t *testing.T) {
		explicit := writeBinary(t, t.TempDir(), "interactsh-srv", "x")
		resolved, err := ResolveInteractsh(explicit, "")
		require.NoError(t, err)
		assert.Equal(t, explicit, resolved)
	})

	t.Run("co-located with sectool", func(t *testing.T) {
		dir := t.TempDir()
		sectool := writeBinary(t, dir, "sectool", "x")
		interactsh := writeBinary(t, dir, "interactsh-srv", "x")
		resolved, err := ResolveInteractsh("", sectool)
		require.NoError(t, err)
		assert.Equal(t, interactsh, resolved)
	})

	t.Run("missing fails with flag hint", func(t *testing.T) {
		_, err := ResolveInteractsh("", filepath.Join(t.TempDir(), "sectool"))
		assert.ErrorContains(t, err, "--interactsh-bin")
	})
}

func TestResolveBinaries(t *testing.T) {
	t.Parallel()

	t.Run("both resolved", func(t *testing.T) {
		dir := t.TempDir()
		bins, err := ResolveBinaries(
			writeBinary(t, dir, "sectool", "x"),
			writeBinary(t, dir, "interactsh-srv", "x"))
		require.NoError(t, err)
		assert.Len(t, bins, 2)
	})

	t.Run("empty paths skipped", func(t *testing.T) {
		bins, err := ResolveBinaries("", "")
		require.NoError(t, err)
		assert.Empty(t, bins)
	})

	t.Run("non-executable fails", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "sectool")
		require.NoError(t, os.WriteFile(path, []byte("x"), 0o644))
		_, err := ResolveBinaries(path, "")
		assert.Error(t, err)
	})
}
