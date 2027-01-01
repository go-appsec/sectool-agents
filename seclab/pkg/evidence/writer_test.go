package evidence

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestNewWriterLayout(t *testing.T) {
	t.Parallel()

	root := t.TempDir()
	w, err := NewWriter(root)
	require.NoError(t, err)
	assert.Equal(t, root, w.Root())

	for _, dir := range []string{BringupDir, ContainerLogsDir, FlowsDir, ArtifactsDir} {
		info, err := os.Stat(filepath.Join(root, dir))
		require.NoError(t, err)
		assert.True(t, info.IsDir(), dir)
	}
}

func TestWriterStepLog(t *testing.T) {
	t.Parallel()

	root := t.TempDir()
	w, err := NewWriter(root)
	require.NoError(t, err)

	require.NoError(t, w.StepLog("build", []byte("$ make deps\n")))
	require.NoError(t, w.StepLog("build", []byte("$ make deps\nreplayed\n")))

	data, err := os.ReadFile(filepath.Join(root, BringupDir, "build.log"))
	require.NoError(t, err)
	assert.Equal(t, "$ make deps\nreplayed\n", string(data), "each replay overwrites")
}

func TestStepLogRedacts(t *testing.T) {
	t.Parallel()

	root := t.TempDir()
	w, err := NewWriter(root)
	require.NoError(t, err)
	w.SetSecrets([]string{"s3cr3t-value"})

	require.NoError(t, w.StepLog("accounts", []byte("password=hunter2\nOPENAI=sk-abc\ntoken: s3cr3t-value\n")))
	require.NoError(t, w.AppendContainerLog("app", []byte("Authorization: Bearer abc.def\n")))

	step, err := os.ReadFile(filepath.Join(root, BringupDir, "accounts.log"))
	require.NoError(t, err)
	body := string(step)
	assert.NotContains(t, body, "hunter2")
	assert.Contains(t, body, "[redacted:password]")
	assert.NotContains(t, body, "s3cr3t-value")
	assert.Contains(t, body, "[redacted:secret]")
	assert.Contains(t, body, "OPENAI=sk-abc", "surrounding text stays intact")
	assert.Contains(t, body, "token: ")

	clog, err := os.ReadFile(filepath.Join(root, ContainerLogsDir, "app.log"))
	require.NoError(t, err)
	assert.NotContains(t, string(clog), "Bearer abc.def")
	assert.Contains(t, string(clog), "[redacted:bearer]")

	// A NUL in the first 8 KiB marks the chunk binary. It is stored
	// byte-identical.
	binary := append([]byte{0, 1, 2}, []byte("password=hunter2")...)
	require.NoError(t, w.StepLog("binary", binary))
	raw, err := os.ReadFile(filepath.Join(root, BringupDir, "binary.log"))
	require.NoError(t, err)
	assert.Equal(t, binary, raw)
}

func TestWriterAppendContainerLog(t *testing.T) {
	t.Parallel()

	root := t.TempDir()
	w, err := NewWriter(root)
	require.NoError(t, err)

	require.NoError(t, w.AppendContainerLog("app", []byte("line one\n")))
	require.NoError(t, w.AppendContainerLog("app", []byte("line two\n")))
	require.NoError(t, w.AppendContainerLog("app", nil))

	data, err := os.ReadFile(filepath.Join(root, ContainerLogsDir, "app.log"))
	require.NoError(t, err)
	assert.Equal(t, "line one\nline two\n", string(data))
}

func TestWriterFlowChunk(t *testing.T) {
	t.Parallel()

	root := t.TempDir()
	w, err := NewWriter(root)
	require.NoError(t, err)

	require.NoError(t, w.FlowChunk("2024/flows.jsonl", []byte("a\n"), false))
	require.NoError(t, w.FlowChunk("2024/flows.jsonl", []byte("b\n"), false))

	data, err := os.ReadFile(filepath.Join(root, FlowsDir, "2024", "flows.jsonl"))
	require.NoError(t, err)
	assert.Equal(t, "a\nb\n", string(data))

	require.NoError(t, w.FlowChunk("2024/flows.jsonl", []byte("reset\n"), true))
	data, err = os.ReadFile(filepath.Join(root, FlowsDir, "2024", "flows.jsonl"))
	require.NoError(t, err)
	assert.Equal(t, "reset\n", string(data))
}

func TestWriterFlowChunkRejectsEscape(t *testing.T) {
	t.Parallel()

	w, err := NewWriter(t.TempDir())
	require.NoError(t, err)

	err = w.FlowChunk("../escape.jsonl", []byte("x"), false)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "escapes the base")
}

func TestWriterArtifactPath(t *testing.T) {
	t.Parallel()

	root := t.TempDir()
	w, err := NewWriter(root)
	require.NoError(t, err)

	hostPath, err := w.ArtifactPath("/var/log/app", "/var/log/app/nginx/error.log")
	require.NoError(t, err)
	assert.Equal(t, filepath.Join(root, ArtifactsDir, "nginx", "error.log"), hostPath)

	_, err = w.ArtifactPath("/var/log/app", "/etc/passwd")
	require.Error(t, err)
}

func TestWriterArtifactPathRejectsHostSymlink(t *testing.T) {
	t.Parallel()

	root := t.TempDir()
	w, err := NewWriter(root)
	require.NoError(t, err)

	// A symlink planted in the artifacts tree cannot redirect a pull.
	require.NoError(t, os.Symlink("/etc", filepath.Join(root, ArtifactsDir, "nginx")))
	_, err = w.ArtifactPath("/var/log/app", "/var/log/app/nginx/passwd")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "symlink component")
}

func TestWriteTopLevel(t *testing.T) {
	t.Parallel()

	w, err := NewWriter(t.TempDir())
	require.NoError(t, err)

	// Chunks without a trailing newline are held as a partial line; the
	// flush releases them.
	require.NoError(t, w.WriteTopLevel("sectool.log", []byte("first"), false))
	require.NoError(t, w.WriteTopLevel("sectool.log", []byte(" second"), false))
	require.NoError(t, w.FlushStreams())
	data, err := os.ReadFile(filepath.Join(w.Root(), "evidence", "sectool.log"))
	require.NoError(t, err)
	assert.Equal(t, "first second", string(data))

	// A rotation restarts the host copy instead of appending a duplicate.
	require.NoError(t, w.WriteTopLevel("sectool.log", []byte("rotated"), true))
	require.NoError(t, w.FlushStreams())
	data, err = os.ReadFile(filepath.Join(w.Root(), "evidence", "sectool.log"))
	require.NoError(t, err)
	assert.Equal(t, "rotated", string(data))

	// Traversal stays confined to the evidence tree.
	assert.Error(t, w.WriteTopLevel("../escape.log", []byte("x"), false))
}

func TestWriterStreamRedactionAcrossChunks(t *testing.T) {
	t.Parallel()

	w, err := NewWriter(t.TempDir())
	require.NoError(t, err)
	w.SetSecrets(nil)

	// A bearer value split across two flow chunks is redacted whole.
	require.NoError(t, w.FlowChunk("a.flow", []byte("GET / HTTP/1.1\nAuthorization: Bearer abc."), false))
	require.NoError(t, w.FlowChunk("a.flow", []byte("def123\nHost: x\n"), false))
	data, err := os.ReadFile(filepath.Join(w.Root(), FlowsDir, "a.flow"))
	require.NoError(t, err)
	assert.NotContains(t, string(data), "abc.def123")
	assert.Contains(t, string(data), "[redacted:bearer]")

	// The trailing partial line lands on flush.
	require.NoError(t, w.FlowChunk("a.flow", []byte("trailing"), false))
	_, err = os.ReadFile(filepath.Join(w.Root(), FlowsDir, "a.flow"))
	require.NoError(t, err)
	require.NoError(t, w.FlushStreams())
	data, err = os.ReadFile(filepath.Join(w.Root(), FlowsDir, "a.flow"))
	require.NoError(t, err)
	assert.True(t, strings.HasSuffix(string(data), "trailing"))

	// A truncate resets the stream and the file.
	require.NoError(t, w.FlowChunk("a.flow", []byte("fresh\n"), true))
	data, err = os.ReadFile(filepath.Join(w.Root(), FlowsDir, "a.flow"))
	require.NoError(t, err)
	assert.Equal(t, "fresh\n", string(data))
}

func TestWriterRedactsWithoutSecrets(t *testing.T) {
	t.Parallel()

	root := t.TempDir()
	w, err := NewWriter(root)
	require.NoError(t, err)
	// No SetSecrets call: the pattern set still redacts on its own.

	require.NoError(t, w.StepLog("raw", []byte("password=hunter2\nAuthorization: Bearer abc123\n")))

	step, err := os.ReadFile(filepath.Join(root, BringupDir, "raw.log"))
	require.NoError(t, err)
	body := string(step)
	assert.NotContains(t, body, "hunter2")
	assert.Contains(t, body, "[redacted:password]")
	assert.NotContains(t, body, "Bearer abc123")
	assert.Contains(t, body, "[redacted:bearer]")
}
