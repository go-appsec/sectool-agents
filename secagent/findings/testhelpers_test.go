package findings

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func newTestFindingWriter(t *testing.T, dir string) *FindingWriter {
	t.Helper()
	w, err := NewFindingWriter(dir)
	require.NoError(t, err)
	return w
}

// capturedLogger is a file-backed test Logger. Entries land on every Log
// call so tests may read the file before or after Close.
type capturedLogger struct {
	f *os.File
}

func newCapturedLogger(t *testing.T) (*capturedLogger, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "log.txt")
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	require.NoError(t, err)
	return &capturedLogger{f: f}, path
}

func (l capturedLogger) Log(tag, msg string, fields map[string]any) {
	var line strings.Builder
	line.WriteString(tag)
	line.WriteString(" ")
	line.WriteString(msg)
	for k, v := range fields {
		fmt.Fprintf(&line, " %v=%v", k, v)
	}
	_, _ = l.f.WriteString(line.String() + "\n")
}

// Close flushes and closes the backing file.
func (l capturedLogger) Close() error {
	return l.f.Close()
}

func mustReadFile(t *testing.T, path string) string {
	t.Helper()
	raw, err := os.ReadFile(path)
	require.NoError(t, err)
	return string(raw)
}
