package orchestrator

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// newTestFindingWriter returns a writer over a fresh findings directory.
func newTestFindingWriter(t *testing.T, dir string) *FindingWriter {
	t.Helper()
	w, err := NewFindingWriter(dir)
	require.NoError(t, err)
	return w
}
