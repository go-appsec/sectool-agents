package chronicle

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestAppendSurvivesReopens(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	c := New(dir, 2)
	require.NoError(t, c.Append(Entry{
		Iteration: 1, Assignment: "probe /api", Escalation: "candidate",
		ToolCalls: 4, Flows: 2,
		Candidates: []Candidate{{ID: "c001", Title: "IDOR on orders"}},
	}))
	c2 := New(dir, 2)
	require.NoError(t, c2.Append(Entry{
		Iteration: 2, Assignment: "probe /admin", Escalation: "silent",
		ToolCalls: 0, Flows: 0,
	}))

	raw, err := os.ReadFile(filepath.Join(dir, "chronicles", "worker-2.md"))
	require.NoError(t, err)
	body := string(raw)
	assert.Contains(t, body, "## Iteration 1")
	assert.Contains(t, body, "assignment: probe /api")
	assert.Contains(t, body, "escalation: candidate")
	assert.Contains(t, body, "tool calls: 4")
	assert.Contains(t, body, "flows: 2")
	assert.Contains(t, body, "- c001 IDOR on orders")
	assert.Contains(t, body, "## Iteration 2")
	assert.Contains(t, body, "escalation: silent")
	assert.Contains(t, body, "candidates: (none)")

	// The last-entry block is the whole iteration section.
	last := c2.LastEntry()
	assert.Contains(t, last, "## Iteration 2")
	assert.NotContains(t, last, "## Iteration 1")
}

func TestAppendTruncatesNothing(t *testing.T) {
	t.Parallel()

	// The caller owns truncation; Append renders what it is given.
	dir := t.TempDir()
	c := New(dir, 1)
	long := strings.Repeat("a", 500)
	require.NoError(t, c.Append(Entry{Iteration: 1, Assignment: long}))

	last := c.LastEntry()
	assert.Contains(t, last, "assignment: "+long)
}
