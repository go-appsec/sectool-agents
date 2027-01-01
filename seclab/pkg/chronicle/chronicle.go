// Package chronicle is the per-worker host-side record of each
// iteration's outcome: a file per worker under the run directory that
// the operator can read to follow a worker's progress. It survives
// recreates because it lives on the host, and nothing is queried back
// into the agent, whose in-context history carries the investigative
// memory.
package chronicle

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"

	"github.com/go-appsec/sectool-agents/secagent/util"
)

// Entry is one iteration's outcome block.
type Entry struct {
	Iteration  int
	Assignment string
	Escalation string
	ToolCalls  int
	Flows      int
	// Candidates are the ids and titles the worker filed this iteration.
	Candidates []Candidate
}

// Candidate is one filed candidate reference.
type Candidate struct {
	ID    string
	Title string
}

// Chronicle appends per-iteration outcome blocks to a host-side file.
type Chronicle struct {
	mu   sync.Mutex
	path string
}

// New returns a chronicle stored at <runDir>/chronicles/worker-<id>.md.
func New(runDir string, workerID int) *Chronicle {
	return &Chronicle{path: filepath.Join(runDir, "chronicles", "worker-"+strconv.Itoa(workerID)+".md")}
}

// Append records one iteration's outcome block.
func (c *Chronicle) Append(e Entry) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := os.MkdirAll(filepath.Dir(c.path), 0o755); err != nil {
		return err
	}
	f, err := os.OpenFile(c.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	_, err = f.WriteString(render(e))
	return err
}

// render lays out one outcome block.
func render(e Entry) string {
	var b strings.Builder
	b.WriteString("## Iteration " + strconv.Itoa(e.Iteration) + "\n\n")
	fmt.Fprintf(&b, "assignment: %s\n", e.Assignment)
	fmt.Fprintf(&b, "escalation: %s\n", util.OrDefault(e.Escalation, "unknown"))
	fmt.Fprintf(&b, "tool calls: %d\n", e.ToolCalls)
	fmt.Fprintf(&b, "flows: %d\n", e.Flows)
	if len(e.Candidates) == 0 {
		b.WriteString("candidates: (none)\n")
	} else {
		b.WriteString("candidates:\n")
		for _, c := range e.Candidates {
			fmt.Fprintf(&b, "- %s %s\n", c.ID, c.Title)
		}
	}
	b.WriteString("\n")
	return b.String()
}

// LastEntry returns the most recently appended block, header included,
// or empty when nothing was recorded yet.
func (c *Chronicle) LastEntry() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	data, err := os.ReadFile(c.path)
	if err != nil {
		return ""
	}
	const sep = "\n## Iteration "
	if idx := bytes.LastIndex(data, []byte(sep)); idx >= 0 {
		return strings.TrimSpace(string(data[idx+1:]))
	}
	if bytes.HasPrefix(data, []byte("## Iteration ")) {
		return strings.TrimSpace(string(data))
	}
	return ""
}
