package author

import (
	"context"
	"errors"
	"io"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/go-appsec/sectool-agents/secagent/agent"
)

// attachDefs returns a sectool-shaped tool surface: read tools plus the
// write-capable families.
func attachDefs() []agent.ToolDef {
	names := []string{
		"mcp__sectool__flow_get", "mcp__sectool__proxy_poll", "mcp__sectool__crawl_page",
		"mcp__sectool__diff_flow", "mcp__sectool__find_reflected", "mcp__sectool__oast_poll",
		"mcp__sectool__replay_send", "mcp__sectool__request_send", "mcp__sectool__notes_save",
		"mcp__sectool__proxy_rule_create", "mcp__sectool__proxy_respond_new",
	}
	defs := make([]agent.ToolDef, 0, len(names))
	for _, name := range names {
		defs = append(defs, agent.ToolDef{Name: name})
	}
	return defs
}

func TestReadOnlyToolDefs(t *testing.T) {
	t.Parallel()
	kept := ReadOnlyToolDefs(attachDefs())
	got := make([]string, 0, len(kept))
	for _, def := range kept {
		got = append(got, def.Name)
	}
	assert.ElementsMatch(t, []string{
		"mcp__sectool__flow_get", "mcp__sectool__proxy_poll", "mcp__sectool__crawl_page",
		"mcp__sectool__diff_flow", "mcp__sectool__find_reflected", "mcp__sectool__oast_poll",
	}, got, "the read-only allow-list admits exactly these")
}

func TestSessionAttachTwiceClosesFirst(t *testing.T) {
	t.Parallel()

	var mu sync.Mutex
	var trackers []*closeTracker
	establish := func(_ context.Context, _ string) ([]agent.ToolDef, io.Closer, error) {
		c := &closeTracker{Closer: io.NopCloser(strings.NewReader(""))}
		mu.Lock()
		trackers = append(trackers, c)
		mu.Unlock()
		return attachDefs(), c, nil
	}
	ts := newTestSession(t)
	ts.s.cfg.Establish = establish

	ts.s.attach(t.Context(), "http://first")
	ts.s.attach(t.Context(), "http://second")

	mu.Lock()
	defer mu.Unlock()
	require.Len(t, trackers, 2)
	assert.True(t, trackers[0].closed(), "the first attach connection is closed")
	assert.False(t, trackers[1].closed(), "the second stays open")
}

// closeTracker records Close calls.
type closeTracker struct {
	io.Closer
	once sync.Once
	done atomic.Bool
}

func (c *closeTracker) Close() error {
	c.once.Do(func() { c.done.Store(true) })
	return c.Closer.Close()
}

func (c *closeTracker) closed() bool { return c.done.Load() }

func TestSessionAttach(t *testing.T) {
	t.Parallel()

	establish := func(_ context.Context, url string) ([]agent.ToolDef, io.Closer, error) {
		if url == "http://bad" {
			return nil, nil, errors.New("refused")
		}
		return attachDefs(), io.NopCloser(strings.NewReader("")), nil
	}

	t.Run("attach adds the read-only subset", func(t *testing.T) {
		ts := newTestSessionWithConfig(t, Config{Establish: establish})
		ts.s.attach(t.Context(), "http://localhost:9119")
		names := toolNames(ts.agent.Tools)
		assert.Contains(t, names, "mcp__sectool__flow_get")
		assert.Contains(t, names, "mcp__sectool__crawl_page")
		assert.NotContains(t, names, "mcp__sectool__replay_send")
		assert.NotContains(t, names, "mcp__sectool__proxy_rule_create")
		assert.Contains(t, ts.out.String(), "attached 6 read-only sectool tools")
	})

	t.Run("detach removes them", func(t *testing.T) {
		ts := newTestSessionWithConfig(t, Config{Establish: establish})
		ts.s.attach(t.Context(), "http://localhost:9119")
		ts.s.detach()
		assert.Equal(t, toolNames(ts.s.baseTools), toolNames(ts.agent.Tools))
	})

	t.Run("failed attach leaves the tool set alone", func(t *testing.T) {
		ts := newTestSessionWithConfig(t, Config{Establish: establish})
		ts.s.attach(t.Context(), "http://bad")
		assert.Equal(t, toolNames(ts.s.baseTools), toolNames(ts.agent.Tools))
		assert.Contains(t, ts.err.String(), "attach: refused")
	})
}

// toolNames snapshots a tool set's names.
func toolNames(defs []agent.ToolDef) []string {
	out := make([]string, 0, len(defs))
	for _, def := range defs {
		out = append(out, def.Name)
	}
	return out
}
