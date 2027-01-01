package author

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/go-appsec/sectool-agents/secagent/agent"
)

// minimalLabdef is a valid definition that leaves most review topics open.
const minimalLabdef = `apiVersion: seclab/v1
name: testlab
source:
  kind: images
start:
  compose: compose.yaml
health:
  - name: up
    from: vantage:client
    http: { url: "http://app:8080", status: 200, timeout: 5s }
    timeout: 5s
vantages:
  client: { image: "curlimages/curl", networks: [edge] }
networks:
  edge: {}
`

// completeLabdef is a definition that closes every review topic.
const completeLabdef = `apiVersion: seclab/v1
name: testlab
description: |
  A described app.
source:
  kind: images
start:
  compose: compose.yaml
health:
  - name: login-works
    from: vantage:client
    script: ./check.sh
    timeout: 5s
  - name: up
    from: vantage:client
    http: { url: "http://app:8080", status: 200, timeout: 5s }
    timeout: 5s
vantages:
  client: { image: "curlimages/curl", networks: [edge] }
  insider: { image: "curlimages/curl", networks: [internal] }
networks:
  edge: {}
  internal: { internal: true }
accounts:
  admin:
    create: { service: app, run: "./make-admin.sh" }
    tier: admin
examples:
  - examples/flows.har
intentional:
  - id: debug-flag
    tier: weakening
    description: "APP_DEBUG=true exposes stack traces"
    apply: { op: set_env, service: app, env: { APP_DEBUG: "true" } }
`

// testSession is a session wired to buffers and a FakeAgent.
type testSession struct {
	t       *testing.T
	s       *session
	agent   *agent.FakeAgent
	out     *bytes.Buffer
	err     *bytes.Buffer
	toolMap map[string]agent.ToolHandler
}

// newTestSession builds a non-interactive session in a temp directory.
func newTestSession(t *testing.T) *testSession {
	t.Helper()
	return newTestSessionWithConfig(t, Config{})
}

// newTestSessionWithConfig builds a session with config overrides.
func newTestSessionWithConfig(t *testing.T, overrides Config) *testSession {
	t.Helper()
	dir := t.TempDir()
	ts := &testSession{
		t:       t,
		agent:   &agent.FakeAgent{},
		out:     &bytes.Buffer{},
		err:     &bytes.Buffer{},
		toolMap: map[string]agent.ToolHandler{},
	}
	cfg := Config{
		Dir:        dir,
		OutPath:    filepath.Join(dir, ".seclab", "seclab.yaml"),
		Agent:      ts.agent,
		In:         strings.NewReader(""),
		Out:        ts.out,
		Err:        ts.err,
		TurnBudget: 4,
	}
	if overrides.Agent != nil {
		cfg.Agent = overrides.Agent
	}
	if overrides.TrustCommands {
		cfg.TrustCommands = true
	}
	if overrides.In != nil {
		cfg.In = overrides.In
	}
	if overrides.Out != nil {
		cfg.Out = overrides.Out
		ts.out = overrides.Out.(*bytes.Buffer)
	}
	if overrides.NewRunner != nil {
		cfg.NewRunner = overrides.NewRunner
	}
	if overrides.Establish != nil {
		cfg.Establish = overrides.Establish
	}
	if overrides.TurnBudget > 0 {
		cfg.TurnBudget = overrides.TurnBudget
	}
	s, err := newSession(cfg)
	require.NoError(t, err)
	ts.s = s
	for _, def := range s.baseTools {
		ts.toolMap[def.Name] = def.Handler
	}
	return ts
}

// call invokes one tool handler with JSON args.
func (ts *testSession) call(name string, args string) agent.ToolResult {
	handler, ok := ts.toolMap[name]
	require.True(ts.t, ok, "no tool named %s", name)
	return handler(context.Background(), json.RawMessage(args))
}

// writeDraft writes yamlText through write_labdef.
func (ts *testSession) writeDraft(t *testing.T, yamlText string) agent.ToolResult {
	t.Helper()
	return ts.call("write_labdef", `{"yaml":`+quoteYAML(yamlText)+`}`)
}

// scriptedTurns builds n empty scripted turns for FakeAgent.
func scriptedTurns(n int) []agent.TurnSummary {
	return make([]agent.TurnSummary, n)
}

// forceInteractive marks the session's prompts answerable in tests.
func (ts *testSession) forceInteractive() {
	ts.s.asks.interactive = true
	ts.s.approver.interactive = true
}

// setLines scripts the session's prompt input, replacing the channel
// source Run would otherwise feed.
func (ts *testSession) setLines(lines ...string) {
	src := &sliceLines{lines: lines}
	ts.s.src = src
	ts.s.approver.src = src
	ts.s.asks.src = src
}

// sliceLines is a scripted lineSource for tests.
type sliceLines struct{ lines []string }

func (s *sliceLines) Line() (string, bool) {
	if len(s.lines) == 0 {
		return "", false
	}
	line := s.lines[0]
	s.lines = s.lines[1:]
	return line, true
}

// quoteYAML renders a YAML string as a JSON string literal.
func quoteYAML(yamlText string) string {
	data, err := json.Marshal(yamlText)
	if err != nil {
		panic(err)
	}
	return string(data)
}

// writeFile writes content to a path inside the session's working
// directory and returns the path.
func (ts *testSession) writeFile(t *testing.T, name, content string) string {
	t.Helper()
	path := filepath.Join(ts.s.root, name)
	require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o755))
	require.NoError(t, os.WriteFile(path, []byte(content), 0o644))
	return path
}

func TestAssumptions(t *testing.T) {
	t.Parallel()
	yamlText := "name: x # assumed: guessed the name\nkey: value\n# assumed:  no health URL known\n"
	assert.Equal(t, []string{"guessed the name", "no health URL known"}, Assumptions(yamlText))
}

func TestConfinedPath(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	root, err := filepath.EvalSymlinks(dir)
	require.NoError(t, err)
	require.NoError(t, os.MkdirAll(filepath.Join(root, "sub"), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(root, "sub", "file.txt"), []byte("x"), 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(root, "a.txt"), []byte("x"), 0o644))

	t.Run("relative stays inside", func(t *testing.T) {
		full, err := confinedPath(root, "sub/file.txt")
		require.NoError(t, err)
		assert.Equal(t, filepath.Join(root, "sub", "file.txt"), full)
	})

	t.Run("traversal rejected", func(t *testing.T) {
		_, err := confinedPath(root, "../outside.txt")
		require.Error(t, err)
	})

	t.Run("absolute inside ok", func(t *testing.T) {
		full, err := confinedPath(root, filepath.Join(root, "a.txt"))
		require.NoError(t, err)
		assert.Equal(t, filepath.Join(root, "a.txt"), full)
	})

	t.Run("missing file rejected", func(t *testing.T) {
		_, err := confinedPath(root, "nope.txt")
		require.Error(t, err)
	})

	t.Run("symlink escape rejected", func(t *testing.T) {
		outside := filepath.Join(t.TempDir(), "secret.txt")
		require.NoError(t, os.WriteFile(outside, []byte("x"), 0o644))
		link := filepath.Join(root, "link.txt")
		require.NoError(t, os.Symlink(outside, link))
		_, err := confinedPath(root, "link.txt")
		require.Error(t, err)
	})

	t.Run("empty rejected", func(t *testing.T) {
		_, err := confinedPath(root, "  ")
		require.Error(t, err)
	})
}

func TestCappedWriter(t *testing.T) {
	t.Parallel()

	cw := &cappedWriter{lim: 10}
	_, err := cw.Write([]byte("short"))
	require.NoError(t, err)
	assert.Equal(t, "short", cw.String())

	cw2 := &cappedWriter{lim: 10}
	_, err = cw2.Write([]byte(strings.Repeat("a", 20)))
	require.NoError(t, err)
	out := cw2.String()
	assert.True(t, strings.HasPrefix(out, strings.Repeat("a", 10)))
	assert.Contains(t, out, "10 more bytes omitted")
}
