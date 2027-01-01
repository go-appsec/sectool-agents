package author

import (
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/go-appsec/sectool-agents/secagent/agent"
)

// blockingAgent blocks inside DrainBounded until interrupted, then
// reports ErrDrainInterrupted.
type blockingAgent struct {
	agent.FakeAgent
	started chan struct{}
	release chan struct{}
	once    sync.Once
}

func newBlockingAgent() *blockingAgent {
	return &blockingAgent{started: make(chan struct{}), release: make(chan struct{})}
}

func (a *blockingAgent) DrainBounded(_ context.Context, _ int) (agent.TurnSummary, error) {
	a.once.Do(func() { close(a.started) })
	<-a.release
	return agent.TurnSummary{}, agent.ErrDrainInterrupted
}

func (a *blockingAgent) Interrupt() {
	select {
	case <-a.release:
	default:
		close(a.release)
	}
}

// toolAgent is a FakeAgent whose drains dispatch scripted tool calls
// through the tool set the session installed. The last call repeats for
// later drains.
type toolAgent struct {
	agent.FakeAgent
	calls          []toolCall
	results        *[]toolResult
	OnPostDispatch func()

	// mu guards results, which dispatch appends to from a drain
	// goroutine while tests read it.
	mu sync.Mutex
}

func (a *toolAgent) DrainBounded(ctx context.Context, maxRounds int) (agent.TurnSummary, error) {
	summary, err := a.FakeAgent.DrainBounded(ctx, maxRounds)
	if err == nil {
		a.dispatch(ctx)
	}
	return summary, err
}

func (a *toolAgent) dispatch(ctx context.Context) {
	if len(a.calls) == 0 {
		return
	}
	i := len(a.QueriedInputs) - 1
	if i < 0 {
		i = 0
	}
	if i >= len(a.calls) {
		i = len(a.calls) - 1
	}
	call := a.calls[i]
	for _, def := range a.Tools {
		if def.Name != call.name {
			continue
		}
		res := def.Handler(ctx, json.RawMessage(call.args))
		a.mu.Lock()
		*a.results = append(*a.results, toolResult{call.name, res})
		a.mu.Unlock()
	}
	if a.OnPostDispatch != nil {
		a.OnPostDispatch()
	}
}

// runREPL starts Run with the given streams and returns a done channel.
func runREPL(t *testing.T, cfg Config) <-chan error {
	t.Helper()
	done := make(chan error, 1)
	go func() { done <- Run(context.Background(), cfg) }()
	return done
}

// requireDone asserts Run finished without error within a timeout.
// mustReadFile reads path or fails the test.
func mustReadFile(t *testing.T, path string) []byte {
	t.Helper()
	raw, err := os.ReadFile(path)
	require.NoError(t, err)
	return raw
}

func requireDone(t *testing.T, done <-chan error) {
	t.Helper()
	select {
	case err := <-done:
		require.NoError(t, err)
	case <-time.After(10 * time.Second):
		t.Fatal("REPL did not exit")
	}
}

// replConfig builds a REPL config over a temp dir.
func replConfig(dir string, in io.Reader, out, errW io.Writer, ag agent.Agent) Config {
	return Config{
		Dir:        dir,
		OutPath:    filepath.Join(dir, ".seclab", "seclab.yaml"),
		Agent:      ag,
		In:         in,
		Out:        out,
		Err:        errW,
		TurnBudget: 4,
	}
}

func TestRunBangStagesOutput(t *testing.T) {
	t.Parallel()
	var out, errW strings.Builder
	ag := &agent.FakeAgent{Turns: scriptedTurns(1)}
	dir := t.TempDir()
	done := runREPL(t, replConfig(dir, strings.NewReader("! echo bang-marker\n/quit\n"), &out, &errW, ag))
	requireDone(t, done)

	require.NotEmpty(t, ag.QueriedInputs)
	assert.Contains(t, ag.QueriedInputs[0], "! echo bang-marker output")
	assert.Contains(t, ag.QueriedInputs[0], "bang-marker")
	// the rendered output is printed to the operator too
	assert.Contains(t, errW.String(), "! echo bang-marker output")
}

func TestRunWritesGitignore(t *testing.T) {
	t.Parallel()

	var out, errW strings.Builder
	ag := &agent.FakeAgent{}
	dir := t.TempDir()
	requireDone(t, runREPL(t, replConfig(dir, strings.NewReader("/quit\n"), &out, &errW, ag)))

	body := string(mustReadFile(t, filepath.Join(dir, ".seclab", ".gitignore")))
	assert.Equal(t, gitignoreBody, body, "the ignore must cover .seclab's scratch, not the lab itself")

	// An existing file is left alone.
	again := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(again, ".seclab"), 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(again, ".seclab", ".gitignore"), []byte("custom\n"), 0o644))
	requireDone(t, runREPL(t, replConfig(again, strings.NewReader("/quit\n"), &out, &errW, &agent.FakeAgent{})))
	assert.Equal(t, "custom\n", string(mustReadFile(t, filepath.Join(again, ".seclab", ".gitignore"))))
}

func TestRunSlashCommands(t *testing.T) {
	t.Parallel()

	t.Run("approvals off refused without trust", func(t *testing.T) {
		var out, errW strings.Builder
		ag := &agent.FakeAgent{}
		dir := t.TempDir()
		done := runREPL(t, replConfig(dir, strings.NewReader("/approvals off\n/quit\n"), &out, &errW, ag))
		requireDone(t, done)
		assert.Contains(t, errW.String(), "approvals stay on")
	})

	t.Run("approvals off allowed with trust", func(t *testing.T) {
		var out, errW strings.Builder
		ag := &agent.FakeAgent{}
		dir := t.TempDir()
		cfg := replConfig(dir, strings.NewReader("/approvals off\n/quit\n"), &out, &errW, ag)
		cfg.TrustCommands = true
		done := runREPL(t, cfg)
		requireDone(t, done)
		assert.Contains(t, errW.String(), "approvals off")
	})

	t.Run("validate lists the checklist", func(t *testing.T) {
		var out, errW strings.Builder
		ag := &toolAgent{
			FakeAgent: agent.FakeAgent{Turns: scriptedTurns(2)},
			results:   &[]toolResult{},
		}
		ag.calls = []toolCall{{name: "write_labdef", args: `{"yaml":` + quoteYAML(minimalLabdef) + `}`}}
		dir := t.TempDir()
		done := runREPL(t, replConfig(dir, strings.NewReader("go\n/validate\n/quit\n"), &out, &errW, ag))
		requireDone(t, done)
		assert.Contains(t, out.String(), "validate: valid")
		assert.Contains(t, out.String(), "review checklist:")
		assert.Contains(t, out.String(), "(accounts)")
	})

	t.Run("validate without a draft", func(t *testing.T) {
		var out, errW strings.Builder
		ag := &agent.FakeAgent{}
		dir := t.TempDir()
		done := runREPL(t, replConfig(dir, strings.NewReader("/validate\n/quit\n"), &out, &errW, ag))
		requireDone(t, done)
		assert.Contains(t, out.String(), "no labdef written yet")
	})

	t.Run("write asks the agent to emit", func(t *testing.T) {
		var out, errW strings.Builder
		ag := &agent.FakeAgent{Turns: scriptedTurns(1)}
		dir := t.TempDir()
		done := runREPL(t, replConfig(dir, strings.NewReader("/write\n/quit\n"), &out, &errW, ag))
		requireDone(t, done)
		require.NotEmpty(t, ag.QueriedInputs)
		assert.Contains(t, ag.QueriedInputs[0], "write_labdef")
	})

	t.Run("unknown command", func(t *testing.T) {
		var out, errW strings.Builder
		ag := &agent.FakeAgent{}
		dir := t.TempDir()
		done := runREPL(t, replConfig(dir, strings.NewReader("/bogus\n/quit\n"), &out, &errW, ag))
		requireDone(t, done)
		assert.Contains(t, out.String(), "unknown command")
	})

	t.Run("empty line is ignored", func(t *testing.T) {
		var out, errW strings.Builder
		ag := &agent.FakeAgent{}
		dir := t.TempDir()
		done := runREPL(t, replConfig(dir, strings.NewReader("\n/quit\n"), &out, &errW, ag))
		requireDone(t, done)
		assert.Empty(t, ag.QueriedInputs)
	})
}

func TestRunInterruptDuringTurn(t *testing.T) {
	t.Parallel()
	var out, errW strings.Builder
	ag := newBlockingAgent()
	dir := t.TempDir()
	sigCh := make(chan os.Signal, 4)
	cfg := replConfig(dir, strings.NewReader("hello\n/quit\n"), &out, &errW, ag)
	cfg.Signals = sigCh
	done := runREPL(t, cfg)

	<-ag.started
	sigCh <- syscall.SIGINT
	requireDone(t, done)
	assert.Contains(t, out.String(), "(turn interrupted)")
	assert.Contains(t, ag.QueriedInputs, "hello")
}

func TestRunInterruptAtPromptQuits(t *testing.T) {
	t.Parallel()
	var out, errW strings.Builder
	ag := &agent.FakeAgent{}
	dir := t.TempDir()
	pr, pw := io.Pipe()
	defer func() { _ = pw.Close() }()
	sigCh := make(chan os.Signal, 4)
	cfg := replConfig(dir, pr, &out, &errW, ag)
	cfg.Signals = sigCh
	done := runREPL(t, cfg)
	sigCh <- syscall.SIGINT
	requireDone(t, done)
}

func TestRunEOFQuits(t *testing.T) {
	t.Parallel()
	var out, errW strings.Builder
	ag := &agent.FakeAgent{}
	dir := t.TempDir()
	done := runREPL(t, replConfig(dir, strings.NewReader(""), &out, &errW, ag))
	requireDone(t, done)
}

func TestRunDraftSave(t *testing.T) {
	t.Parallel()

	t.Run("saved labdef writes no draft", func(t *testing.T) {
		var out, errW strings.Builder
		ag := &toolAgent{FakeAgent: agent.FakeAgent{Turns: scriptedTurns(2)}, results: &[]toolResult{}}
		ag.calls = []toolCall{{name: "write_labdef", args: `{"yaml":` + quoteYAML(minimalLabdef) + `}`}}
		dir := t.TempDir()
		done := runREPL(t, replConfig(dir, strings.NewReader("go\n/quit\n"), &out, &errW, ag))
		requireDone(t, done)

		data, err := os.ReadFile(filepath.Join(dir, ".seclab", "seclab.yaml"))
		require.NoError(t, err)
		assert.Equal(t, minimalLabdef, string(data))
		_, err = os.Stat(filepath.Join(dir, ".seclab", "seclab.draft.yaml"))
		assert.True(t, os.IsNotExist(err))
	})

	t.Run("unsaved labdef lands in the draft file", func(t *testing.T) {
		var out, errW strings.Builder
		ag := &toolAgent{FakeAgent: agent.FakeAgent{Turns: scriptedTurns(2)}, results: &[]toolResult{}}
		ag.calls = []toolCall{{name: "write_labdef", args: `{"yaml":` + quoteYAML(minimalLabdef) + `}`}}
		dir := t.TempDir()
		// the output file vanishes after the write, so the labdef counts
		// as unsaved at quit time
		ag.OnPostDispatch = func() { _ = os.Remove(filepath.Join(dir, ".seclab", "seclab.yaml")) }
		done := runREPL(t, replConfig(dir, strings.NewReader("go\n/quit\n"), &out, &errW, ag))
		requireDone(t, done)

		data, err := os.ReadFile(filepath.Join(dir, ".seclab", "seclab.draft.yaml"))
		require.NoError(t, err)
		assert.Equal(t, minimalLabdef, string(data))
		assert.Contains(t, out.String(), "note: unsaved labdef written to")
	})
}

func TestSaveDraftNote(t *testing.T) {
	t.Parallel()

	t.Run("no draft is a no-op", func(t *testing.T) {
		ts := newTestSession(t)
		ts.s.saveDraftNote()
		assert.NotContains(t, ts.out.String(), "note: unsaved")
	})

	t.Run("matching output file is a no-op", func(t *testing.T) {
		ts := newTestSession(t)
		ts.writeDraft(t, minimalLabdef)
		ts.s.saveDraftNote()
		assert.NotContains(t, ts.out.String(), "note: unsaved")
	})

	t.Run("missing output file saves the draft", func(t *testing.T) {
		ts := newTestSession(t)
		ts.writeDraft(t, minimalLabdef)
		require.NoError(t, os.Remove(ts.s.cfg.OutPath))
		ts.s.saveDraftNote()
		data, err := os.ReadFile(filepath.Join(ts.s.root, ".seclab", "seclab.draft.yaml"))
		require.NoError(t, err)
		assert.Equal(t, minimalLabdef, string(data))
		assert.Contains(t, ts.out.String(), "note: unsaved labdef written to")
	})
}

func TestRunNoAgent(t *testing.T) {
	t.Parallel()
	err := Run(context.Background(), Config{Dir: t.TempDir()})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "no agent wired")
}

func TestSlashShow(t *testing.T) {
	t.Parallel()

	t.Run("prints the draft", func(t *testing.T) {
		var out, errW strings.Builder
		ag := &toolAgent{FakeAgent: agent.FakeAgent{Turns: scriptedTurns(2)}, results: &[]toolResult{}}
		ag.calls = []toolCall{{name: "write_labdef", args: `{"yaml":` + quoteYAML(minimalLabdef) + `}`}}
		dir := t.TempDir()
		done := runREPL(t, replConfig(dir, strings.NewReader("go\n/show\n/quit\n"), &out, &errW, ag))
		requireDone(t, done)
		assert.Contains(t, out.String(), minimalLabdef)
	})

	t.Run("hint when empty", func(t *testing.T) {
		var out, errW strings.Builder
		ag := &agent.FakeAgent{}
		dir := t.TempDir()
		done := runREPL(t, replConfig(dir, strings.NewReader("/show\n/quit\n"), &out, &errW, ag))
		requireDone(t, done)
		assert.Contains(t, out.String(), "no labdef written yet; use /write first")
	})
}

func TestSlashReboot(t *testing.T) {
	t.Parallel()

	t.Run("invokes the wired reboot", func(t *testing.T) {
		var out, errW strings.Builder
		var reboots int
		ag := &agent.FakeAgent{}
		dir := t.TempDir()
		cfg := replConfig(dir, strings.NewReader("/reboot\n/quit\n"), &out, &errW, ag)
		cfg.Reboot = func() { reboots++ }
		requireDone(t, runREPL(t, cfg))
		assert.Equal(t, 1, reboots)
		assert.Contains(t, out.String(), "substrate dropped; the next /smoke boots a fresh box")
	})

	t.Run("unavailable without wiring", func(t *testing.T) {
		var out, errW strings.Builder
		ag := &agent.FakeAgent{}
		dir := t.TempDir()
		requireDone(t, runREPL(t, replConfig(dir, strings.NewReader("/reboot\n/quit\n"), &out, &errW, ag)))
		assert.Contains(t, out.String(), "reboot: no substrate wired")
	})
}

func TestWriteGitignoreMigration(t *testing.T) {
	t.Parallel()

	t.Run("absent writes the new body", func(t *testing.T) {
		root := t.TempDir()
		writeGitignore(root)
		data, err := os.ReadFile(filepath.Join(root, ".seclab", ".gitignore"))
		require.NoError(t, err)
		assert.Equal(t, gitignoreBody, string(data))
	})

	t.Run("legacy body is rewritten", func(t *testing.T) {
		root := t.TempDir()
		require.NoError(t, os.MkdirAll(filepath.Join(root, ".seclab"), 0o700))
		require.NoError(t, os.WriteFile(filepath.Join(root, ".seclab", ".gitignore"), []byte("*\n!.gitignore\n"), 0o644))
		writeGitignore(root)
		data, err := os.ReadFile(filepath.Join(root, ".seclab", ".gitignore"))
		require.NoError(t, err)
		assert.Equal(t, gitignoreBody, string(data))
	})

	t.Run("custom body is untouched", func(t *testing.T) {
		root := t.TempDir()
		require.NoError(t, os.MkdirAll(filepath.Join(root, ".seclab"), 0o700))
		require.NoError(t, os.WriteFile(filepath.Join(root, ".seclab", ".gitignore"), []byte("custom\n"), 0o644))
		writeGitignore(root)
		data, err := os.ReadFile(filepath.Join(root, ".seclab", ".gitignore"))
		require.NoError(t, err)
		assert.Equal(t, "custom\n", string(data))
	})
}

func TestRunInterruptAtApprovalDenies(t *testing.T) {
	t.Parallel()

	// Closing the abort unblocks an approval prompt as EOF, denying the command.
	pr, pw, err := os.Pipe()
	require.NoError(t, err)
	t.Cleanup(func() { _ = pr.Close(); _ = pw.Close() })

	var results []toolResult
	ag := &toolAgent{
		calls:   []toolCall{{name: "run_command", args: `{"cmd":"echo should-not-run"}`}},
		results: &results,
	}
	ag.Turns = scriptedTurns(1)

	s, err := newSession(Config{
		Dir:        t.TempDir(),
		Agent:      ag,
		In:         pr,
		Out:        &strings.Builder{},
		Err:        &strings.Builder{},
		TurnBudget: 4,
	})
	require.NoError(t, err)
	// the pipe is not a terminal, force the prompt path so the approval
	// blocks on stdin like an interactive session would
	s.approver.interactive = true

	drained := make(chan struct{})
	go func() {
		_, _ = ag.DrainBounded(t.Context(), 1)
		close(drained)
	}()

	// the approval prompt holds the session prompt lock while blocked
	require.Eventually(t, func() bool {
		if s.promptMu.TryLock() {
			s.promptMu.Unlock()
			return false
		}
		return true
	}, 5*time.Second, 5*time.Millisecond, "the approval prompt never blocked")

	// the signal closes the abort, exactly what Run's stop does
	close(s.abort)
	require.Eventually(t, func() bool {
		ag.mu.Lock()
		defer ag.mu.Unlock()
		return len(results) > 0
	}, 5*time.Second, 5*time.Millisecond, "the dispatch never returned")

	ag.mu.Lock()
	res := results[0].res
	ag.mu.Unlock()
	assert.True(t, res.IsError)
	assert.Contains(t, res.Text, "denied")
	select {
	case <-drained:
	default:
		t.Fatal("drain did not finish")
	}
}

func TestApprovalsOffHeadless(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	var results []toolResult
	ag := &toolAgent{
		FakeAgent: agent.FakeAgent{Turns: scriptedTurns(1)},
		calls:     []toolCall{{name: "run_command", args: `{"cmd":"echo ran-ok > note.txt; pwd; echo tmp=$TMPDIR"}`}},
		results:   &results,
	}
	var out, errW strings.Builder
	cfg := replConfig(dir, strings.NewReader("go\n/quit\n"), &out, &errW, ag)
	cfg.TrustCommands = true
	cfg.ApprovalsOff = true
	requireDone(t, runREPL(t, cfg))

	require.Len(t, results, 1)
	assert.False(t, results[0].res.IsError, "the command ran instead of being denied")
	root, err := filepath.EvalSymlinks(dir)
	require.NoError(t, err)
	scratch := filepath.Join(root, ".seclab")
	assert.Contains(t, errW.String(), scratch+"\n", "run_command's cwd is the .seclab scratch dir")
	assert.Contains(t, errW.String(), "tmp="+filepath.Join(scratch, "tmp"))
	_, err = os.Stat(filepath.Join(scratch, "note.txt"))
	require.NoError(t, err, "the redirect landed in the scratch dir")
	_, err = os.Stat(filepath.Join(root, "note.txt"))
	assert.True(t, os.IsNotExist(err), "nothing landed in the app tree")
	assert.NotContains(t, out.String(), "no terminal", "no headless hint when the gate starts off")
}

func TestHelloHeadlessHint(t *testing.T) {
	t.Parallel()

	var out, errW strings.Builder
	cfg := replConfig(t.TempDir(), strings.NewReader("/quit\n"), &out, &errW, &agent.FakeAgent{})
	requireDone(t, runREPL(t, cfg))
	assert.Contains(t, out.String(), "no terminal: run_command approvals will be denied")
}
