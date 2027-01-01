package author

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/go-analyze/bulk"

	"github.com/go-appsec/sectool-agents/secagent/agent"
	"github.com/go-appsec/sectool-agents/seclab/pkg/labdef"
	"github.com/go-appsec/sectool-agents/seclab/pkg/roles"
)

// lineQueue bounds typed input held while the author drains.
const lineQueue = 64

// maxScanLine bounds one input line (pasted instruction blocks).
const maxScanLine = 8 << 20

// lineSource delivers one input line at a time, ok is false at EOF. The
// session's prompts and the REPL loop share one source so typed input is
// consumed exactly once, by whoever is waiting on it.
type lineSource interface {
	Line() (string, bool)
}

// channelLines adapts the stdin reader goroutine's channel. A closed
// abort unblocks a pending read as EOF, so a signal can interrupt a
// blocked prompt.
type channelLines struct {
	lines <-chan string
	abort <-chan struct{}
}

func (c channelLines) Line() (string, bool) {
	select {
	case line, ok := <-c.lines:
		return line, ok
	case <-c.abort:
		return "", false
	}
}

// draftName is where an unsaved labdef lands at session end.
const draftName = ".seclab/seclab.draft.yaml"

// prompt is the REPL's input prompt.
const prompt = "seclab> "

// Config wires one seclab init authoring session.
type Config struct {
	// Dir is the working directory, host tools are confined to it.
	Dir string
	// OutPath is the labdef file write_labdef maintains, defaults to
	// .seclab/seclab.yaml in Dir.
	OutPath string
	// AttachURL optionally attaches a host-side sectool MCP at start.
	AttachURL string
	// Instructions is the user's instruction text, staged before the loop.
	Instructions string
	// Agent is the author LLM agent.
	Agent roles.Agent
	// TrustCommands is the --i-trust-author-commands override.
	TrustCommands bool
	// ApprovalsOff starts with the run_command gate disabled. It needs
	// TrustCommands and is the only way to disable the gate in a headless
	// session, where queued /approvals lines arrive after the first turn.
	ApprovalsOff bool
	// In, Out, Err are the REPL streams, nil picks the os defaults.
	In  io.Reader
	Out io.Writer
	Err io.Writer
	// Signals carries interrupt signals, nil disables Ctrl-C handling.
	Signals <-chan os.Signal
	// NewRunner builds the /smoke replay runner, nil disables /smoke.
	NewRunner func(ctx context.Context, def *labdef.Definition) (SmokeRunner, error)
	// Reboot drops the smoke substrate so the next /smoke boots fresh.
	Reboot func()
	// Establish dials a sectool MCP server for /attach, nil uses mcp.
	Establish EstablishFunc
	// TurnBudget bounds the drains one pump runs and the rounds in
	// each, 0 picks DefaultTurnBudget.
	TurnBudget int
}

// session is one authoring session's shared state.
type session struct {
	cfg        Config
	root       string // symlink-resolved working directory
	labdefDir  string // host refs resolve relative to the labdef file, matching seclab run and bring-up
	turnBudget int

	approver *Approver
	gate     *AskGate
	asks     *Asks

	baseTools    []agent.ToolDef
	attachDefs   []agent.ToolDef
	attachCloser io.Closer

	mu       sync.Mutex
	draft    string             // last written labdef YAML
	draftDef *labdef.Definition // last successfully parsed draft
	writeErr error              // last validation failure
	staged   []string           // outputs queued for staging as user messages
	examples []string           // recorded example entries, labdef-relative

	// promptMu serializes the operator-facing print+read prompt loops so
	// an approval and an ask cannot interleave their reads.
	promptMu sync.Mutex

	draining atomic.Bool
	lines    chan string
	abort    chan struct{}
	src      lineSource

	// stopReq records a signal for a loop (like /smoke) that cannot act
	// on it until its current prompt returns.
	stopReq bool
}

// noteStop records a signal for the stopRequested check.
func (s *session) noteStop() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.stopReq = true
}

// stopRequested reports whether a signal arrived since the last check.
func (s *session) stopRequested() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	requested := s.stopReq
	s.stopReq = false
	return requested
}

// Run drives the REPL until /quit, Ctrl-C at the prompt, or input EOF.
func Run(ctx context.Context, cfg Config) error {
	s, err := newSession(cfg)
	if err != nil {
		return err
	}
	defer s.closeAttached()
	defer s.saveDraftNote()

	// Ctrl-C at the prompt or during /smoke ends the session, during an
	// agent turn it interrupts only the turn.
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	// The stdin reader feeds the session's single line source, so prompts
	// and the loop never race, scanner errors reach the loop via errCh.
	errCh := make(chan error, 1)
	go func() {
		defer close(s.lines)
		sc := bufio.NewScanner(s.cfg.In)
		sc.Buffer(make([]byte, 0, 64<<10), maxScanLine)
		for sc.Scan() {
			select {
			case s.lines <- sc.Text():
			case <-ctx.Done():
				return
			}
		}
		if err := sc.Err(); err != nil {
			select {
			case errCh <- err:
			default:
			}
		}
	}()

	quit := make(chan struct{})
	var once sync.Once
	var quitClosed atomic.Bool
	stop := func() {
		quitClosed.Store(true)
		once.Do(func() {
			close(quit)
			// a blocked prompt read unblocks as EOF, denying or defaulting
			close(s.abort)
			cancel()
		})
	}
	if cfg.Signals != nil {
		go func() {
			for range cfg.Signals {
				s.noteStop()
				if s.draining.Load() {
					s.cfg.Agent.Interrupt()
					continue
				}
				stop()
			}
		}()
	}

	if s.cfg.AttachURL != "" {
		s.attach(ctx, s.cfg.AttachURL)
	}
	s.hello(ctx)

	for {
		if !s.draining.Load() {
			_, _ = fmt.Fprint(s.cfg.Err, prompt)
		}
		select {
		case <-ctx.Done():
			if quitClosed.Load() {
				return nil
			}
			return ctx.Err()
		case err := <-errCh:
			return fmt.Errorf("read input: %w", err)
		case <-quit:
			return nil
		case line, ok := <-s.lines:
			if !ok {
				return nil
			}
			if s.dispatch(ctx, line) {
				return nil
			}
		}
	}
}

// newSession validates the config and wires the tool surface.
func newSession(cfg Config) (*session, error) {
	if cfg.Agent == nil {
		return nil, errors.New("author: no agent wired")
	}
	if cfg.Dir == "" {
		cfg.Dir = "."
	}
	abs, err := filepath.Abs(cfg.Dir)
	if err != nil {
		return nil, fmt.Errorf("author: %w", err)
	}
	root, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return nil, fmt.Errorf("author: working directory: %w", err)
	}
	if cfg.OutPath == "" {
		cfg.OutPath = filepath.Join(root, ".seclab", "seclab.yaml")
	} else if !filepath.IsAbs(cfg.OutPath) {
		cfg.OutPath = filepath.Join(root, cfg.OutPath)
	}
	if cfg.In == nil {
		cfg.In = os.Stdin
	}
	if cfg.Out == nil {
		cfg.Out = os.Stdout
	}
	if cfg.Err == nil {
		cfg.Err = os.Stderr
	}
	if cfg.TurnBudget <= 0 {
		cfg.TurnBudget = DefaultTurnBudget
	}
	if cfg.Establish == nil {
		cfg.Establish = mcpEstablish
	}

	writeGitignore(root)

	interactive := isTerminal(cfg.In)
	s := &session{cfg: cfg, root: root, labdefDir: filepath.Dir(cfg.OutPath), turnBudget: cfg.TurnBudget}
	s.lines = make(chan string, lineQueue)
	s.abort = make(chan struct{})
	s.src = channelLines{lines: s.lines, abort: s.abort}
	s.approver = NewApprover(cfg.Err, s.src, interactive, cfg.TrustCommands, root, &s.promptMu)
	if cfg.ApprovalsOff && cfg.TrustCommands {
		s.approver.SetEnabled(false)
	}
	s.gate = &AskGate{}
	s.asks = NewAsks(cfg.Err, s.src, interactive, s.gate, &s.promptMu)
	s.baseTools = s.toolDefs()
	s.cfg.Agent.SetTools(s.baseTools)
	return s, nil
}

// gitignoreBody ignores the REPL scratch under .seclab: recorded
// examples, smoke runs, and drafts. The lab itself (labdef and the
// generated packaging) stays committable.
const gitignoreBody = "/examples/\n/smoke/\n/seclab.draft.yaml\n"

// legacyGitignoreBody is the pre-.seclab-folder body, rewritten on sight.
const legacyGitignoreBody = "*\n!.gitignore\n"

// writeGitignore drops .seclab/.gitignore into the working directory
// when absent and rewrites the legacy all-ignored body; user-customized
// content is left untouched.
func writeGitignore(root string) {
	if err := os.MkdirAll(filepath.Join(root, ".seclab"), 0o700); err != nil {
		return
	}
	gitignore := filepath.Join(root, ".seclab", ".gitignore")
	if data, err := os.ReadFile(gitignore); err == nil {
		body := string(data)
		if body != legacyGitignoreBody {
			return
		}
	}
	_ = os.WriteFile(gitignore, []byte(gitignoreBody), 0o644)
}

// hello prints the banner and stages the user's instructions.
func (s *session) hello(ctx context.Context) {
	_, _ = fmt.Fprintf(s.cfg.Out, "seclab init — authoring a lab definition in %s\n", s.root)
	_, _ = fmt.Fprintln(s.cfg.Out, "Type instructions for the app (the author sees every line), ! <cmd> to run a host command, /show to print the labdef, /quit to exit.")
	if !s.approver.Interactive() && s.approver.Enabled() {
		_, _ = fmt.Fprintln(s.cfg.Out, "no terminal: run_command approvals will be denied. For a headless session pass --approvals off with --i-trust-author-commands.")
	}
	if strings.TrimSpace(s.cfg.Instructions) != "" {
		s.pump(ctx, "The user's instructions:\n\n"+s.cfg.Instructions)
	}
}

// dispatch runs one input line, returning true when the REPL should exit.
func (s *session) dispatch(ctx context.Context, line string) bool {
	trimmed := strings.TrimSpace(line)
	if trimmed == "" {
		return false
	}
	switch {
	case strings.HasPrefix(trimmed, "!"):
		s.bang(ctx, strings.TrimSpace(strings.TrimPrefix(trimmed, "!")))
	case strings.HasPrefix(trimmed, "/"):
		return s.slash(ctx, trimmed)
	default:
		s.pump(ctx, trimmed)
	}
	return false
}

// slash runs one slash command, returning true to quit.
func (s *session) slash(ctx context.Context, line string) bool {
	cmd, arg, _ := strings.Cut(strings.TrimPrefix(line, "/"), " ")
	arg = strings.TrimSpace(arg)
	switch strings.TrimSpace(cmd) {
	case "quit":
		return true
	case "approvals":
		switch arg {
		case "on":
			s.approver.SetEnabled(true)
		case "off":
			s.approver.SetEnabled(false)
		default:
			_, _ = fmt.Fprintln(s.cfg.Out, "usage: /approvals on|off")
		}
	case "attach":
		if arg == "" {
			_, _ = fmt.Fprintln(s.cfg.Out, "usage: /attach <mcp-url>")
			return false
		}
		s.attach(ctx, arg)
	case "detach":
		s.detach()
	case "examples":
		s.examplesCmd(ctx, arg)
	case "write":
		s.pump(ctx, "Emit the lab definition now with write_labdef. Fill every gap the evidence "+
			"answers and record the rest as `# assumed: <why>` comments.")
	case "show":
		draft := s.lastDraft()
		if draft == "" {
			_, _ = fmt.Fprintln(s.cfg.Out, "no labdef written yet; use /write first")
			return false
		}
		_, _ = fmt.Fprintln(s.cfg.Out, draft)
	case "reboot":
		if s.cfg.Reboot == nil {
			_, _ = fmt.Fprintln(s.cfg.Out, "reboot: no substrate wired")
			return false
		}
		s.cfg.Reboot()
		_, _ = fmt.Fprintln(s.cfg.Out, "substrate dropped; the next /smoke boots a fresh box")
	case "validate":
		s.validate()
	case "smoke":
		if err := s.smoke(ctx); err != nil {
			_, _ = fmt.Fprintf(s.cfg.Err, "smoke: %v\n", err)
		}
	default:
		_, _ = fmt.Fprintf(s.cfg.Out, "unknown command %q; commands: /approvals on|off, /attach <url>, /detach, "+
			"/examples add <path>, /write, /validate, /show, /reboot, /smoke, /quit\n", cmd)
	}
	return false
}

// bang runs a user-typed `!` host command. The `!` path is the user's
// own action and needs no approval. The output is printed so the user
// sees it, then staged for the author.
func (s *session) bang(ctx context.Context, cmd string) {
	if cmd == "" {
		_, _ = fmt.Fprintln(s.cfg.Err, "usage: ! <command>")
		return
	}
	out := runHostCommand(ctx, s.root, cmd, BangTimeout, "")
	_, _ = fmt.Fprintln(s.cfg.Err, out)
	s.stage(out)
	s.pump(ctx, "")
}

// authorHeartbeat is how long an author turn runs before the REPL notes
// that it is still in progress.
var authorHeartbeat = 2 * time.Minute

// drainTurn runs one bounded drain, printing the elapsed time every
// authorHeartbeat so a slow model is not mistaken for a hung REPL.
func (s *session) drainTurn(ctx context.Context) (agent.TurnSummary, error) {
	done := make(chan struct{})
	start := time.Now()
	go func() {
		ticker := time.NewTicker(authorHeartbeat)
		defer ticker.Stop()
		for {
			select {
			case <-done:
				return
			case <-ticker.C:
				_, _ = fmt.Fprintf(s.cfg.Out, "(author turn in progress, %s)\n", time.Since(start).Round(time.Second))
			}
		}
	}()
	summary, err := s.cfg.Agent.DrainBounded(ctx, s.turnBudget)
	close(done)
	return summary, err
}

// pump runs author turns: query the initial message plus any staged
// output, drain, and repeat while tool calls staged new output. At most
// turnBudget drains run, each capped at turnBudget rounds.
func (s *session) pump(ctx context.Context, initial string) {
	msgs := s.takeStaged()
	if initial != "" {
		msgs = bulk.SlicePrepend(initial, msgs)
	}
	if len(msgs) == 0 {
		return
	}
	for _, msg := range msgs {
		s.cfg.Agent.Query(msg)
	}
	s.draining.Store(true)
	defer s.draining.Store(false)
	for drains := 0; drains < s.turnBudget; drains++ {
		summary, err := s.drainTurn(ctx)
		if err != nil {
			if errors.Is(err, agent.ErrDrainInterrupted) {
				_, _ = fmt.Fprintln(s.cfg.Out, "(turn interrupted)")
			} else {
				_, _ = fmt.Fprintf(s.cfg.Out, "(turn error: %v)\n", err)
			}
			return
		}
		if text := strings.TrimSpace(summary.AssistantText); text != "" {
			_, _ = fmt.Fprintln(s.cfg.Out, text)
		}
		staged := s.takeStaged()
		if len(staged) == 0 {
			return
		}
		for _, msg := range staged {
			s.cfg.Agent.Query(msg)
		}
	}
}

// stage queues a user message for the author's context, pump delivers
// staged messages between drains.
func (s *session) stage(msg string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.staged = append(s.staged, msg)
}

// takeStaged drains the staging queue.
func (s *session) takeStaged() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := s.staged
	s.staged = nil
	return out
}

// lastDraft snapshots the last written labdef YAML.
func (s *session) lastDraft() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.draft
}

// currentDef snapshots the last parsed definition.
func (s *session) currentDef() *labdef.Definition {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.draftDef
}

// validate re-validates the last written labdef and prints the review
// checklist and the assumption list.
func (s *session) validate() {
	draft := s.lastDraft()
	if draft == "" {
		_, _ = fmt.Fprintln(s.cfg.Out, "validate: no labdef written yet")
		return
	}
	def, err := labdef.Parse([]byte(draft))
	if err != nil {
		_, _ = fmt.Fprintf(s.cfg.Out, "validate: invalid:\n%v\n", err)
		return
	}
	_, _ = fmt.Fprintln(s.cfg.Out, "validate: valid")
	notes := def.ReviewNotes()
	if len(notes) == 0 {
		_, _ = fmt.Fprintln(s.cfg.Out, "review checklist: no open gaps")
	} else {
		_, _ = fmt.Fprintln(s.cfg.Out, "review checklist:")
		for _, note := range notes {
			_, _ = fmt.Fprintf(s.cfg.Out, "  - (%s) %s\n", note.Topic, note.Message)
		}
	}
	assumptions := Assumptions(draft)
	if len(assumptions) == 0 {
		_, _ = fmt.Fprintln(s.cfg.Out, "assumptions: none recorded")
	} else {
		_, _ = fmt.Fprintln(s.cfg.Out, "assumptions:")
		for _, a := range assumptions {
			_, _ = fmt.Fprintf(s.cfg.Out, "  - %s\n", a)
		}
	}
	if missing := labdef.CheckHostRefs(def, s.labdefDir); missing != nil {
		_, _ = fmt.Fprintln(s.cfg.Out, "missing host files (create them with write_file or fix the paths):")
		for _, line := range strings.Split(strings.TrimRight(missing.Error(), "\n"), "\n") {
			_, _ = fmt.Fprintf(s.cfg.Out, "  - %s\n", line)
		}
	}
}

// saveDraft writes an unsaved labdef to .seclab/seclab.draft.yaml with a
// note. The output file itself is maintained only by write_labdef.
func (s *session) saveDraftNote() {
	draft := s.lastDraft()
	if draft == "" {
		return
	}
	if data, err := os.ReadFile(s.cfg.OutPath); err == nil && string(data) == draft {
		return
	}
	path := filepath.Join(s.root, draftName)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		_, _ = fmt.Fprintf(s.cfg.Err, "draft save: %v\n", err)
		return
	}
	if err := os.WriteFile(path, []byte(draft), 0o644); err != nil {
		_, _ = fmt.Fprintf(s.cfg.Err, "draft save: %v\n", err)
		return
	}
	_, _ = fmt.Fprintf(s.cfg.Out, "note: unsaved labdef written to %s\n", path)
}
