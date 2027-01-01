package author

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/go-analyze/bulk"

	"github.com/go-appsec/sectool-agents/secagent/agent"
	"github.com/go-appsec/sectool-agents/secagent/util"
	"github.com/go-appsec/sectool-agents/seclab/pkg/labdef"
)

// errToolResult renders a handler failure as an is_error result.
func errToolResult(err error) agent.ToolResult {
	return agent.ToolResult{Text: err.Error(), IsError: true}
}

// toolDefs assembles the author's in-process tool surface: read_file,
// run_command, ask_user, write_file, and write_labdef.
func (s *session) toolDefs() []agent.ToolDef {
	return []agent.ToolDef{
		{
			Name:        "read_file",
			Description: "Read a file under the working directory (64 KiB cap).",
			Schema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"path": map[string]any{"type": "string", "description": "path relative to the working directory"},
				},
				"required": []string{"path"},
			},
			Handler: s.handleReadFile,
		},
		{
			Name:        "write_file",
			Description: "Write a text file under .seclab/ (path is .seclab-relative, 1 MiB cap, no approval). Use it for packaging the app is missing.",
			Schema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"path":    map[string]any{"type": "string", "description": "path relative to .seclab/"},
					"content": map[string]any{"type": "string", "description": "full file content"},
				},
				"required": []string{"path", "content"},
			},
			Handler: s.handleWriteFile,
		},
		{
			Name:        "run_command",
			Description: "Run a shell command on the host with .seclab/ as the working directory (write scratch files and redirects there; TMPDIR is .seclab/tmp). Reach the app through absolute paths under the working directory. Approval-gated per command.",
			Schema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"cmd": map[string]any{"type": "string", "description": "shell command to run"},
				},
				"required": []string{"cmd"},
			},
			Handler: s.handleRunCommand,
		},
		{
			Name:        "ask_user",
			Description: "Ask the user up to five structured questions; one call per stage.",
			Schema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"items": map[string]any{
						"type": "array",
						"items": map[string]any{
							"type": "object",
							"properties": map[string]any{
								"topic":    map[string]any{"type": "string"},
								"question": map[string]any{"type": "string"},
								"options":  map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
								"default":  map[string]any{"type": "string"},
							},
							"required": []string{"topic", "question"},
						},
					},
				},
				"required": []string{"items"},
			},
			Handler: s.handleAskUser,
		},
		{
			Name:        "write_labdef",
			Description: "Validate and write the labdef; the result carries the gap list and assumptions.",
			Schema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"yaml": map[string]any{"type": "string", "description": "full lab definition YAML"},
				},
				"required": []string{"yaml"},
			},
			Handler: s.handleWriteLabdef,
		},
	}
}

// handleReadFile implements read_file: host reads confined to the
// working directory with the 64 KiB cap.
func (s *session) handleReadFile(_ context.Context, args json.RawMessage) agent.ToolResult {
	var a struct {
		Path string `json:"path"`
	}
	if err := json.Unmarshal(args, &a); err != nil {
		return errToolResult(fmt.Errorf("read_file args: %w", err))
	}
	full, err := confinedPath(s.root, a.Path)
	if err != nil {
		return errToolResult(fmt.Errorf("read_file: %w", err))
	}
	fi, err := os.Stat(full)
	if err != nil {
		return errToolResult(fmt.Errorf("read_file: %w", err))
	}
	if !fi.Mode().IsRegular() {
		return errToolResult(fmt.Errorf("read_file: %s is not a regular file", a.Path))
	}
	if fi.Size() > ReadFileCap {
		return errToolResult(fmt.Errorf("read_file: %s is %d bytes, over the %d cap", a.Path, fi.Size(), ReadFileCap))
	}
	data, err := os.ReadFile(full)
	if err != nil {
		return errToolResult(fmt.Errorf("read_file: %w", err))
	}
	return agent.ToolResult{Text: string(data)}
}

// replOwnedWritePaths are the write_file targets the REPL owns.
var replOwnedWritePaths = []string{".gitignore", "seclab.draft.yaml"}

// handleWriteFile implements write_file: a text file under .seclab/,
// the seclab-owned folder. No approval: confinement to .seclab/ is the
// gate. REPL-owned scratch paths are refused.
func (s *session) handleWriteFile(_ context.Context, args json.RawMessage) agent.ToolResult {
	var a struct {
		Path    string `json:"path"`
		Content string `json:"content"`
	}
	if err := json.Unmarshal(args, &a); err != nil {
		return errToolResult(fmt.Errorf("write_file args: %w", err))
	}
	path := strings.TrimSpace(a.Path)
	if path == "" || strings.HasPrefix(path, "/") || slices.Contains(strings.Split(path, "/"), "..") {
		return errToolResult(fmt.Errorf("write_file: path must be relative to .seclab/ without .. segments, got %q", a.Path))
	}
	for _, owned := range replOwnedWritePaths {
		if path == owned {
			return errToolResult(fmt.Errorf("write_file: %s is owned by the REPL", path))
		}
	}
	if path == "examples" || strings.HasPrefix(path, "examples/") || path == "smoke" || strings.HasPrefix(path, "smoke/") {
		return errToolResult(fmt.Errorf("write_file: %s is REPL-owned scratch", path))
	}
	if len(a.Content) > WriteFileCap {
		return errToolResult(fmt.Errorf("write_file: content is %d bytes, over the %d cap", len(a.Content), WriteFileCap))
	}
	full := filepath.Join(s.root, ".seclab", filepath.FromSlash(path))
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		return errToolResult(fmt.Errorf("write_file: %w", err))
	}
	// The target file does not exist yet, so confinement resolves its
	// directory through EvalSymlinks directly.
	resolvedDir, err := filepath.EvalSymlinks(filepath.Dir(full))
	if err != nil || !confines(s.root, resolvedDir) {
		return errToolResult(fmt.Errorf("write_file: path escapes the working directory through a symlink: %s", path))
	}
	if full == s.cfg.OutPath {
		return errToolResult(errors.New("write_file: the labdef is written by write_labdef"))
	}
	if err := util.WriteFileAtomic(full, []byte(a.Content), 0o644); err != nil {
		return errToolResult(fmt.Errorf("write_file: %w", err))
	}
	return agent.ToolResult{Text: fmt.Sprintf("wrote .seclab/%s (%d bytes)", path, len(a.Content))}
}

// handleRunCommand implements run_command: host exec in the working
// directory, approval-gated, output printed and staged like `!` output.
func (s *session) handleRunCommand(ctx context.Context, args json.RawMessage) agent.ToolResult {
	var a struct {
		Cmd string `json:"cmd"`
	}
	if err := json.Unmarshal(args, &a); err != nil {
		return errToolResult(fmt.Errorf("run_command args: %w", err))
	}
	if strings.TrimSpace(a.Cmd) == "" {
		return errToolResult(errors.New("run_command needs cmd"))
	}
	if !s.approver.Approve(a.Cmd) {
		return errToolResult(errors.New("run_command: the user denied this command"))
	}
	// the approval prompt can outlive the caller's patience, skip an
	// already-cancelled context
	if err := ctx.Err(); err != nil {
		return errToolResult(errors.New("run_command: approval took too long; command not run"))
	}
	out := runHostCommand(ctx, s.scratchDir(), a.Cmd, RunCommandTimeout, s.scratchTmpDir())
	_, _ = fmt.Fprintln(s.cfg.Err, out)
	s.stage(out)
	return agent.ToolResult{Text: "output captured and staged as a user message"}
}

// runHostCommand runs one host shell command in dir and renders the
// captured output as a user message. tmpdir, when non-empty, becomes the
// child's TMPDIR (created if missing). The child env carries no
// credential-bearing variables, and timeout bounds the whole process
// tree, output is capped at CommandOutputCap.
func runHostCommand(ctx context.Context, dir, cmd string, timeout time.Duration, tmpdir string) string {
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	c := exec.CommandContext(cctx, "sh", "-c", cmd)
	c.Dir = dir
	env := scrubEnv(os.Environ())
	if tmpdir != "" {
		if err := os.MkdirAll(tmpdir, 0o700); err == nil {
			env = append(env, "TMPDIR="+tmpdir)
		}
	}
	c.Env = env
	c.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	c.Cancel = func() error {
		return syscall.Kill(-c.Process.Pid, syscall.SIGKILL)
	}
	c.WaitDelay = 2 * time.Second
	cw := &cappedWriter{lim: CommandOutputCap}
	c.Stdout, c.Stderr = cw, cw
	start := time.Now()
	err := c.Run()
	elapsed := time.Since(start).Round(time.Millisecond)
	status := fmt.Sprintf("exit 0 in %s", elapsed)
	switch {
	case err != nil && ctx.Err() != nil:
		status = fmt.Sprintf("interrupted after %s", elapsed)
	case err != nil && errors.Is(cctx.Err(), context.DeadlineExceeded):
		status = fmt.Sprintf("timed out after %s", timeout)
	case err != nil:
		status = fmt.Sprintf("failed: %v after %s", err, elapsed)
	}
	out := cw.String()
	if out == "" {
		out = "(no output)\n"
	}
	return fmt.Sprintf("! %s output (%s):\n%s", cmd, status, out)
}

// scratchDir is run_command's working directory: seclab's own folder, so
// relative redirects and scratch files never land in the app tree. The
// app itself is reached through absolute paths under the root.
func (s *session) scratchDir() string {
	return filepath.Join(s.root, ".seclab")
}

// scratchTmpDir is the TMPDIR handed to run_command, inside the scratch
// folder so temp files stay out of the app tree as well.
func (s *session) scratchTmpDir() string {
	return filepath.Join(s.scratchDir(), "tmp")
}

// cappedWriter keeps the first lim bytes and counts the rest, so the
// rendered message can say what was dropped. os/exec copies stdout and
// stderr concurrently, so writes lock.
type cappedWriter struct {
	mu      sync.Mutex
	buf     bytes.Buffer
	lim     int
	omitted int64
}

func (w *cappedWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.buf.Len() < w.lim {
		n := min(len(p), w.lim-w.buf.Len())
		w.buf.Write(p[:n])
		w.omitted += int64(len(p) - n)
		return len(p), nil
	}
	w.omitted += int64(len(p))
	return len(p), nil
}

// String renders the kept bytes plus an elision notice when anything
// was dropped.
func (w *cappedWriter) String() string {
	if w.omitted == 0 {
		return w.buf.String()
	}
	return w.buf.String() + fmt.Sprintf("\n... (%d more bytes omitted)", w.omitted)
}

// secretNameMarkers are the case-insensitive substrings that mark an env
// var as a credential.
var secretNameMarkers = []string{"api_key", "token", "secret", "password", "credential", "private_key"}

// scrubEnv drops every credential-bearing variable from the child env:
// names containing any secretNameMarker case-insensitively, plus
// OPENAI_API_KEY explicitly.
func scrubEnv(environ []string) []string {
	return bulk.SliceFilter(func(entry string) bool {
		name, _, found := strings.Cut(entry, "=")
		if !found {
			return true
		}
		lower := strings.ToLower(name)
		for _, marker := range secretNameMarkers {
			if strings.Contains(lower, marker) {
				return false
			}
		}
		return !strings.EqualFold(name, "OPENAI_API_KEY")
	}, environ)
}

// handleAskUser implements ask_user behind the AskGate stage gates.
func (s *session) handleAskUser(ctx context.Context, args json.RawMessage) agent.ToolResult {
	var a struct {
		Items []AskItem `json:"items"`
	}
	if err := json.Unmarshal(args, &a); err != nil {
		return errToolResult(fmt.Errorf("ask_user args: %w", err))
	}
	if len(a.Items) == 0 {
		return errToolResult(errors.New("ask_user needs at least one item"))
	}
	if len(a.Items) > MaxAskItems {
		return errToolResult(fmt.Errorf("ask_user allows at most %d items, got %d", MaxAskItems, len(a.Items)))
	}
	for i, item := range a.Items {
		if item.Topic == "" || item.Question == "" {
			return errToolResult(fmt.Errorf("ask_user item %d needs topic and question", i+1))
		}
	}
	text, err := s.asks.Ask(ctx, a.Items)
	if err != nil {
		return errToolResult(err)
	}
	return agent.ToolResult{Text: text}
}

// handleWriteLabdef implements write_labdef: validate with the labdef
// parser, write the output file on success, and always return the
// current gap list so the agent sees what is open without another call.
func (s *session) handleWriteLabdef(_ context.Context, args json.RawMessage) agent.ToolResult {
	var a struct {
		YAML string `json:"yaml"`
	}
	if err := json.Unmarshal(args, &a); err != nil {
		return errToolResult(fmt.Errorf("write_labdef args: %w", err))
	}
	if strings.TrimSpace(a.YAML) == "" {
		return errToolResult(errors.New("write_labdef needs yaml"))
	}
	def, err := labdef.Parse([]byte(a.YAML))
	// Host refs are informational: the author may write the missing
	// files next, so a gap never rejects the write.
	var missingRefs error
	if err == nil {
		missingRefs = labdef.CheckHostRefs(def, s.labdefDir)
	}

	s.mu.Lock()
	if err != nil {
		s.writeErr = err
	} else {
		s.writeErr = nil
		s.draft = a.YAML
		s.draftDef = def
	}
	s.gate.NoteWriteAttempt(s.openTopics())
	text := s.gapSummary(err == nil, a.YAML, missingRefs)
	s.mu.Unlock()

	if err != nil {
		return errToolResult(fmt.Errorf("write_labdef rejected, nothing written:\n%w\n\n%s", err, text))
	}
	if werr := util.WriteFileAtomic(s.cfg.OutPath, []byte(a.YAML), 0o644); werr != nil {
		return errToolResult(fmt.Errorf("write_labdef: save %s: %w", s.cfg.OutPath, werr))
	}
	return agent.ToolResult{Text: text}
}

// openTopics is the Stage A open set: the last good definition's review
// note topics plus the validator topic while the last write failed.
// Callers hold s.mu.
func (s *session) openTopics() []string {
	var out []string
	if s.writeErr != nil {
		out = append(out, topicValidator)
	}
	if s.draftDef == nil {
		return out
	}
	for _, note := range reviewNotes(s.draftDef) {
		out = append(out, string(note.Topic))
	}
	return out
}

// reviewNotes is ReviewNotes with a nil-safe receiver.
func reviewNotes(def *labdef.Definition) []labdef.ReviewNote {
	if def == nil {
		return nil
	}
	return def.ReviewNotes()
}

// gapSummary renders the post-write result: the outcome, the current gap
// list, the recorded assumptions, and any host files the labdef
// references that do not exist yet. written is false when the write was
// rejected. Callers hold s.mu.
func (s *session) gapSummary(written bool, draft string, missingRefs error) string {
	var b strings.Builder
	if written {
		fmt.Fprintf(&b, "labdef written to %s\n", s.cfg.OutPath)
	}
	notes := reviewNotes(s.draftDef)
	switch {
	case written && len(notes) == 0 && s.writeErr == nil:
		b.WriteString("no open gaps in the review checklist\n")
	case len(notes) > 0 || s.writeErr != nil:
		b.WriteString("open gaps (ask_user topics in parentheses):\n")
		for _, note := range notes {
			fmt.Fprintf(&b, "  - (%s) %s\n", note.Topic, note.Message)
		}
		if s.writeErr != nil {
			fmt.Fprintf(&b, "  - (%s) fix the rejected write above\n", topicValidator)
		}
	}
	if assumptions := Assumptions(draft); len(assumptions) > 0 {
		b.WriteString("assumptions:\n")
		for _, a := range assumptions {
			fmt.Fprintf(&b, "  - %s\n", a)
		}
	}
	if missingRefs != nil {
		b.WriteString("missing host files (create them with write_file or fix the paths):\n")
		for _, line := range strings.Split(strings.TrimRight(missingRefs.Error(), "\n"), "\n") {
			fmt.Fprintf(&b, "  - %s\n", line)
		}
	}
	return b.String()
}
