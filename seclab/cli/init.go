package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/go-appsec/sectool-agents/secagent/agent"
	"github.com/go-appsec/sectool-agents/seclab/pkg/author"
	"github.com/go-appsec/sectool-agents/seclab/pkg/box"
	"github.com/go-appsec/sectool-agents/seclab/pkg/bringup"
	"github.com/go-appsec/sectool-agents/seclab/pkg/labdef"
	"github.com/go-appsec/sectool-agents/seclab/pkg/roles"
)

type initFlags struct {
	approvals      string
	instructions   string
	out            string
	attach         string
	trustCommands  bool
	model          string
	apiKey         string
	baseURL        string
	cacheDir       string
	memoryMB       int
	cpus           int
	sectoolBin     string
	interactshBin  string
	autoBake       bool
	maxContext     int
	perToolTimeout time.Duration
}

// parseInitFlags registers the init flag set and parses args. The flag
// package stops at the first positional, so `seclab init . --model m`
// reports the trailing flags as unexpected: a failed parse is retried
// once with the positional directory hoisted to the end.
func parseInitFlags(args []string) (initFlags, *flag.FlagSet, bool) {
	var f initFlags
	parse := func() *flag.FlagSet {
		fs := flag.NewFlagSet("init", flag.ContinueOnError)
		fs.SetOutput(osStderr)
		fs.Usage = func() {
			_, _ = fmt.Fprintln(osStderr, "Usage: seclab init [dir] [flags]")
			fs.PrintDefaults()
		}
		fs.StringVar(&f.approvals, "approvals", "on", "run_command approvals: on or off (off needs --i-trust-author-commands; the headless choice)")
		fs.StringVar(&f.instructions, "instructions", "", "markdown file with the user's instructions")
		fs.StringVar(&f.out, "out", ".seclab/seclab.yaml", "lab definition output path, relative to [dir]")
		fs.StringVar(&f.attach, "attach", "", "host-side sectool MCP URL to attach at start")
		fs.BoolVar(&f.trustCommands, "i-trust-author-commands", false, "allow /approvals off (run_command without y/n)")
		fs.StringVar(&f.model, "model", "", "chat model for the author role (required)")
		fs.StringVar(&f.apiKey, "api-key", "", "model API key (or $OPENAI_API_KEY)")
		fs.StringVar(&f.baseURL, "base-url", "", "OpenAI-compatible endpoint (default the provider default)")
		fs.StringVar(&f.cacheDir, "cache-dir", "", "cache directory (default $SECLAB_CACHE or the user cache dir)")
		fs.IntVar(&f.memoryMB, "memory", box.DefaultMemoryMB, "box memory, MiB")
		fs.IntVar(&f.cpus, "cpus", box.DefaultCPUs, "box vCPUs")
		fs.StringVar(&f.sectoolBin, "sectool-bin", "", "host sectool binary (default resolved)")
		fs.StringVar(&f.interactshBin, "interactsh-bin", "", "host interactsh-srv binary (default next to sectool)")
		fs.IntVar(&f.maxContext, "max-context", 131072, "context window in tokens for the author agent")
		fs.DurationVar(&f.perToolTimeout, "per-tool-timeout", 30*time.Minute, "per-tool-call timeout (author tools run builds and smoke replays)")
		fs.BoolVar(&f.autoBake, "auto-bake", true, "bake the golden image automatically when missing")
		return fs
	}
	fs := parse()
	err := fs.Parse(args)
	if err == nil && fs.NArg() <= 1 {
		return f, fs, true
	}
	// -h/--help prints usage through the flag package and exits zero.
	if err != nil && errors.Is(err, flag.ErrHelp) {
		return f, fs, false
	}
	fs = parse()
	if fs.Parse(hoistPositional(args)) != nil {
		return f, fs, false
	}
	return f, fs, true
}

// hoistPositional moves the first non-flag argument to the end, keeping
// the relative order of everything else. It is a best-effort retry for
// flags placed after the positional directory.
func hoistPositional(args []string) []string {
	for i, arg := range args {
		if !strings.HasPrefix(arg, "-") {
			out := slices.Clone(args)
			return append(slices.Delete(out, i, i+1), arg)
		}
	}
	return args
}

// cmdInit implements `seclab init [dir]`: the authoring REPL whose
// author role writes a validated seclab.yaml, with /smoke replaying it
// through the bring-up executor on a booted substrate.
func cmdInit(args []string) int {
	f, fs, ok := parseInitFlags(args)
	if !ok {
		return 2
	}
	if fs.NArg() > 1 {
		_, _ = fmt.Fprintf(osStderr, "seclab init: unexpected argument %q\n", fs.Arg(1))
		return 2
	}
	if f.model == "" {
		_, _ = fmt.Fprintln(osStderr, "seclab init: --model is required (the author REPL is an LLM role)")
		return 2
	}
	if f.approvals != "on" && f.approvals != "off" {
		_, _ = fmt.Fprintf(osStderr, "seclab init: --approvals must be on or off, got %q\n", f.approvals)
		return 2
	}
	if f.approvals == "off" && !f.trustCommands {
		_, _ = fmt.Fprintln(osStderr, "seclab init: --approvals off needs --i-trust-author-commands (run_command executes arbitrary host commands)")
		return 2
	}
	dir := fs.Arg(0)
	if dir == "" {
		dir = "."
	}
	absDir, err := filepath.Abs(dir)
	if err != nil {
		_, _ = fmt.Fprintf(osStderr, "seclab init: %v\n", err)
		return 1
	}

	var instructions string
	if f.instructions != "" {
		data, readErr := os.ReadFile(f.instructions)
		if readErr != nil {
			_, _ = fmt.Fprintf(osStderr, "seclab init: %v\n", readErr)
			return 2
		}
		instructions = string(data)
	}
	if f.apiKey == "" {
		f.apiKey = os.Getenv("OPENAI_API_KEY")
	}

	auth, err := newAuthorAgent(f.model, f.baseURL, f.apiKey, absDir, f.maxContext, f.perToolTimeout)
	if err != nil {
		_, _ = fmt.Fprintf(osStderr, "seclab init: %v\n", err)
		return 1
	}
	defer func() { _ = auth.Close() }()

	cacheDir, err := resolveCacheDir(f.cacheDir)
	if err != nil {
		_, _ = fmt.Fprintf(osStderr, "seclab init: %v\n", err)
		return 1
	}
	substrate := &smokeSubstrate{
		dir:           absDir,
		outPath:       authorOutPath(absDir, f.out),
		cacheDir:      cacheDir,
		memoryMB:      f.memoryMB,
		cpus:          f.cpus,
		sectoolBin:    f.sectoolBin,
		interactshBin: f.interactshBin,
		noAutoBake:    !f.autoBake,
	}

	// The root context is plain: a signal cancels it and forwards to the
	// REPL, which owns the prompt-level behavior.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	sigCh := make(chan os.Signal, 4)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	forward := make(chan os.Signal, 4)
	go func() {
		for sig := range sigCh {
			cancel()
			forward <- sig
		}
	}()

	// The output directory is only created once the agent is up, so a
	// bad flag or key leaves no directory behind.
	if err := os.MkdirAll(dir, 0o755); err != nil {
		_, _ = fmt.Fprintf(osStderr, "seclab init: %v\n", err)
		return 1
	}

	err = author.Run(ctx, author.Config{
		Dir:           absDir,
		OutPath:       substrate.outPath,
		AttachURL:     f.attach,
		Instructions:  instructions,
		Agent:         auth,
		TrustCommands: f.trustCommands,
		ApprovalsOff:  f.approvals == "off",
		Signals:       forward,
		NewRunner:     substrate.runner,
		Reboot:        substrate.reboot,
	})
	signal.Stop(sigCh)
	teardownCtx, teardownCancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer teardownCancel()
	substrate.teardown(teardownCtx)
	if err != nil {
		_, _ = fmt.Fprintf(osStderr, "seclab init: %v\n", err)
		return 1
	}
	return 0
}

// authorOutPath resolves the labdef output path against the working
// directory.
func authorOutPath(dir, out string) string {
	if out == "" {
		out = ".seclab/seclab.yaml"
	}
	if filepath.IsAbs(out) {
		return out
	}
	return filepath.Join(dir, out)
}

// newAuthorAgent builds the author role's agent over a fresh client pool.
func newAuthorAgent(model, baseURL, apiKey, dir string, maxContext int, perToolTimeout time.Duration) (roles.Agent, error) {
	client, err := newChatClient(model, baseURL, apiKey)
	if err != nil {
		return nil, fmt.Errorf("model client: %w", err)
	}
	pool := agent.NewClientPool(client, 2)
	auth := agent.NewOpenAIAgent(agent.OpenAIAgentConfig{
		Model:            model,
		SystemPrompt:     author.AuthorPrompt(dir),
		Pool:             pool,
		Reasoning:        agent.NewReasoningHandler(),
		MaxTurnsPerAgent: author.MaxAgentTurns,
		MaxContext:       maxContext,
		// The author's host tools are slow by nature: builds, smoke
		// replays, and long approvals must not trip a short tool timeout.
		PerToolTimeout: perToolTimeout,
	})
	return auth, nil
}

// smokeSubstrate boots the bring-up substrate lazily on the first /smoke
// and owns its teardown.
type smokeSubstrate struct {
	dir           string
	outPath       string
	cacheDir      string
	memoryMB      int
	cpus          int
	sectoolBin    string
	interactshBin string
	noAutoBake    bool

	mgr *box.Manager
	ex  *bringup.Executor
	// mode, oast, allow, and publish are the boot-time choices the live
	// substrate was built with; a later /smoke under different ones
	// re-boots.
	mode    labdef.NetworkMode
	oast    labdef.OASTMode
	allow   string
	publish string
}

// runner returns the /smoke replay runner, booting the substrate on
// first use. The network and OAST modes are fixed at boot, and the
// publish ports are allocated at boot, so a definition that changes any
// of them re-boots instead of silently testing under the old shape.
func (s *smokeSubstrate) runner(ctx context.Context, def *labdef.Definition) (author.SmokeRunner, error) {
	if s.ex != nil {
		if s.mode == def.Network.Mode && s.oast == def.OAST.Mode &&
			s.allow == bootAllowFingerprint(def) && s.publish == bootPublishFingerprint(def) &&
			!bringup.PublishDrift(s.mgr.PublishedPorts(), bringup.BootPublishPorts(def)) {
			return s.ex, nil
		}
		s.teardown(context.WithoutCancel(ctx))
		s.ex, s.mgr = nil, nil
	}
	mode := def.Network.Mode
	s.mode, s.oast = mode, def.OAST.Mode
	s.allow, s.publish = bootAllowFingerprint(def), bootPublishFingerprint(def)
	bootPolicy, err := initialNetPolicy(mode, def)
	if err != nil {
		return nil, err
	}
	mgr, err := box.NewManager(box.ManagerConfig{
		CacheDir:         s.cacheDir,
		MemoryMB:         s.memoryMB,
		CPUs:             s.cpus,
		NoAutoBake:       s.noAutoBake,
		Published:        bringup.BootPublishPorts(def),
		InitialNetPolicy: bootPolicy,
		SectoolBin:       s.sectoolBin,
		InteractshBin:    s.interactshBin,
		Progress:         osStderr,
	})
	if err != nil {
		return nil, err
	}
	s.mgr = mgr
	runDir := filepath.Join(s.dir, ".seclab", "smoke", "run-"+mgr.RunID())
	if err := bringup.PrepareRunDir(runDir, s.outPath); err != nil {
		return nil, err
	}
	if err := mgr.Ensure(ctx); err != nil {
		return nil, err
	}
	ex, err := newExecutor(mgr, def, mode, runDir, s.outPath)
	if err != nil {
		return nil, err
	}
	s.ex = ex
	return ex, nil
}

// teardown stops the substrate when one was booted.
func (s *smokeSubstrate) teardown(ctx context.Context) {
	if s.mgr != nil {
		s.mgr.Teardown(ctx)
	}
}

// reboot drops a booted substrate so the next /smoke boots fresh.
func (s *smokeSubstrate) reboot() {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	s.teardown(ctx)
	s.ex, s.mgr = nil, nil
	s.mode, s.oast = "", ""
	s.allow, s.publish = "", ""
}

// bootAllowFingerprint renders the canonical network.allow set the
// substrate booted under.
func bootAllowFingerprint(def *labdef.Definition) string {
	allow := slices.Clone(def.Network.Allow)
	slices.Sort(allow)
	return strings.Join(allow, ",")
}

// bootPublishFingerprint renders the canonical publish set the substrate
// booted under.
func bootPublishFingerprint(def *labdef.Definition) string {
	entries, err := def.PublishEntries()
	if err != nil {
		return ""
	}
	rows := make([]string, 0, len(entries))
	for _, entry := range entries {
		proto := entry.Proto
		if proto == "" {
			proto = "tcp"
		}
		rows = append(rows, fmt.Sprintf("%s:%d/%s", entry.Service, entry.Port, proto))
	}
	slices.Sort(rows)
	return strings.Join(rows, ",")
}
