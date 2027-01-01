package cli

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/go-appsec/sectool-agents/secagent/agent"

	"github.com/go-appsec/sectool-agents/seclab/pkg/box"
	"github.com/go-appsec/sectool-agents/seclab/pkg/bringup"
	"github.com/go-appsec/sectool-agents/seclab/pkg/evidence"
	"github.com/go-appsec/sectool-agents/seclab/pkg/labdef"
	"github.com/go-appsec/sectool-agents/seclab/pkg/loop"
	"github.com/go-appsec/sectool-agents/seclab/pkg/netpolicy"
	"github.com/go-appsec/sectool-agents/seclab/pkg/oast"
	"github.com/go-appsec/sectool-agents/seclab/pkg/runstate"
)

type runFlags struct {
	labdef        string
	network       string
	out           string
	cacheDir      string
	memoryMB      int
	cpus          int
	sectoolBin    string
	interactshBin string
	wait          bool
	autoBake      bool

	// Loop flags. An empty model keeps the run deterministic.
	loop loopFlags
}

// cmdRun brings a lab up in a box and tears down on signal, running the
// testing loop when --model is set.
func cmdRun(args []string) int {
	var f runFlags
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	fs.SetOutput(osStderr)
	fs.StringVar(&f.labdef, "labdef", "", "lab definition file (required)")
	fs.StringVar(&f.network, "network", "", "network mode: isolate, open, pre-run (wins over the labdef)")
	fs.StringVar(&f.out, "out", "seclab-runs", "run output directory")
	fs.StringVar(&f.cacheDir, "cache-dir", "", "cache directory (default $SECLAB_CACHE or the user cache dir)")
	fs.IntVar(&f.memoryMB, "memory", box.DefaultMemoryMB, "box memory, MiB")
	fs.IntVar(&f.cpus, "cpus", box.DefaultCPUs, "box vCPUs")
	fs.StringVar(&f.sectoolBin, "sectool-bin", "", "host sectool binary (default resolved)")
	fs.StringVar(&f.interactshBin, "interactsh-bin", "", "host interactsh-srv binary (default next to sectool)")
	fs.BoolVar(&f.wait, "wait", false, "keep the lab up after green and wait for a signal before teardown")
	fs.BoolVar(&f.autoBake, "auto-bake", true, "bake the golden image automatically when missing")
	fs.StringVar(&f.loop.model, "model", "", "chat model for the LLM roles (empty keeps the run deterministic)")
	fs.StringVar(&f.loop.apiKey, "api-key", "", "model API key (or $OPENAI_API_KEY)")
	fs.StringVar(&f.loop.baseURL, "base-url", "", "OpenAI-compatible endpoint (default the provider default)")
	fs.IntVar(&f.loop.maxWorkers, "max-workers", 1, "concurrent worker cap, 1-5")
	fs.IntVar(&f.loop.autonomousBudget, "autonomous-budget", 8, "worker turns per activation, 1-20")
	fs.IntVar(&f.loop.maxIterations, "max-iterations", 20, "testing iteration cap")
	fs.IntVar(&f.loop.maxContext, "max-context", 200000, "context window in tokens per role agent, driving compaction")
	fs.DurationVar(&f.loop.perToolTimeout, "per-tool-timeout", 5*time.Minute, "per-tool-call timeout")
	fs.StringVar(&f.loop.restorePolicy, "restore-policy", "auto", "baseline restore policy: never, iteration, always, auto (never also disables verifier clean-reproduce restores)")
	if err := fs.Parse(args); err != nil {
		// -h/--help prints usage through the flag package and exits zero.
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() > 0 {
		_, _ = fmt.Fprintf(osStderr, "seclab run: unexpected argument %q\n", fs.Arg(0))
		return 2
	}
	if f.labdef == "" {
		_, _ = fmt.Fprintln(osStderr, "seclab run: --labdef is required")
		return 2
	}
	if f.network != "" {
		switch labdef.NetworkMode(f.network) {
		case labdef.NetIsolate, labdef.NetOpen, labdef.NetPreRun:
		default:
			_, _ = fmt.Fprintf(osStderr, "seclab run: unknown network mode %q\n", f.network)
			return 2
		}
	}
	// Validate the loop ranges before anything touches the host.
	for _, check := range []struct {
		name  string
		value int
		min   int
		max   int
	}{
		{"--max-workers", f.loop.maxWorkers, 1, 5},
		{"--autonomous-budget", f.loop.autonomousBudget, 1, 20},
		{"--max-iterations", f.loop.maxIterations, 1, 1000},
	} {
		if check.value < check.min || check.value > check.max {
			_, _ = fmt.Fprintf(osStderr, "seclab run: %s %d is out of range %d-%d\n", check.name, check.value, check.min, check.max)
			return 2
		}
	}
	switch f.loop.restorePolicy {
	case "never", "iteration", "always", "auto":
	default:
		_, _ = fmt.Fprintf(osStderr, "seclab run: --restore-policy %q must be never, iteration, always, or auto\n", f.loop.restorePolicy)
		return 2
	}
	if f.memoryMB <= 0 {
		_, _ = fmt.Fprintln(osStderr, "seclab run: --memory must be positive")
		return 2
	}
	if f.cpus <= 0 {
		_, _ = fmt.Fprintln(osStderr, "seclab run: --cpus must be positive")
		return 2
	}

	// Resolve the model client up front so a bad key fails before the
	// substrate boots.
	var client agent.ChatClient
	if f.loop.model != "" {
		if f.loop.apiKey == "" {
			f.loop.apiKey = os.Getenv("OPENAI_API_KEY")
		}
		var err error
		client, err = newChatClient(f.loop.model, f.loop.baseURL, f.loop.apiKey)
		if err != nil {
			_, _ = fmt.Fprintf(osStderr, "seclab run: model client: %v\n", err)
			return 1
		}
	}

	def, err := labdef.ParseFile(f.labdef)
	if err != nil {
		_, _ = fmt.Fprintf(osStderr, "seclab run: %v\n", err)
		return 2
	}
	if err := labdef.CheckHostRefs(def, filepath.Dir(f.labdef)); err != nil {
		_, _ = fmt.Fprintf(osStderr, "seclab run: %v\n", err)
		return 2
	}

	mode := def.Network.Mode
	if f.network != "" {
		// The flag wins over the labdef and the effective OAST mode
		// re-derives from it unless the labdef set oast.mode explicitly.
		mode = labdef.NetworkMode(f.network)
		if err := labdef.OverrideNetworkMode(def, mode); err != nil {
			_, _ = fmt.Fprintf(osStderr, "seclab run: --network %s: %v\n", f.network, err)
			return 2
		}
	}

	// Static capability checks run before the cache dir is touched.
	var doctorFailed bool
	for _, result := range box.RunDoctor(box.DoctorOptions{
		SectoolBin: f.sectoolBin, InteractshBin: f.interactshBin,
	}) {
		if result.OK() {
			continue
		}
		doctorFailed = true
		_, _ = fmt.Fprintf(osStderr, "FAILED  %s: %v\n", result.Check, result.Err)
	}
	if doctorFailed {
		return 1
	}

	// Sweep leftover VMs from dead runs before booting a new one.
	if cacheDir, err := resolveCacheDir(f.cacheDir); err == nil {
		result := box.NewRegistry(cacheDir).SweepAll(context.Background(), filepath.Join(cacheDir, "tmp"), box.SweepStaleAfter)
		if result.Killed+result.Reaped > 0 {
			_, _ = fmt.Fprintf(osStderr, "swept: killed %d, reaped %d leftover run(s)\n", result.Killed, result.Reaped)
		}
	}

	// The root context is plain: the ladder and the no-model signal goroutine
	// own signals.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	return runLab(ctx, f, def, mode, client, cancel)
}

// runLab wires the substrate and the executor and owns teardown.
// cancelRoot is the root cancel. With a model wired the shutdown ladder
// owns signals from runLoop start, otherwise the no-model goroutine
// handles them.
func runLab(ctx context.Context, f runFlags, def *labdef.Definition, mode labdef.NetworkMode, client agent.ChatClient, cancelRoot context.CancelFunc) int {
	if mode == labdef.NetOpen {
		_, _ = fmt.Fprintln(osStderr, "warning: network mode is open: exfiltration containment is off")
	}
	printReviewNotes(osStderr, def)

	labdefPath, err := filepath.Abs(f.labdef)
	if err != nil {
		labdefPath = f.labdef
	}

	bootPolicy, err := initialNetPolicy(mode, def)
	if err != nil {
		_, _ = fmt.Fprintf(osStderr, "seclab run: %v\n", err)
		return 1
	}
	mgr, err := box.NewManager(box.ManagerConfig{
		CacheDir:         f.cacheDir,
		MemoryMB:         f.memoryMB,
		CPUs:             f.cpus,
		NoAutoBake:       !f.autoBake,
		Published:        bringup.BootPublishPorts(def),
		InitialNetPolicy: bootPolicy,
		SectoolBin:       f.sectoolBin,
		InteractshBin:    f.interactshBin,
		Progress:         osStderr,
	})
	if err != nil {
		_, _ = fmt.Fprintf(osStderr, "seclab run: %v\n", err)
		return 1
	}

	runDir := filepath.Join(f.out, "run-"+mgr.RunID())
	if err := bringup.PrepareRunDir(runDir, labdefPath); err != nil {
		_, _ = fmt.Fprintf(osStderr, "seclab run: %v\n", err)
		return 1
	}

	// No-model signal handling: active during bring-up and --wait. With a
	// model wired, runLoop's ladder takes over via closing stopSignals.
	sigCh := make(chan os.Signal, 4)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	defer signal.Stop(sigCh)
	stopSignals := make(chan struct{})
	go func() {
		for {
			select {
			case <-sigCh:
				_, _ = fmt.Fprintln(osStderr, "signal received: tearing down")
				cancelRoot()
				// A second signal during teardown re-cancels instead of
				// being swallowed.
				<-sigCh
				_, _ = fmt.Fprintln(osStderr, "signal received again")
				cancelRoot()
			case <-stopSignals:
				return
			}
		}
	}()

	// Boot the substrate before the executor: the publish mappings join
	// against the host ports Ensure allocates at boot.
	if err := mgr.Ensure(ctx); err != nil {
		_, _ = fmt.Fprintf(osStderr, "seclab run: %v\n", err)
		mgr.Teardown(context.WithoutCancel(ctx))
		return 1
	}

	executor, err := newExecutor(mgr, def, mode, runDir, labdefPath)
	if err != nil {
		_, _ = fmt.Fprintf(osStderr, "seclab run: %v\n", err)
		mgr.Teardown(context.WithoutCancel(ctx))
		return 1
	}

	_, _ = fmt.Fprintf(osStderr, "run directory: %s\n", runDir)
	result, err := executor.Run(ctx)
	if err != nil {
		_, _ = fmt.Fprintf(osStderr, "seclab run: %v\n", err)
		printStepTranscript(osStderr, runDir, err)
		executor.StopEvidence()
		mgr.Teardown(context.WithoutCancel(ctx))
		// A cancelled bring-up is an interrupt, not a lab failure.
		if errors.Is(ctx.Err(), context.Canceled) || errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return 130
		}
		return 1
	}

	fmt.Printf("bring-up green: variant %s, baseline %s\n", result.Variant, result.BaselinePath)
	for _, mapping := range result.Published {
		fmt.Printf("  published %s:%d on http://127.0.0.1:%d\n",
			mapping.Service, mapping.ContainerPort, mapping.HostPort)
	}

	// With a model wired, run the testing loop before teardown. A loop failure
	// exits 1 after teardown, and without a model --wait keeps signal handling.
	var loopFailed bool
	var canceled bool
	if f.loop.model != "" {
		op := newOperatorFor(def, mgr, executor, stderrLogger())
		// Stage 3 must stop the evidence poller and tear the VM down: QEMU
		// is daemonized and would otherwise outlive this process.
		kill := func() {
			cancelRoot()
			executor.StopEvidence()
			teardownCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
			defer cancel()
			mgr.Teardown(teardownCtx)
			os.Exit(130)
		}
		// The shutdown ladder owns signals from here on.
		retire := func() { signal.Stop(sigCh); close(stopSignals) }
		count, loopErr := runLoop(ctx, f.loop, client, kill, retire, mgr, def, executor.State, executor.Ledger, executor.Evidence, executor, op)
		if loopErr != nil && errors.Is(loopErr, loop.ErrShutdown) {
			// The ladder, not a failure, ended the run: the pending
			// candidates were verified or dumped as the stages asked.
			loopErr = nil
		}
		if loopErr != nil {
			loopFailed = true
			_, _ = fmt.Fprintf(osStderr, "seclab run: loop: %v\n", loopErr)
		} else {
			fmt.Printf("loop complete: %d findings\n", count)
		}
		if ctx.Err() != nil {
			canceled = true
		}
	}

	if !f.wait {
		executor.StopEvidence()
		teardownCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Minute)
		defer cancel()
		mgr.Teardown(teardownCtx)
		if canceled {
			return 130
		}
		if loopFailed {
			return 1
		}
		return 0
	}

	// The run owns the lab until a signal: re-arm here so signals during
	// and after the loop still tear down instead of falling through to
	// the default disposition.
	waitSig := make(chan os.Signal, 1)
	signal.Notify(waitSig, os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	defer signal.Stop(waitSig)
	waitDone := make(chan struct{})
	defer close(waitDone)
	go func() {
		for {
			select {
			case <-waitSig:
				_, _ = fmt.Fprintln(osStderr, "signal received: tearing down")
				cancelRoot()
			case <-waitDone:
				return
			}
		}
	}()

	<-ctx.Done()
	_, _ = fmt.Fprintln(osStderr, "signal received: flushing evidence and tearing down")
	teardownCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Minute)
	defer cancel()
	executor.StopEvidence()
	mgr.Teardown(teardownCtx)
	// A signal after a successful run tears down cleanly, and only a loop
	// failure turns the wait exit into an error.
	if !loopFailed {
		return 0
	}
	return 1
}

// newExecutor builds the bring-up executor wired to the manager.
// runFailureLogTailLines is how much of the failing step's transcript
// the console shows; the full log stays in the run directory.
const runFailureLogTailLines = 10

// printStepTranscript points a bring-up failure at the failing step's
// transcript and prints its tail: the step's own error is often a bare
// exit code, and the guest-side output lives only in that log.
func printStepTranscript(w io.Writer, runDir string, err error) {
	var stepErr *bringup.StepError
	if !errors.As(err, &stepErr) {
		return
	}
	path := filepath.Join(runDir, evidence.BringupDir, stepErr.Step+".log")
	_, _ = fmt.Fprintf(w, "seclab run: step transcript: %s\n", path)
	if tail := bringup.StepLogTail(runDir, stepErr.Step, runFailureLogTailLines); tail != "" {
		_, _ = fmt.Fprintf(w, "seclab run: last %d lines:\n%s\n", runFailureLogTailLines, tail)
	}
}

func newExecutor(mgr *box.Manager, def *labdef.Definition, mode labdef.NetworkMode, runDir, labdefPath string) (*bringup.Executor, error) {
	publish, err := bringup.PublishMappings(mgr.PublishedPorts(), def)
	if err != nil {
		return nil, err
	}

	run := runstate.NewRun(runDir)
	run.RunID = mgr.RunID()
	run.NetworkMode = string(mode)
	run.Phase = "bring-up"
	run.LabdefPath = labdefPath
	run.StartedAt = time.Now()
	if err := run.Save(); err != nil {
		return nil, err
	}

	ledger := runstate.NewLedger(runDir)
	if err := ledger.Save(); err != nil {
		return nil, err
	}
	writer, err := evidence.NewWriter(runDir)
	if err != nil {
		return nil, err
	}

	policy := netpolicy.FromLabdef(def)
	policy.Mode = mode

	oastCfg := oast.DefaultConfig()
	if def.OAST.Mode == labdef.OASTPublic {
		oastCfg.InBox = false
	}

	return &bringup.Executor{
		Box:         mgr,
		Def:         def,
		State:       run,
		Ledger:      ledger,
		Evidence:    writer,
		Policy:      policy,
		Sectool:     bringup.DefaultSectoolConfig(),
		OAST:        oastCfg,
		Publish:     publish,
		HostRoot:    filepath.Dir(labdefPath),
		RecreateBox: mgr.Recreate,
		DockerSave:  dockerSaveGzip,
		Log:         stderrLogger(),
	}, nil
}

// dockerSaveGzip streams `docker save image` through gzip into dest.
// docker load detects the compression, and the compressed archive is a
// fraction of the bytes crossed by the SFTP push on every seed.
func dockerSaveGzip(ctx context.Context, image, dest string) error {
	f, err := os.Create(dest)
	if err != nil {
		return err
	}
	gz := gzip.NewWriter(f)
	cmd := exec.CommandContext(ctx, "docker", "save", image)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		_ = f.Close()
		return err
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		_ = f.Close()
		return err
	}
	// Copy runs before Wait so the pipe drains while docker streams.
	_, copyErr := io.Copy(gz, stdout)
	waitErr := cmd.Wait()
	if err := gz.Close(); err != nil && copyErr == nil {
		copyErr = err
	}
	if err := f.Close(); err != nil && copyErr == nil && waitErr == nil {
		copyErr = err
	}
	switch {
	case waitErr != nil:
		return fmt.Errorf("docker save %s: %w: %s", image, waitErr, strings.TrimSpace(stderr.String()))
	case copyErr != nil:
		return fmt.Errorf("docker save %s: %w", image, copyErr)
	}
	return nil
}

// printReviewNotes lists the loop-critical gaps a hand-written labdef
// may have. Informational: bring-up proceeds either way.
func printReviewNotes(w io.Writer, def *labdef.Definition) {
	for _, n := range def.ReviewNotes() {
		_, _ = fmt.Fprintf(w, "note: labdef review: %s\n", n.Message)
	}
}

// initialNetPolicy is the policy applied at boot, before substrate
// checks: the labdef's policy under the effective mode, pre-run cutting
// immediately and the others booting warm.
func initialNetPolicy(mode labdef.NetworkMode, def *labdef.Definition) (*box.NetPolicy, error) {
	policy := netpolicy.FromLabdef(def)
	policy.Mode = mode
	boot, err := policy.BootPolicy()
	if err != nil {
		return nil, err
	}
	return &boot, nil
}
