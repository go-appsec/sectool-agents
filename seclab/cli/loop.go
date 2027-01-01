package cli

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/go-analyze/bulk"

	"github.com/go-appsec/sectool-agents/secagent/agent"
	"github.com/go-appsec/sectool-agents/secagent/findings"
	"github.com/go-appsec/sectool-agents/secagent/history"
	"github.com/go-appsec/sectool-agents/seclab/pkg/box"
	"github.com/go-appsec/sectool-agents/seclab/pkg/bringup"
	"github.com/go-appsec/sectool-agents/seclab/pkg/evidence"
	"github.com/go-appsec/sectool-agents/seclab/pkg/labdef"
	"github.com/go-appsec/sectool-agents/seclab/pkg/labtools"
	"github.com/go-appsec/sectool-agents/seclab/pkg/logx"
	"github.com/go-appsec/sectool-agents/seclab/pkg/loop"
	"github.com/go-appsec/sectool-agents/seclab/pkg/mcpbox"
	"github.com/go-appsec/sectool-agents/seclab/pkg/operator"
	"github.com/go-appsec/sectool-agents/seclab/pkg/prompts"
	"github.com/go-appsec/sectool-agents/seclab/pkg/roles"
	"github.com/go-appsec/sectool-agents/seclab/pkg/runstate"
	"github.com/go-appsec/sectool-agents/seclab/pkg/verify"
)

// loopFlags are the LLM flags on `seclab run`. An empty model keeps the
// run deterministic (zero LLM calls).
type loopFlags struct {
	model            string
	apiKey           string
	baseURL          string
	maxWorkers       int
	autonomousBudget int
	maxIterations    int
	restorePolicy    string
	maxContext       int
	perToolTimeout   time.Duration
}

// runLoop wires and runs the testing loop after bring-up goes green.
// client is the shared chat client built during validation. kill is the
// stage-3 teardown (cancel root, exit 130). retire stops the previous
// signal handler once the ladder is armed.
func runLoop(ctx context.Context, lf loopFlags, client agent.ChatClient, kill func(), retire func(),
	mgr *box.Manager, def *labdef.Definition, run *runstate.Run,
	ledger *runstate.Ledger, ev *evidence.Writer, ex *bringup.Executor, op *operator.Executor) (int, error) {
	pool := agent.NewClientPool(client, max(lf.maxWorkers+2, 4))

	// The in-box sectool MCP client rides an SSH local forward that a
	// recreate or reconnect rebinds. The connection is cached on the
	// box's recreate count and SSH generation and re-established only
	// when either moves, so refreshes never accumulate forwards.
	var sectoolConn *mcpbox.Conn
	var sectoolKey string
	defer func() {
		if sectoolConn != nil {
			_ = sectoolConn.Close()
		}
	}()
	sectool := func(ctx context.Context) ([]agent.ToolDef, []agent.ToolDef, error) {
		key := fmt.Sprintf("%d/%d", mgr.RecreateCount(), mgr.ConnectionGeneration())
		if sectoolConn != nil && key == sectoolKey {
			return sectoolConn.Defs, crawlDefs(sectoolConn.Defs), nil
		}
		if sectoolConn != nil {
			_ = sectoolConn.Close()
			sectoolConn = nil
		}
		conn, err := mcpbox.Establish(ctx, mgr, bringup.DefaultSectoolConfig().MCPPort, 1<<20)
		if err != nil {
			return nil, nil, err
		}
		sectoolConn, sectoolKey = conn, key
		return conn.Defs, crawlDefs(conn.Defs), nil
	}

	candidates := findings.NewCandidatePool()
	writer, err := findings.NewFindingWriter(filepath.Join(run.Dir(), "findings"))
	if err != nil {
		return 0, fmt.Errorf("findings dir: %w", err)
	}
	logger := stderrLogger()

	// The dedup review deliberately stays on the main model: the log
	// model produced false merges in secagent.
	reviewer := &findings.OpenAIDedupReviewer{Pool: pool, Model: lf.model, Log: logger}

	// The async merger rescues failed merges into the candidate pool. The
	// shutdown dump lands whatever it could not merge.
	merger := findings.NewAsyncMerger(ctx, reviewer, writer, candidates, logger, lf.maxWorkers)

	// One summarizer and one compaction profile for the run: workers,
	// recon, and the verifier get the LLM-assisted layered compactor,
	// directors the mechanical passes only. Mirrors secagent's wiring.
	// RetireOnPressure stays off: seclab's recon writes its own summary
	// through write_recon_summary and the phase bounds its turns anyway.
	summarizer := &history.Summarizer{Pool: pool, Model: lf.model, Log: logger}
	compaction := agent.CompactionOptions{
		HighWatermark:          0.80,
		LowWatermark:           0.40,
		KeepTurns:              4,
		HardTruncateOnOverflow: true,
	}
	newCompactor := func(role string, assist bool) *history.LayeredCompactor {
		opts := history.CompactorOptions{
			Compaction:      compaction,
			OnCompact:       compactLogged(role, logger),
			OnCallbackError: callbackErrored(role, logger),
		}
		if assist {
			opts.OnSelfPruneCandidates = history.SelfPruneCallback(summarizer)
			opts.OnDistillResults = history.DistillCallback(summarizer)
		}
		return history.NewLayeredCompactor(opts)
	}

	lab := &labtools.Deps{
		Box:        mgr,
		Run:        run,
		Ledger:     ledger,
		Evidence:   ev,
		Queue:      op.Queue,
		Candidates: candidates,
		Project:    def.Start.Project,
		Def:        def,
		// The compose -f list bring-up resolved, so service-scope exec
		// sees the same overrides.
		ComposeFiles: ex.ComposeFiles,
		// The captured baseline variant drives lab_state divergence and
		// the verify auto policy's ledger-divergence check.
		BaselineVariant: func() string {
			base, err := bringup.LoadBaseline(run.Dir())
			if err != nil {
				return ""
			}
			return base.Variant
		},
		OASTMode: func() string { return string(def.OAST.Mode) },
		// Candidate-time dedup rides the same reviewer the verifier uses.
		Writer:            writer,
		CandidateReviewer: reviewer,
		Merger:            merger,
	}
	// op follows the live run so egress ops update lab_state, and patch
	// backups land under evidence for revert support.
	op.Run = run
	op.BackupDir = filepath.Join(run.Dir(), "evidence", "patches")

	budgets := loop.DefaultBudgets()
	budgets.MaxWorkers = lf.maxWorkers
	budgets.AutonomousBudget = lf.autonomousBudget
	budgets.MaxIterations = lf.maxIterations

	newRole := func(role, system string, assist bool) (roles.Agent, error) {
		return newRoleAgent(pool, roleAgentOptions{
			model:          lf.model,
			maxTurns:       budgets.MaxTurns,
			system:         system,
			compactor:      newCompactor(role, assist),
			onCompact:      compactLogged(role, logger),
			maxContext:     lf.maxContext,
			perToolTimeout: lf.perToolTimeout,
		})
	}

	var ctrl *loop.Controller
	ctrl, err = loop.New(loop.Deps{
		Budgets:       budgets,
		Log:           logger,
		Def:           def,
		Run:           run,
		Ledger:        ledger,
		BringUp:       ex,
		Operator:      op,
		Lab:           lab,
		Candidates:    candidates,
		Writer:        writer,
		RestorePolicy: verify.RestorePolicy(lf.restorePolicy),
		Reviewer:      reviewer,
		Sectool:       sectool,
		Narrate: func(phase, msg string) {
			_, _ = fmt.Fprintf(osStderr, "[%s] %s\n", phase, msg)
		},
		NewRecon: func() (roles.Agent, error) {
			return newRole("recon", prompts.ReconPrompt(), true)
		},
		NewWorker: func(id int) (roles.Agent, error) {
			return newRole(fmt.Sprintf("worker-%d", id),
				prompts.WorkerPrompt(id, lf.maxWorkers, ctrl.ReconSummary()), true)
		},
		NewVerifier: func() (roles.Agent, error) {
			return newRole("verifier", prompts.VerifierPrompt(), true)
		},
		NewDirector: func(kind string) (roles.Agent, error) {
			return newRole("director-"+kind, prompts.DirectorPrompt(kind), false)
		},
	})
	if err != nil {
		return 0, err
	}
	// The controller-owned wiring: recreate counter and end-run guard
	// close the loop deps the controller fills per iteration.
	lab.Recreates = ctrl.Recreates
	lab.EndRunGuard = ctrl.AllowEndRun
	lab.Iteration = ctrl.Iteration
	lab.FindingsCount = writer.RunCount
	done := make(chan struct{})
	wireShutdownStages(ctrl.Shutdown(), done, killWithDump(kill, merger, writer, candidates, logger))
	// The ladder is armed, so the bring-up-era handler can retire.
	retire()
	// The wall clock bounds the whole run.
	runCtx, cancelWall := context.WithTimeout(ctx, ctrl.Budgets().WallClock)
	defer cancelWall()
	count, runErr := ctrl.Run(runCtx)
	close(done)
	dumpUnvalidated(merger, writer, candidates, logger)
	return count, runErr
}

// crawlDefs returns the recon surface: the crawl-prefixed sectool defs.
func crawlDefs(defs []agent.ToolDef) []agent.ToolDef {
	return bulk.SliceFilter(func(d agent.ToolDef) bool {
		return strings.HasPrefix(d.Name, roles.CrawlPrefix)
	}, defs)
}

// dumpUnvalidated waits out the async merger and writes every still
// pending candidate to disk as an unvalidated note, so a run's end never
// silently discards worker evidence. Pending writes land before and
// after the wait, so a merge stuck in flight cannot starve the dump of
// its ten-second bound.
func dumpUnvalidated(merger *findings.AsyncMerger, writer *findings.FindingWriter,
	candidates *findings.CandidatePool, logger logx.Logger) {
	written := map[string]struct{}{}
	writePending := func() {
		for _, c := range candidates.Pending() {
			if _, ok := written[c.CandidateID]; ok {
				continue
			}
			path, err := writer.WriteUnvalidated(c)
			if err != nil {
				logx.Emit(logger, "finding", "unvalidated dump failed", map[string]any{
					"candidate_id": c.CandidateID, "err": err.Error(),
				})
				continue
			}
			written[c.CandidateID] = struct{}{}
			logx.Emit(logger, "finding", "unvalidated candidate dumped", map[string]any{
				"candidate_id": c.CandidateID, "path": path,
			})
		}
	}
	writePending()
	merger.Wait()
	writePending()
}

// killWithDump wraps the stage-3 kill so the unvalidated dump runs first,
// bounded to ten seconds.
func killWithDump(kill func(), merger *findings.AsyncMerger, writer *findings.FindingWriter,
	candidates *findings.CandidatePool, logger logx.Logger) func() {
	return func() {
		dctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		done := make(chan struct{})
		go func() {
			dumpUnvalidated(merger, writer, candidates, logger)
			close(done)
		}()
		select {
		case <-done:
		case <-dctx.Done():
		}
		kill()
	}
}

// newOperatorFor wires the operator executor against the same substrate the
// bring-up executor used: same box, ledger, compose files, and policy.
func newOperatorFor(def *labdef.Definition, mgr *box.Manager, ex *bringup.Executor, log logx.Logger) *operator.Executor {
	op := operator.NewExecutor(mgr, ex.Ledger, def.Start.Project, def.Start.Compose)
	wireOperator(ex, op)
	op.Log = log
	op.Baseline = func() (operator.BaselineSnapshot, error) {
		base, err := bringup.LoadBaseline(ex.State.Dir())
		if err != nil {
			return operator.BaselineSnapshot{}, err
		}
		out := operator.BaselineSnapshot{
			Variant:       base.Variant,
			LedgerEntries: base.LedgerEntries,
		}
		for _, c := range base.Containers {
			out.Containers = append(out.Containers, operator.ContainerDigest{
				Name: c.Name, ImageDigest: c.ImageDigest, ImageID: c.ImageID,
			})
		}
		return out, nil
	}
	for _, in := range def.Intentional {
		op.Intentionals = append(op.Intentionals, operator.Intentional{
			ID:          in.ID,
			Tier:        string(in.Tier),
			Description: in.Description,
			Apply: operator.Target{
				Op:      in.Apply.Op,
				Service: in.Apply.Service,
				Env:     in.Apply.Env,
			},
		})
	}
	return op
}

// wireOperator links the two executors in both directions: the operator
// drives compose through bring-up's resolved files, and bring-up
// re-applies active mutations after any recreate.
func wireOperator(ex *bringup.Executor, op *operator.Executor) {
	op.ComposeFiles = ex.ComposeFiles
	op.Policy = ex.Policy
	op.BringUp = ex
	ex.ReapplyMutations = op.ReapplyMutations
}

// roleAgentOptions configures one role agent built through the shared
// pool. compactor may be nil, which disables compaction passes.
type roleAgentOptions struct {
	model          string
	maxTurns       int
	system         string
	compactor      agent.Compactor
	onCompact      func(agent.CompactionReport)
	maxContext     int
	perToolTimeout time.Duration
}

// newRoleAgent builds one role agent through the shared pool. maxTurns
// caps the agent's tool-dispatch rounds per drain.
func newRoleAgent(pool *agent.ClientPool, opts roleAgentOptions) (roles.Agent, error) {
	return agent.NewOpenAIAgent(agent.OpenAIAgentConfig{
		Model:            opts.model,
		SystemPrompt:     opts.system,
		Pool:             pool,
		Reasoning:        agent.NewReasoningHandler(),
		FlowIDExtractor:  findings.ExtractFlowIDs,
		MaxTurnsPerAgent: opts.maxTurns,
		MaxContext:       opts.maxContext,
		PerToolTimeout:   opts.perToolTimeout,
		Compactor:        opts.compactor,
		OnHardTruncate:   opts.onCompact,
	}), nil
}

// compactLogged reports compaction events for one role: before, after
// tokens and the last pass applied.
func compactLogged(role string, log logx.Logger) func(agent.CompactionReport) {
	return func(r agent.CompactionReport) {
		fields := map[string]any{"role": role, "before": r.Before, "after": r.After}
		if n := len(r.PassesApplied); n > 0 {
			fields["pass"] = r.PassesApplied[n-1]
		}
		logx.Emit(log, "agent", "compact", fields)
	}
}

// callbackErrored logs aux compaction-pass failures for one role.
func callbackErrored(role string, log logx.Logger) func(error) {
	return func(err error) {
		logx.Emit(log, "agent", "compact-callback-error", map[string]any{
			"role": role, "err": err.Error(),
		})
	}
}

// wireShutdownStages feeds SIGINT/SIGTERM/SIGHUP onto the shutdown
// ladder until done closes: the first signal stops workers and verifies
// pending candidates before exit, the second skips verification and
// dumps unvalidated candidates, the third invokes kill.
func wireShutdownStages(sd *loop.Shutdown, done <-chan struct{}, kill func()) {
	sig := make(chan os.Signal, 4)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	go func() {
		defer signal.Stop(sig)
		for {
			select {
			case <-done:
				return
			case <-sig:
			}
			switch sd.Phase() {
			case loop.ShutdownRunning:
				sd.RequestFinishSubstep()
				_, _ = fmt.Fprintln(osStderr, "signal: stopping workers, verifying pending candidates before exit")
			case loop.ShutdownFinishSubstep:
				sd.RequestFinishPhase()
				_, _ = fmt.Fprintln(osStderr, "signal: skipping verification, dumping unvalidated candidates")
			default:
				sd.RequestKill()
				_, _ = fmt.Fprintln(osStderr, "signal: killing the run")
				kill()
			}
		}
	}()
}

var _ loop.BringUpRunner = (*bringup.Executor)(nil)
