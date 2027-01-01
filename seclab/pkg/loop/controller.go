package loop

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/go-analyze/bulk"

	"github.com/go-appsec/sectool-agents/secagent/agent"
	"github.com/go-appsec/sectool-agents/secagent/findings"
	"github.com/go-appsec/sectool-agents/seclab/pkg/labdef"
	"github.com/go-appsec/sectool-agents/seclab/pkg/labtools"
	"github.com/go-appsec/sectool-agents/seclab/pkg/logx"
	"github.com/go-appsec/sectool-agents/seclab/pkg/operator"
	"github.com/go-appsec/sectool-agents/seclab/pkg/prompts"
	"github.com/go-appsec/sectool-agents/seclab/pkg/roles"
	"github.com/go-appsec/sectool-agents/seclab/pkg/runstate"
	"github.com/go-appsec/sectool-agents/seclab/pkg/verify"
)

// BringUpRunner is the deterministic replay seam. *bringup.Executor
// implements it. Bring-up itself runs before the loop: the loop only
// replays (after a recreate) and re-verifies the boundary.
type BringUpRunner interface {
	// Recreate discards the box and replays bring-up to green,
	// re-applying the active mutations.
	Recreate(ctx context.Context) error

	// Reverify re-checks the controller-owned in-box config after a role
	// with box exec ran: the nft ruleset and the tool binaries.
	Reverify(ctx context.Context) error
}

// Deps wires the loop. Agent factories are optional: a nil factory skips the
// LLM role and runs the deterministic path only.
type Deps struct {
	Budgets Budgets
	Log     logx.Logger

	// Agent factories. Nil skips the role.
	NewRecon    func() (roles.Agent, error)
	NewWorker   func(id int) (roles.Agent, error)
	NewVerifier func() (roles.Agent, error)
	NewDirector func(kind string) (roles.Agent, error)

	// Lab wiring.
	Def        *labdef.Definition
	Run        *runstate.Run
	Ledger     *runstate.Ledger
	BringUp    BringUpRunner
	Operator   *operator.Executor
	Lab        *labtools.Deps
	Candidates *findings.CandidatePool
	Writer     *findings.FindingWriter
	Reviewer   findings.DedupReviewer
	// RestorePolicy selects the verifier's baseline restore policy. The
	// operator executor is the restorer.
	RestorePolicy verify.RestorePolicy

	// Sectool re-resolves the in-box MCP tool defs on demand: a recreate
	// rebinds the forward, so the defs must be fetched again. Nil
	// disables the sectool surface.
	Sectool func(ctx context.Context) (full, crawl []agent.ToolDef, err error)

	// Narrate receives operator-facing events.
	Narrate func(phase, msg string)
}

// ErrShutdown marks a phase cut by the shutdown ladder.
var ErrShutdown = errors.New("loop: shutdown requested")

// Controller runs the bring-up, recon, and iteration loop.
type Controller struct {
	deps    Deps
	budgets Budgets
	guard   *PrematureDoneGuard
	sd      *Shutdown

	// workers is the one worker set for the whole run. Spawned workers
	// survive every iteration that created them.
	workers *workerSet

	mutations int
	restores  int
	recreates int
	iteration int

	// sectoolFull and sectoolCrawl cache the last resolved sectool defs.
	sectoolFull  []agent.ToolDef
	sectoolCrawl []agent.ToolDef

	// reconSummary anchors every worker's system prompt.
	reconSummary string

	// activeVerifier is rebound by refreshSectool because a restore
	// recreates the box. Touched only on the controller goroutine.
	activeVerifier roles.Agent

	// verificationSummary carries the verification phase's summary into
	// the director synthesis prompt.
	verificationSummary string

	// Per-iteration state carried from the worker and verification
	// phases into direction. angles snapshots each worker's assignment at
	// iteration start, candidatesByWorker the ids it filed.
	angles                 map[int]string
	candidatesByWorker     map[int][]string
	escalations            map[int]string
	candidatesBefore       int
	filedThisIteration     []findings.FindingFiled
	dismissedThisIteration []verify.CandidateDismissal
}

func (c *Controller) ReconSummary() string { return c.reconSummary }

// Recreates counts recreate events so far, for lab_state.
func (c *Controller) Recreates() int { return c.recreates }

// refreshSectool re-resolves the in-box sectool defs and re-installs
// them on every alive worker: a recreate rebinds the MCP forward,
// so the old defs' handlers point at a dead port.
func (c *Controller) refreshSectool(ctx context.Context) error {
	if c.deps.Sectool == nil {
		return nil
	}
	full, crawl, err := c.deps.Sectool(ctx)
	if err != nil {
		return err
	}
	c.sectoolFull = full
	c.sectoolCrawl = crawl
	for _, w := range c.workers.Alive() {
		// The refresh can run from any phase, so workers always bind against
		// the autonomous phase or the gate would drop lab_exec
		tools, berr := c.bind(labtools.Activation{Role: roles.WorkerRole, Vantage: w.Vantage, WorkerID: w.ID}, roles.PhaseAutonomous)
		if berr != nil {
			logx.Emit(c.deps.Log, "worker", "tool rebind failed", map[string]any{"worker_id": w.ID, "err": berr.Error()})
			continue
		}
		w.Agent.SetTools(tools)
	}
	if c.activeVerifier != nil {
		tools, berr := c.bind(labtools.Activation{Role: roles.VerifierRole}, roles.PhaseVerification)
		if berr != nil {
			logx.Emit(c.deps.Log, "verify", "tool rebind failed", map[string]any{"role": "verifier", "err": berr.Error()})
		} else {
			c.activeVerifier.SetTools(tools)
		}
	}
	return nil
}

// AllowEndRun is the premature-done guard the end_run tool consults.
func (c *Controller) AllowEndRun(iteration, findingsCount int) error {
	return c.guard.AllowEndRun(iteration, findingsCount)
}

// Iteration reports the iteration currently executing.
func (c *Controller) Iteration() int { return c.iteration }

// New validates deps and returns a Controller.
func New(deps Deps) (*Controller, error) {
	if deps.Run == nil || deps.Ledger == nil || deps.BringUp == nil || deps.Operator == nil || deps.Lab == nil {
		return nil, errors.New("loop: Run, Ledger, BringUp, Operator, and Lab are required")
	}
	if deps.Writer == nil || deps.Candidates == nil || deps.Def == nil {
		return nil, errors.New("loop: Writer, Candidates, and Def are required")
	}
	if deps.Lab.Queue == nil || deps.Lab.Candidates == nil {
		return nil, errors.New("loop: Lab.Queue and Lab.Candidates are required")
	}
	// Workers enqueue into Lab.Queue and the controller drains Operator.Queue:
	// two queues would mean ops nobody applies.
	if deps.Operator.Queue != deps.Lab.Queue {
		return nil, errors.New("loop: Operator.Queue and Lab.Queue must be the same queue")
	}
	if deps.RestorePolicy == "" {
		deps.RestorePolicy = verify.Default
	}
	clamped := deps.Budgets.WithDefaults().Clamp()
	c := &Controller{
		deps:    deps,
		budgets: clamped,
		guard:   &PrematureDoneGuard{MinIterations: clamped.MinIterationsForDone},
		sd:      &Shutdown{},
		workers: &workerSet{},
	}
	return c, nil
}

// Shutdown exposes the ladder for signal wiring.
func (c *Controller) Shutdown() *Shutdown { return c.sd }

// narrate emits one operator-facing event.
func (c *Controller) narrate(phase, msg string) {
	if c.deps.Narrate != nil {
		c.deps.Narrate(phase, msg)
	}
	logx.Emit(c.deps.Log, "loop", phase+": "+msg, nil)
}

// Run executes recon and the iteration loop over a lab bring-up already
// brought to green, returning the findings count.
func (c *Controller) Run(ctx context.Context) (int, error) {
	if c.deps.NewRecon != nil {
		if err := c.runRecon(ctx); err != nil {
			return c.deps.Writer.RunCount(), err
		}
	}
	if c.deps.NewWorker != nil {
		if err := c.runIterations(ctx); err != nil {
			return c.deps.Writer.RunCount(), err
		}
	}
	return c.deps.Writer.RunCount(), nil
}

// staticContext renders the run-stable block: lab identity, network
// mode, endpoints, personas. It rides the worker spawn query once and
// every fresh role's prompt.
func (c *Controller) staticContext() string {
	return BuildStaticContext(ContextInput{
		Def:       c.deps.Def,
		Run:       c.deps.Run,
		Published: c.deps.Run.Published,
	})
}

// iterationContext renders the per-iteration delta block: intentional
// entries, mutations, and recreate events since the given iteration.
func (c *Controller) iterationContext(sinceIteration int) string {
	return BuildIterationContext(ContextInput{
		Run:            c.deps.Run,
		Ledger:         c.deps.Ledger,
		MutationsSince: c.deps.Operator.EntriesSince(sinceIteration),
		RecreateEvents: len(c.deps.Operator.RecreateEventsSince(sinceIteration)),
	})
}

// labContext assembles the full block fresh roles receive once: static
// context, iteration delta, and the recon summary.
func (c *Controller) labContext(sinceIteration int) string {
	return c.staticContext() + "\n" + c.iterationContext(sinceIteration) + ReconSection(c.reconSummary)
}

// bind assembles the gated tool set for one role activation for phase.
// The sinks are wired per phase before binding. The in-box sectool defs
// ride the registry so roles.Allow gates them at dispatch like in-process
// tools.
func (c *Controller) bind(act labtools.Activation, phase roles.Phase) ([]agent.ToolDef, error) {
	reg := roles.NewRegistry()
	external := c.sectoolForRole(act.Role)
	reg.RegisterExternal(external)
	// The name list derives from the gate table so the two cannot drift.
	// Registered names matching a wildcard row expand into the list, which
	// is how the controller routes sectool defs through the gate.
	return c.deps.Lab.Bind(reg, act, phase, roles.ToolsForRole(act.Role, toolDefNames(external)...))
}

// sectoolForRole returns the sectool defs a role's bind installs: workers
// and the verifier get the full surface, recon only the crawl prefix.
func (c *Controller) sectoolForRole(role string) []agent.ToolDef {
	switch role {
	case roles.ReconRole:
		return c.sectoolCrawl
	case roles.WorkerRole, roles.VerifierRole:
		return c.sectoolFull
	}
	return nil
}

// toolDefNames lists the defs' names for wildcard expansion.
func toolDefNames(defs []agent.ToolDef) []string {
	out := make([]string, 0, len(defs))
	for _, d := range defs {
		out = append(out, d.Name)
	}
	return out
}

// wallClockExpiry reports a run whose context deadline expired while the
// shutdown ladder is still at running: the wall clock, not the lab or an
// operator signal, ended the run.
func (c *Controller) wallClockExpiry(err error) bool {
	return errors.Is(err, context.DeadlineExceeded) && c.sd.Phase() == ShutdownRunning
}

// cutByShutdown reports an error the stage-2 phase cut produced, which
// ends the run instead of failing it.
func (c *Controller) cutByShutdown(err error) bool {
	return errors.Is(err, ErrShutdown) && c.sd.Phase() >= ShutdownFinishPhase
}

// runIterations runs one iteration after another: context, workers,
// verification, direction, operator drain. Each phase binds its cancel
// into the shutdown ladder so stage 2 cuts the phase, not just the drain.
func (c *Controller) runIterations(ctx context.Context) error {
	defer c.workers.CloseAll()
	chronicles := newChronicles(c.deps.Run.Dir(), c.deps.Log)

	for iteration := 1; iteration <= c.budgets.MaxIterations; iteration++ {
		if err := ctx.Err(); err != nil {
			if c.sd.Phase() >= ShutdownFinishPhase {
				return nil
			}
			if c.wallClockExpiry(err) {
				c.narrate("iteration", "wall clock reached")
				return nil
			}
			return err
		}
		if c.sd.Phase() >= ShutdownFinishPhase {
			logx.Emit(c.deps.Log, "loop", "shutdown: exiting iteration loop", map[string]any{"iter": iteration})
			return nil
		}
		if c.sd.Phase() >= ShutdownFinishSubstep {
			c.narrate("shutdown", "shutdown: ending the run")
			return nil
		}
		c.narrate("iteration", fmt.Sprintf("starting iteration %d", iteration))

		// Stamp before the context block so requests drained at iteration
		// end carry its number
		c.iteration = iteration
		c.deps.Operator.Iteration = iteration

		// run.json carries the live phase and iteration for operators.
		c.deps.Run.Phase = "testing"
		c.deps.Run.Iteration = iteration
		_ = c.deps.Run.Save()

		// 1. Assemble context. Workers carry their memory in-context, so
		// they only receive the iteration delta; fresh roles get the full
		// block once.
		iterationBlock := c.iterationContext(iteration - 1)
		contextBlock := c.labContext(iteration - 1)

		// 2. Autonomous worker turns.
		var escalations map[int]string
		var flows map[int]int
		c.candidatesBefore = c.deps.Candidates.Counter()
		if err := c.phase(ctx, func(pctx context.Context) error {
			var werr error
			escalations, flows, werr = c.runWorkers(pctx, chronicles, iteration, c.workers, iterationBlock)
			return werr
		}); err != nil {
			if c.wallClockExpiry(err) {
				c.narrate("iteration", "wall clock reached")
				return nil
			}
			if c.cutByShutdown(err) {
				c.narrate("shutdown", "shutdown: phase cut, ending the run")
				return nil
			}
			if c.sd.Phase() >= ShutdownFinishSubstep {
				c.narrate("shutdown", "shutdown: workers stopped, verifying pending candidates before exit")
			} else {
				return err
			}
		}
		c.escalations = escalations
		UpdateStallStreaks(c.workers.Alive(), escalations, flows)
		c.forceStopStalled(c.workers)

		// 3. Verification with restore policy.
		if err := c.phase(ctx, func(pctx context.Context) error {
			return c.runVerification(pctx, contextBlock)
		}); err != nil {
			if c.wallClockExpiry(err) {
				c.narrate("iteration", "wall clock reached")
				return nil
			}
			return err
		}
		if c.sd.Phase() >= ShutdownFinishPhase {
			c.narrate("shutdown", "shutdown: phase finished")
			return nil
		}
		if c.sd.Phase() >= ShutdownFinishSubstep {
			c.narrate("shutdown", "shutdown: verification finished, ending the run")
			return nil
		}

		// 4. Direction.
		var done bool
		if err := c.phase(ctx, func(pctx context.Context) error {
			var derr error
			done, derr = c.runDirection(pctx, iteration, c.workers, contextBlock)
			return derr
		}); err != nil {
			if c.wallClockExpiry(err) {
				c.narrate("iteration", "wall clock reached")
				return nil
			}
			return err
		}
		if c.sd.Phase() >= ShutdownFinishPhase {
			c.narrate("shutdown", "shutdown: phase finished")
			return nil
		}

		// 5. Operator drain, unless the run ended or a shutdown is winding down.
		if done || c.sd.Phase() >= ShutdownFinishSubstep {
			c.narrate("operator", "skipping operator drain: run ending")
		} else if err := c.phase(ctx, c.drainOperator); err != nil {
			if c.wallClockExpiry(err) {
				c.narrate("iteration", "wall clock reached")
				return nil
			}
			return err
		}

		// The variant follows the ledger so run.json reports the truth.
		c.deps.Run.Variant = c.deps.Ledger.VariantHash()
		_ = c.deps.Run.Save()

		if done {
			c.narrate("iteration", fmt.Sprintf("director ended the run at iteration %d", iteration))
			return nil
		}
	}
	c.narrate("iteration", "max iterations reached")
	return nil
}

// phase runs one iteration phase with its cancel bound into the
// shutdown ladder so stage 2 cuts the whole phase, not just the drain
// in flight.
func (c *Controller) phase(ctx context.Context, fn func(pctx context.Context) error) error {
	pctx, cancel := context.WithCancel(ctx)
	c.sd.BindPhase(cancel)
	defer cancel()
	return fn(pctx)
}

// runWorkers drains every alive worker until escalation, refilling the
// pool up to the cap with the smallest unused ids.
func (c *Controller) runWorkers(ctx context.Context, chrons *chronicles, iteration int, set *workerSet, iterationBlock string) (map[int]string, map[int]int, error) {
	escalations := map[int]string{}
	flows := map[int]int{}
	// Per-iteration snapshots, reset for direct callers of runWorkers.
	c.angles = map[int]string{}
	c.candidatesByWorker = map[int][]string{}

	// Workers test through the in-box sectool surface: without it they
	// would run blind, so an unreachable server fails the iteration.
	if err := c.refreshSectool(ctx); err != nil {
		return escalations, flows, fmt.Errorf("loop: sectool MCP unreachable: %w", err)
	}
	var lastSpawnErr error
	for len(set.Alive()) < c.budgets.MaxWorkers {
		id := set.NextID()
		w, err := c.spawnWorker(id, "")
		if err != nil {
			lastSpawnErr = err
			logx.Emit(c.deps.Log, "worker", "spawn failed", map[string]any{"worker_id": id, "err": err.Error()})
			break
		}
		set.Add(w)
	}
	if len(set.Alive()) == 0 && lastSpawnErr != nil {
		return escalations, flows, fmt.Errorf("loop: no worker could be spawned: %w", lastSpawnErr)
	}

	for _, w := range set.Alive() {
		// The angle is the assignment this iteration runs under, frozen
		// before decisions can retarget the worker.
		c.angles[w.ID] = w.Assignment
		// Survivors carry their memory in-context; the spawn query already
		// delivered the static block and assignment to fresh workers. Every
		// worker gets the iteration delta.
		w.Agent.Query(iterationBlock)
		reason, turnFlows, err := c.drainWorker(ctx, w)
		if err != nil {
			return escalations, flows, err
		}
		escalations[w.ID] = reason
		flows[w.ID] = turnFlows
		ids := c.deps.Candidates.IDsSinceForWorker(c.candidatesBefore, w.ID)
		c.candidatesByWorker[w.ID] = ids
		chrons.extract(w, iteration, reason, candidateRefs(c.deps.Candidates, ids))
		if c.sd.Phase() >= ShutdownFinishSubstep {
			return escalations, flows, ErrShutdown
		}
	}
	return escalations, flows, nil
}

// spawnWorker provisions one worker with its tool set and queries the
// static context block with its assignment. An empty assignment uses the
// worker's default directive.
func (c *Controller) spawnWorker(id int, assignment string) (*workerState, error) {
	a, err := c.deps.NewWorker(id)
	if err != nil {
		return nil, err
	}
	vantage := c.vantageFor(id)
	act := labtools.Activation{Role: roles.WorkerRole, Vantage: vantage, WorkerID: id}
	tools, err := c.bind(act, roles.PhaseAutonomous)
	if err != nil {
		_ = a.Close()
		return nil, err
	}
	a.SetTools(tools)
	if assignment == "" {
		assignment = prompts.WorkerAssignment(id, vantage)
	}
	w := &workerState{
		ID:               id,
		Vantage:          vantage,
		Assignment:       assignment,
		Agent:            a,
		AutonomousBudget: c.budgets.AutonomousBudget,
		Alive:            true,
	}
	// The recon summary is anchored in the system prompt, so the spawn
	// query carries the static block and the assignment only.
	a.Query(c.staticContext() + "\n\n" + w.Assignment)
	logx.Emit(c.deps.Log, "worker", "spawned", map[string]any{"worker_id": id, "vantage": vantage})
	return w, nil
}

// vantageFor assigns a vantage to a worker id by round-robin
// over the labdef's vantage names.
func (c *Controller) vantageFor(id int) string {
	names := c.deps.Lab.VantageNames()
	if len(names) == 0 {
		return ""
	}
	return names[(id-1)%len(names)]
}

// drainWorker runs one worker to escalation and returns its reason. A
// turn without a set reason is classified from the turn itself: a
// candidate counts as progress, silence does not.
func (c *Controller) drainWorker(ctx context.Context, w *workerState) (string, int, error) {
	var flows int
	var reason string
	var turns []agent.TurnSummary
	for attempt := 0; attempt < w.AutonomousBudget; attempt++ {
		if attempt > 0 {
			w.Agent.Query(prompts.IntraPhaseContinue)
		}
		before := c.deps.Candidates.Counter()
		dctx, cancel := context.WithCancel(ctx)
		c.sd.BindSubstep(cancel)
		summary, err := RunPhaseAttempt(dctx, func(dctx context.Context) (agent.TurnSummary, error) {
			return w.Agent.Drain(dctx)
		}, PhaseRecover{Compact: func() { w.Agent.Query(prompts.RecoverNudge) }}, c.deps.Log, "worker")
		cancel()
		if err != nil {
			// Shutdown-stage failure ends the run cleanly: the ladder, not the lab
			if errors.Is(err, agent.ErrDrainInterrupted) || c.sd.Phase() >= ShutdownFinishSubstep {
				return EscalationSilent, flows, ErrShutdown
			}
			return EscalationError, flows, nil
		}
		flows += len(summary.FlowIDs)
		turns = append(turns, summary)
		if summary.EscalationReason != "" {
			reason = summary.EscalationReason
			break
		}
		candidateFound := len(c.deps.Candidates.IDsSinceForWorker(before, w.ID)) > 0
		reason = agent.ClassifyEscalation(summary, candidateFound)
		if reason != "" {
			break
		}
	}
	w.Turns = turns
	if reason == "" {
		reason = EscalationBudget
	}
	logx.Emit(c.deps.Log, "worker", "run complete", map[string]any{
		"worker_id": w.ID, "escalation": reason, "flows": flows,
	})
	return reason, flows, nil
}

// forceStopStalled retires workers past the stop threshold.
func (c *Controller) forceStopStalled(set *workerSet) {
	for _, w := range EnforceStallStops(set.All(), c.budgets.StallStopAfter) {
		set.Retire(w)
		logx.Emit(c.deps.Log, "stall", "force stop", map[string]any{"worker_id": w.ID})
	}
}

// runVerification wraps the verify driver.
func (c *Controller) runVerification(ctx context.Context, contextBlock string) error {
	if c.sd.Phase() >= ShutdownFinishPhase {
		return ErrShutdown
	}
	// Stale verification state must never leak into the director.
	c.filedThisIteration = nil
	c.dismissedThisIteration = nil
	c.verificationSummary = ""
	if c.deps.NewVerifier == nil || len(c.deps.Candidates.Pending()) == 0 {
		c.verificationSummary = "No pending candidates this iteration."
		return nil
	}
	verifier, err := c.deps.NewVerifier()
	if err != nil {
		return err
	}
	c.activeVerifier = verifier
	defer func() {
		c.activeVerifier = nil
		_ = verifier.Close()
	}()

	queue := &verify.DecisionQueue{}
	c.deps.Lab.Verifier = queue
	// The verifier reproduces through the in-box sectool surface, so an
	// unreachable server fails the pass instead of verifying blind.
	if err := c.refreshSectool(ctx); err != nil {
		return fmt.Errorf("verify: sectool MCP unreachable: %w", err)
	}
	tools, err := c.bind(labtools.Activation{Role: roles.VerifierRole}, roles.PhaseVerification)
	if err != nil {
		return err
	}
	verifier.SetTools(tools)

	verifier.Query(prompts.VerifierDirective(contextBlock, c.deps.Candidates.Pending(), c.deps.Writer.SummaryForOrchestrator()))

	summary := verify.Run(ctx, verify.Input{
		Verifier:        verifier,
		Queue:           queue,
		Candidates:      c.deps.Candidates,
		Writer:          c.deps.Writer,
		Reviewer:        c.deps.Reviewer,
		Restorer:        c.verifyRestorer(),
		Policy:          c.deps.RestorePolicy,
		CurrentVariant:  c.deps.Ledger.VariantHash,
		BaselineVariant: c.deps.Lab.BaselineVariantIfAny(),
		Ledger:          c.deps.Ledger,
		NetworkMode:     c.deps.Run.NetworkMode,
		MaxSubsteps:     c.budgets.VerificationSubsteps,
		ContinuePrompt:  prompts.VerifierContinue,
		DivergentExec:   c.deps.Lab.DivergentExec,
		Log:             c.deps.Log,
	})
	// The queue is per pass: snapshot its decisions for the director's
	// outcome derivation and follow-up hints before it is discarded.
	c.filedThisIteration = queue.FindingsFiled()
	c.dismissedThisIteration = queue.Dismissed()
	c.verificationSummary = summary
	c.narrate("verification", summary)
	return nil
}

// verifyRestorer wraps the operator restore with the run's budget counter.
func (c *Controller) verifyRestorer() verify.Restorer {
	return restoreFunc(func(ctx context.Context) (operator.RestoreResult, error) {
		// A restore is a VM recreate taking minutes: once the operator has
		// asked for shutdown, no path may spend that.
		if c.sd.Phase() >= ShutdownFinishSubstep {
			return operator.RestoreResult{}, errors.New("restore skipped: run is shutting down")
		}
		if c.restores >= c.budgets.MaxRestores {
			return operator.RestoreResult{}, fmt.Errorf("restore budget exhausted (%d restores this run)", c.budgets.MaxRestores)
		}
		c.restores++
		c.recreates++
		res, err := c.deps.Operator.Restore(ctx)
		if err == nil {
			// The lab is back at baseline, so earlier raw exec no longer diverges.
			c.deps.Lab.ClearExecDivergence()
			// A restore rebinds the forwards, so a stale def set would point
			// every sectool call at a dead port: surface it to the verifier.
			if rerr := c.refreshSectool(ctx); rerr != nil {
				err = fmt.Errorf("sectool MCP unreachable after restore: %w", rerr)
			}
		}
		return res, err
	})
}

// runDirection runs the per-worker decision activation then synthesis.
// Decisions recorded by decide_worker apply in order before synthesis.
// The synthesis plan retargets the survivors. Returns whether the
// director ended the run.
func (c *Controller) runDirection(ctx context.Context, iteration int, set *workerSet, contextBlock string) (bool, error) {
	if c.deps.NewDirector == nil {
		return false, nil
	}
	queue := &directorQueue{}
	c.deps.Lab.Director = queue
	status := fmt.Sprintf("Iteration %d of %d. Findings filed: %d.",
		iteration, c.budgets.MaxIterations, c.deps.Writer.RunCount())
	alive := set.Alive()

	// Derive and record each worker's outcome before decisions mutate
	// worker state, then feed the director the worker's own activity.
	outcomes := make(map[int]IterationOutcome, len(alive))
	for _, w := range alive {
		ids := c.candidatesByWorker[w.ID]
		outcomes[w.ID] = DeriveIterationOutcome(w, c.escalations, c.deps.Candidates,
			ids, c.filedThisIteration, c.dismissedThisIteration)
		w.AppendHistory(WorkerHistoryEntry{
			Iteration: iteration,
			Angle:     historyAngle(c.angles[w.ID]),
			Outcome:   string(outcomes[w.ID]),
			ToolCalls: turnToolCalls(w.Turns),
			Flows:     turnFlows(w.Turns),
		})
	}

	// Stage 1 cuts direction entirely: there is nothing to verify in it.
	if c.sd.Phase() >= ShutdownFinishSubstep {
		c.narrate("shutdown", "shutdown: direction cut")
		return false, nil
	}

	// Decision activation: one per alive worker.
	for _, w := range alive {
		if c.sd.Phase() >= ShutdownFinishSubstep {
			c.narrate("shutdown", "shutdown: direction cut")
			break
		}
		director, err := c.deps.NewDirector("decision")
		if err != nil {
			return false, err
		}
		tools, err := c.bind(labtools.Activation{Role: roles.DirectorRole}, roles.PhaseDirection)
		if err != nil {
			_ = director.Close()
			return false, err
		}
		director.SetTools(tools)
		director.Query(prompts.DirectorDecision(
			contextBlock,
			status,
			prompts.FormatWorkerActivity(w.ID, w.Turns, c.escalations[w.ID], c.angles[w.ID]),
			peerAngles(alive, w.ID),
			prompts.FormatWorkerHistory(w.RecentHistory()),
		))
		dctx, cancel := context.WithCancel(ctx)
		c.sd.BindSubstep(cancel)
		_, err = RunPhaseAttempt(dctx, func(dctx context.Context) (agent.TurnSummary, error) {
			return director.DrainBounded(dctx, c.budgets.DirectionSubsteps)
		}, PhaseRecover{Compact: func() { director.Query(prompts.RecoverNudge) }}, c.deps.Log, "direction")
		cancel()
		_ = director.Close()
		if err != nil && ctx.Err() != nil {
			return false, err
		}
	}

	// Synthesis activation: plan, queue mutations, close the iteration.
	synthesis, err := c.deps.NewDirector("synthesis")
	if err != nil {
		return false, err
	}
	tools, err := c.bind(labtools.Activation{Role: roles.DirectorRole}, roles.PhaseDirection)
	if err != nil {
		_ = synthesis.Close()
		return false, err
	}
	synthesis.SetTools(tools)
	synthesis.Query(prompts.DirectorSynthesis(contextBlock, status,
		FormatStallWarnings(alive, c.budgets.StallWarnAfter), c.deps.Writer.SummaryForOrchestrator(),
		c.verificationSummary, workerRows(c.angles, outcomes, set),
		followUpHints(c.filedThisIteration, c.dismissedThisIteration)))
	dctx, cancel := context.WithCancel(ctx)
	c.sd.BindSubstep(cancel)
	_, err = RunPhaseAttempt(dctx, func(ctx context.Context) (agent.TurnSummary, error) {
		return synthesis.DrainBounded(ctx, c.budgets.DirectionSubsteps)
	}, PhaseRecover{Compact: func() { synthesis.Query(prompts.RecoverNudge) }}, c.deps.Log, "direction")
	cancel()
	_ = synthesis.Close()
	if err != nil && ctx.Err() != nil {
		return false, err
	}
	LatchStallWarnings(set.Alive(), c.budgets.StallWarnAfter)
	decisions, plan, endRun, summary := queue.snapshot()
	if summary != "" {
		c.narrate("direction", summary)
	}

	if endRun {
		if err := c.guard.AllowEndRun(iteration, c.deps.Writer.RunCount()); err != nil {
			logx.Emit(c.deps.Log, "guard", "premature end_run rejected", map[string]any{"iter": iteration, "err": err.Error()})
		} else {
			return true, nil
		}
	}
	c.applyDecisions(set, decisions, plan)
	c.applyPlan(set, plan)
	return false, nil
}

// applyDecisions applies the director's decide_worker decisions in
// order. Unknown worker ids are logged and ignored: continue sets the
// next assignment, expand sets it and raises the budget, stop retires
// the worker. A worker also retargeted by the synthesis plan is skipped
// here so its assignment is not queried twice. The plan still
// delivers the newer instruction.
func (c *Controller) applyDecisions(set *workerSet, decisions []labtools.WorkerDecision, plan []labtools.PlanEntry) {
	planned := bulk.SliceToSetBy(func(p labtools.PlanEntry) int { return p.WorkerID }, plan)
	for _, d := range decisions {
		w := set.Get(d.WorkerID)
		if w == nil || !w.Alive {
			logx.Emit(c.deps.Log, "direction", "decision for unknown worker ignored", map[string]any{
				"worker_id": d.WorkerID, "action": d.Kind,
			})
			continue
		}
		_, inPlan := planned[d.WorkerID]
		switch d.Kind {
		case "continue":
			w.Assignment = d.Instruction
			if !inPlan {
				w.Agent.Query(w.Assignment)
			}
		case "expand":
			w.Assignment = d.Instruction
			if d.AutonomousBudget >= 1 && d.AutonomousBudget <= 20 {
				w.AutonomousBudget = d.AutonomousBudget
			}
			if !inPlan {
				w.Agent.Query(w.Assignment)
			}
		case "stop":
			set.Retire(w)
			c.narrate("direction", fmt.Sprintf("worker %d stopped: %s", w.ID, d.Reason))
		default:
			logx.Emit(c.deps.Log, "direction", "unknown decision kind ignored", map[string]any{"kind": d.Kind})
		}
	}
}

// applyPlan retargets alive workers per the synthesis plan and spawns
// workers the plan names that do not exist yet, respecting the
// parallelism cap. A vantage reassignment re-binds the worker's tools
// so lab_exec scopes to the new vantage on the next drain. An unknown
// vantage logs, keeps the current vantage, but still delivers the new
// assignment. A freshly spawned worker's static block and assignment
// ride with the spawn query.
func (c *Controller) applyPlan(set *workerSet, plan []labtools.PlanEntry) {
	known := bulk.SliceToSet(c.deps.Lab.VantageNames())
	for _, p := range plan {
		w := set.Get(p.WorkerID)
		var fresh bool
		if w == nil || !w.Alive {
			if w == nil && len(set.Alive()) < c.budgets.MaxWorkers {
				spawned, err := c.spawnWorker(p.WorkerID, p.Assignment)
				if err != nil {
					logx.Emit(c.deps.Log, "direction", "plan spawn failed", map[string]any{
						"worker_id": p.WorkerID, "err": err.Error(),
					})
					continue
				}
				set.Add(spawned)
				w = spawned
				fresh = true
			} else {
				continue
			}
		}
		w.Assignment = p.Assignment
		if p.Vantage != "" && p.Vantage != w.Vantage {
			if _, ok := known[p.Vantage]; !ok {
				logx.Emit(c.deps.Log, "direction", "plan names unknown vantage; worker keeps current", map[string]any{
					"worker_id": w.ID, "vantage": p.Vantage,
				})
			} else {
				tools, err := c.bind(labtools.Activation{Role: roles.WorkerRole, Vantage: p.Vantage, WorkerID: w.ID}, roles.PhaseAutonomous)
				if err != nil {
					logx.Emit(c.deps.Log, "direction", "rebind failed", map[string]any{"worker_id": w.ID, "err": err.Error()})
				} else {
					// The vantage only moves once the rebind succeeded.
					w.Vantage = p.Vantage
					w.Agent.SetTools(tools)
				}
			}
		}
		// Fresh spawns received the static block and the assignment with
		// the spawn query; retargets get the new assignment alone.
		if !fresh {
			w.Agent.Query(w.Assignment)
		}
	}
}

// drainOperator applies queued mutations up to the remaining budget and
// narrates every result. The limit is a cap: at zero every op is
// rejected, and rejected ops are narrated and dropped, so the queue
// never wedges on a later iteration.
func (c *Controller) drainOperator(ctx context.Context) error {
	q := c.deps.Operator.Queue
	if q.Len() == 0 {
		return nil
	}
	limit := c.budgets.MaxMutations - c.mutations
	results := q.Drain(ctx, c.deps.Operator, limit)
	var recreated bool
	for _, r := range results {
		if r.Rejected {
			continue
		}
		// Every attempt spends budget, success or not: the lab's time
		// went to it either way.
		c.mutations++
		if r.OK && r.Request.Kind == operator.OpRecreate {
			// Queued recreates count like verifier-driven ones, so
			// lab_state's recreate total is the whole truth
			c.recreates++
			recreated = true
		}
	}
	var refreshErr error
	if recreated {
		// The recreate rebinds the forwards, so a stale def set would point
		// every sectool call at a dead port. Results are still narrated
		// before the failure surfaces.
		if err := c.refreshSectool(ctx); err != nil {
			refreshErr = fmt.Errorf("loop: sectool MCP unreachable after recreate: %w", err)
		}
	}
	var out strings.Builder
	for _, r := range results {
		switch {
		case r.Rejected:
			fmt.Fprintf(&out, "%s %s: rejected: %s\n", r.Request.Ticket, r.Request.Kind, r.Err)
		case r.OK:
			fmt.Fprintf(&out, "%s %s: ok (%s)\n", r.Request.Ticket, r.Request.Kind, r.Elapsed.Round(time.Millisecond))
		default:
			fmt.Fprintf(&out, "%s %s: failed: %s\n", r.Request.Ticket, r.Request.Kind, r.Err)
		}
	}
	c.narrate("operator", out.String())
	return refreshErr
}

// restoreFunc adapts a function to verify.Restorer.
type restoreFunc func(ctx context.Context) (operator.RestoreResult, error)

func (f restoreFunc) Restore(ctx context.Context) (operator.RestoreResult, error) {
	return f(ctx)
}

// directorQueue accumulates the director phase's decisions. Tool calls
// dispatch in parallel, so every access is locked.
type directorQueue struct {
	mu               sync.Mutex
	decisions        []labtools.WorkerDecision
	plan             []labtools.PlanEntry
	endRun           bool
	directionSummary string
}

var _ labtools.DirectorSink = (*directorQueue)(nil)

func (q *directorQueue) AddDecision(d labtools.WorkerDecision) {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.decisions = append(q.decisions, d)
}

func (q *directorQueue) SetPlan(entries []labtools.PlanEntry) {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.plan = entries
}

func (q *directorQueue) SetDirectionDone(summary string) {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.directionSummary = summary
}

func (q *directorQueue) SetEndRun(summary string) {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.endRun = true
}

// snapshot returns the accumulated state after the phase drained.
func (q *directorQueue) snapshot() (decisions []labtools.WorkerDecision, plan []labtools.PlanEntry, endRun bool, summary string) {
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.decisions, q.plan, q.endRun, q.directionSummary
}

// Budgets exposes the clamped budgets, for CLI-side bounds like the wall
// clock.
func (c *Controller) Budgets() Budgets { return c.budgets }
