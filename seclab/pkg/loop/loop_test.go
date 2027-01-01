package loop

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/go-appsec/sectool-agents/secagent/agent"
	"github.com/go-appsec/sectool-agents/secagent/findings"
	"github.com/go-appsec/sectool-agents/seclab/pkg/box/boxtest"
	"github.com/go-appsec/sectool-agents/seclab/pkg/evidence"
	"github.com/go-appsec/sectool-agents/seclab/pkg/labdef"
	"github.com/go-appsec/sectool-agents/seclab/pkg/labtools"
	"github.com/go-appsec/sectool-agents/seclab/pkg/operator"
	"github.com/go-appsec/sectool-agents/seclab/pkg/roles"
	"github.com/go-appsec/sectool-agents/seclab/pkg/runstate"
	"github.com/go-appsec/sectool-agents/seclab/pkg/verify"
)

// fixture wires a Controller against FakeBox and scripted agents.
type fixture struct {
	ctrl       *Controller
	fake       *boxtest.FakeBox
	ledger     *runstate.Ledger
	run        *runstate.Run
	candidates *findings.CandidatePool
	writer     *findings.FindingWriter
	operator   *operator.Executor
	events     []string
	// reverifies counts Reverify calls, reverifyErr is returned by each.
	reverifies  int
	reverifyErr error
	workers     []*agent.FakeAgent
	verifier    *agent.FakeAgent
	director    *agent.FakeAgent
}

const testLabdef = `apiVersion: seclab/v1
name: sample
description: sample app
source:
  kind: images
start:
  compose: compose.yaml
  project: sample
health:
  - name: http-up
    from: vantage:client
    http: { url: "http://app:8080/healthz", status: 200, timeout: 30s }
vantages:
  client:
    image: curlimages/curl
    networks: [edge]
networks:
  edge: {}
network:
  mode: isolate
oast:
  mode: in-box
`

func newFixture(t *testing.T, budgets Budgets) *fixture {
	t.Helper()
	fake := boxtest.NewFakeBox()
	// The stricter in-box model: sample lab compose file, service, and
	// vantage container all exist
	fake.ComposeModel = boxtest.NewComposeModel()
	fake.ComposeModel.Services["app"] = true
	fake.ComposeModel.Containers["seclab-vantage-client"] = true
	// The compose file ships in the box image, and the operator pushes the
	// mutation override before any compose op that names it
	fake.ComposeModel.RegisterFile("/lab/src/compose.yaml")
	dir := t.TempDir()

	def, err := labdef.Parse([]byte(testLabdef))
	require.NoError(t, err)

	run := runstate.NewRun(dir)
	run.NetworkMode = "isolate"
	run.RunID = "test"
	require.NoError(t, run.Save())
	ledger := runstate.NewLedger(dir)
	require.NoError(t, ledger.Save())
	ev, err := evidence.NewWriter(dir)
	require.NoError(t, err)

	f := &fixture{
		fake:       fake,
		ledger:     ledger,
		run:        run,
		candidates: findings.NewCandidatePool(),
		writer:     newFindingsWriter(t),
	}
	f.operator = operator.NewExecutor(fake, ledger, "sample", "compose.yaml")
	f.operator.Queue = &operator.Queue{}

	lab := &labtools.Deps{
		Box:        fake,
		Run:        run,
		Ledger:     ledger,
		Evidence:   ev,
		Queue:      f.operator.Queue,
		Candidates: f.candidates,
		Project:    "sample",
		Def:        def,
	}

	deps := Deps{
		Budgets:       budgets.Clamp(),
		Def:           def,
		Run:           run,
		Ledger:        ledger,
		BringUp:       &fakeBringUp{f: f},
		Operator:      f.operator,
		Lab:           lab,
		Candidates:    f.candidates,
		Writer:        f.writer,
		RestorePolicy: verify.RestoreNever,
		Narrate: func(phase, msg string) {
			f.events = append(f.events, phase+": "+msg)
		},
		NewWorker: func(id int) (roles.Agent, error) {
			fa := &agent.FakeAgent{}
			f.workers = append(f.workers, fa)
			return fa, nil
		},
		NewVerifier: func() (roles.Agent, error) {
			fa := &agent.FakeAgent{}
			f.verifier = fa
			return fa, nil
		},
		NewDirector: func(kind string) (roles.Agent, error) {
			fa := &agent.FakeAgent{}
			f.director = fa
			return fa, nil
		},
	}
	ctrl, err := New(deps)
	require.NoError(t, err)
	f.ctrl = ctrl
	return f
}

// fakeBringUp records replay calls and boundary re-verifications.
type fakeBringUp struct {
	f *fixture
}

func (b *fakeBringUp) Recreate(ctx context.Context) error { return nil }

func (b *fakeBringUp) Reverify(context.Context) error {
	b.f.reverifies++
	return b.f.reverifyErr
}

func newFindingsWriter(t *testing.T) *findings.FindingWriter {
	t.Helper()
	w, err := findings.NewFindingWriter(t.TempDir())
	require.NoError(t, err)
	return w
}

func TestControllerDeterministicRun(t *testing.T) {
	t.Parallel()

	f := newFixture(t, DefaultBudgets())
	f.ctrl.deps.NewWorker = nil
	f.ctrl.deps.NewVerifier = nil
	f.ctrl.deps.NewDirector = nil

	count, err := f.ctrl.Run(t.Context())
	require.NoError(t, err)
	assert.Equal(t, 0, count)
}

func TestControllerWorkerDrainsAndFilesCandidate(t *testing.T) {
	t.Parallel()

	f := newFixture(t, Budgets{MaxWorkers: 1, MaxIterations: 1})
	// One productive turn, then silent: the fake agent cannot call tools,
	// so the candidate is added directly to exercise the verification path
	f.candidates.Add(findings.AddInput{WorkerID: 1, Title: "idor", Endpoint: "GET /a", Meta: findings.CandidateMeta{Variant: "abc123"}})
	f.workers = nil
	f.ctrl.deps.NewWorker = func(id int) (roles.Agent, error) {
		fa := &agent.FakeAgent{Turns: []agent.TurnSummary{
			{ToolCalls: []agent.ToolCallRecord{{Name: "lab_exec"}}, FlowIDs: []string{"abc123"}},
		}}
		f.workers = append(f.workers, fa)
		return fa, nil
	}
	// Verifier dismisses everything via verification_done with no turns.
	f.ctrl.deps.NewVerifier = func() (roles.Agent, error) {
		fa := &agent.FakeAgent{Turns: []agent.TurnSummary{
			{ToolCalls: []agent.ToolCallRecord{{Name: "verification_done"}}},
		}}
		fa.OnDrain = func(int) {
			// The driver runs before Drain returns and Lab.Verifier is wired,
			// so dismiss directly
			if f.ctrl.deps.Lab.Verifier != nil {
				f.ctrl.deps.Lab.Verifier.AddDismissal("c001", "no security impact", "")
				f.ctrl.deps.Lab.Verifier.SetVerificationDone("nothing reproducible")
			}
		}
		return fa, nil
	}
	// Director closes the iteration.
	f.ctrl.deps.NewDirector = func(kind string) (roles.Agent, error) {
		fa := &agent.FakeAgent{Turns: []agent.TurnSummary{{ToolCalls: []agent.ToolCallRecord{{Name: "direction_done"}}}}}
		fa.OnDrain = func(int) {
			if f.ctrl.deps.Lab.Director != nil {
				f.ctrl.deps.Lab.Director.SetDirectionDone("iter closed")
			}
		}
		return fa, nil
	}

	count, err := f.ctrl.Run(t.Context())
	require.NoError(t, err)
	assert.Equal(t, 0, count)
	assert.Equal(t, findings.CandidateStatusDismissed, f.candidates.ByID("c001").Status)
	assert.NotEmpty(t, f.events)
}

func TestControllerPrematureDoneGuard(t *testing.T) {
	t.Parallel()

	f := newFixture(t, Budgets{MaxWorkers: 1, MaxIterations: 10, MinIterationsForDone: 5})
	f.candidates.Add(findings.AddInput{WorkerID: 1, Title: "x", Endpoint: "GET /a"})
	f.ctrl.deps.NewWorker = func(id int) (roles.Agent, error) {
		return &agent.FakeAgent{Turns: []agent.TurnSummary{{ToolCalls: []agent.ToolCallRecord{{Name: "lab_exec"}}}}}, nil
	}
	f.ctrl.deps.NewVerifier = func() (roles.Agent, error) {
		fa := &agent.FakeAgent{Turns: []agent.TurnSummary{{}}}
		fa.OnDrain = func(int) {
			if f.ctrl.deps.Lab.Verifier != nil {
				f.ctrl.deps.Lab.Verifier.SetVerificationDone("done")
			}
		}
		return fa, nil
	}
	f.ctrl.deps.NewDirector = func(kind string) (roles.Agent, error) {
		fa := &agent.FakeAgent{Turns: []agent.TurnSummary{{}}}
		fa.OnDrain = func(int) {
			if f.ctrl.deps.Lab.Director != nil {
				f.ctrl.deps.Lab.Director.SetEndRun("too early")
			}
		}
		return fa, nil
	}

	err := f.ctrl.runIterations(context.Background())
	require.NoError(t, err)
	// The guard rejected end_run at iteration 1, so the next end_run
	// lands at iteration 5
	assert.Contains(t, f.events[len(f.events)-1], "ended the run at iteration 5")
}

func TestControllerEndRunAfterGuard(t *testing.T) {
	t.Parallel()

	f := newFixture(t, Budgets{MaxWorkers: 1, MaxIterations: 10, MinIterationsForDone: 1})
	f.ctrl.deps.NewWorker = func(id int) (roles.Agent, error) {
		return &agent.FakeAgent{Turns: []agent.TurnSummary{{ToolCalls: []agent.ToolCallRecord{{Name: "lab_exec"}}}}}, nil
	}
	f.ctrl.deps.NewVerifier = func() (roles.Agent, error) {
		fa := &agent.FakeAgent{Turns: []agent.TurnSummary{{}}}
		fa.OnDrain = func(int) {
			if f.ctrl.deps.Lab.Verifier != nil {
				f.ctrl.deps.Lab.Verifier.SetVerificationDone("done")
			}
		}
		return fa, nil
	}
	f.ctrl.deps.NewDirector = func(kind string) (roles.Agent, error) {
		fa := &agent.FakeAgent{Turns: []agent.TurnSummary{{}}}
		fa.OnDrain = func(int) {
			if f.ctrl.deps.Lab.Director != nil {
				f.ctrl.deps.Lab.Director.SetEndRun("done for real")
			}
		}
		return fa, nil
	}

	_, err := f.ctrl.Run(t.Context())
	require.NoError(t, err)
	assert.Contains(t, f.events[len(f.events)-1], "ended the run at iteration 1")
}

func TestReconReverifiesBoundary(t *testing.T) {
	t.Parallel()

	f := newFixture(t, Budgets{MaxWorkers: 1, MaxIterations: 1})
	f.ctrl.deps.NewRecon = func() (roles.Agent, error) {
		return &agent.FakeAgent{Turns: []agent.TurnSummary{{}}}, nil
	}

	_, err := f.ctrl.Run(t.Context())
	require.NoError(t, err)
	assert.Equal(t, 1, f.reverifies, "recon holds box exec, so the boundary is re-checked after it")
	assert.Contains(t, strings.Join(f.events, "\n"), "re-verified")
}

func TestReconReverifyFailureStops(t *testing.T) {
	t.Parallel()

	f := newFixture(t, Budgets{MaxWorkers: 1, MaxIterations: 1})
	f.reverifyErr = errors.New("net policy: verify: alias drop missing from the live ruleset")
	f.ctrl.deps.NewRecon = func() (roles.Agent, error) {
		return &agent.FakeAgent{Turns: []agent.TurnSummary{{}}}, nil
	}

	_, err := f.ctrl.Run(t.Context())
	require.Error(t, err)
	assert.Contains(t, err.Error(), "boundary re-verify failed")
}

func TestVerifierExecDivergenceRestores(t *testing.T) {
	t.Parallel()

	f := newFixture(t, Budgets{MaxWorkers: 1, MaxIterations: 2})
	f.candidates.Add(findings.AddInput{WorkerID: 1, Title: "c", Endpoint: "GET /a"})
	f.ctrl.deps.RestorePolicy = verify.RestoreAuto
	// The real operator restores: it deactivates the ledger's non-baseline
	// entries and replays through BringUp. Count the replays.
	restores := 0
	f.operator.Baseline = func() (operator.BaselineSnapshot, error) {
		return operator.BaselineSnapshot{Variant: "abc123"}, nil
	}
	f.operator.BringUp = recRecreate{fn: func(context.Context) error {
		restores++
		return nil
	}}
	f.ctrl.deps.NewWorker = func(id int) (roles.Agent, error) {
		return &agent.FakeAgent{Turns: []agent.TurnSummary{{ToolCalls: []agent.ToolCallRecord{{Name: "lab_exec"}}}}}, nil
	}
	pass := 0
	f.ctrl.deps.NewVerifier = func() (roles.Agent, error) {
		pass++
		first := pass == 1
		fa := &agent.FakeAgent{Turns: []agent.TurnSummary{{}}}
		fa.OnDrain = func(int) {
			queue := f.ctrl.deps.Lab.Verifier
			if first {
				// Pass 1 mutates through raw exec: no ledger entry, only the
				// exec record shows divergence
				tools, err := f.ctrl.bind(labtools.Activation{Role: roles.VerifierRole, Vantage: "client"}, roles.PhaseVerification)
				require.NoError(t, err)
				for _, d := range tools {
					if d.Name == roles.ToolLabExec {
						res := d.Handler(t.Context(), json.RawMessage(`{"scope":"service:app","cmd":"sed -i s/a/b/ config.py"}`))
						require.False(t, res.IsError, res.Text)
					}
				}
			}
			queue.SetVerificationDone("pass done")
		}
		return fa, nil
	}

	_, err := f.ctrl.Run(t.Context())
	require.NoError(t, err)
	assert.Equal(t, 2, pass)
	assert.Equal(t, 1, restores, "pass 1's raw exec restores before pass 2; the restore clears the divergence")
	assert.False(t, f.ctrl.deps.Lab.DivergentExec())
}

func TestControllerOperatorDrain(t *testing.T) {
	t.Parallel()

	f := newFixture(t, Budgets{MaxWorkers: 1, MaxIterations: 1})
	_, err := f.operator.Queue.Enqueue(operator.Request{
		Kind: operator.OpRestartService, Args: []byte(`{"service":"app"}`),
		Reason: "test", Requester: "worker",
	})
	require.NoError(t, err)

	f.ctrl.deps.NewWorker = func(id int) (roles.Agent, error) {
		return &agent.FakeAgent{Turns: []agent.TurnSummary{{ToolCalls: []agent.ToolCallRecord{{Name: "lab_exec"}}}}}, nil
	}
	f.ctrl.deps.NewVerifier = func() (roles.Agent, error) {
		fa := &agent.FakeAgent{Turns: []agent.TurnSummary{{}}}
		fa.OnDrain = func(int) {
			if f.ctrl.deps.Lab.Verifier != nil {
				f.ctrl.deps.Lab.Verifier.SetVerificationDone("done")
			}
		}
		return fa, nil
	}
	f.ctrl.deps.NewDirector = func(kind string) (roles.Agent, error) {
		fa := &agent.FakeAgent{Turns: []agent.TurnSummary{{}}}
		fa.OnDrain = func(int) {
			if f.ctrl.deps.Lab.Director != nil {
				f.ctrl.deps.Lab.Director.SetDirectionDone("closed")
			}
		}
		return fa, nil
	}

	_, err = f.ctrl.Run(t.Context())
	require.NoError(t, err)
	assert.Equal(t, 0, f.operator.Queue.Len(), "drain cleared the queue")
	var operatorEvents int
	for _, e := range f.events {
		if strings.HasPrefix(e, "operator: ") {
			operatorEvents++
		}
	}
	assert.Equal(t, 1, operatorEvents)
}

func TestControllerStallForceStop(t *testing.T) {
	t.Parallel()

	f := newFixture(t, Budgets{MaxWorkers: 1, MaxIterations: 1, StallWarnAfter: 1, StallStopAfter: 2})
	f.ctrl.deps.NewWorker = func(id int) (roles.Agent, error) {
		// Silent turns: no tool calls, no flows.
		return &agent.FakeAgent{Turns: []agent.TurnSummary{{EscalationReason: EscalationSilent}}}, nil
	}
	// Pre-streak the worker so one more silent run crosses the stop line.
	f.ctrl.deps.NewVerifier = nil
	f.ctrl.deps.NewDirector = nil

	set := &workerSet{}
	set.Add(&workerState{
		ID: 1, Agent: &agent.FakeAgent{}, Alive: true, ProgressNoneStreak: 2,
		AutonomousBudget: 1,
	})
	_, flows, err := f.ctrl.runWorkers(t.Context(), newChronicles(f.run.Dir(), nil), 1, set, "")
	require.NoError(t, err)
	UpdateStallStreaks(set.Alive(), map[int]string{1: EscalationSilent}, flows)
	f.ctrl.forceStopStalled(set)
	assert.False(t, set.Get(1).Alive)
}

func TestShutdownLadder(t *testing.T) {
	t.Parallel()

	sd := &Shutdown{}
	var substepCancel, phaseCancel context.CancelFunc
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	substepCtx, substepStop := context.WithCancel(ctx)
	phaseCtx, phaseStop := context.WithCancel(ctx)
	substepCancel, phaseCancel = substepStop, phaseStop
	sd.BindSubstep(substepCancel)
	sd.BindPhase(phaseCancel)
	_ = substepCtx
	_ = phaseCtx

	assert.Equal(t, ShutdownRunning, sd.Phase())
	sd.RequestFinishSubstep()
	assert.Equal(t, ShutdownFinishSubstep, sd.Phase())
	require.Error(t, substepCtx.Err(), "stage 1 cancels the substep")
	require.NoError(t, phaseCtx.Err(), "stage 1 leaves the phase running")

	sd.RequestFinishPhase()
	assert.Equal(t, ShutdownFinishPhase, sd.Phase())
	require.Error(t, phaseCtx.Err(), "stage 2 cancels the phase")

	// Ladder never regresses.
	sd.RequestFinishSubstep()
	assert.Equal(t, ShutdownFinishPhase, sd.Phase())
}

func TestShutdownKillStage(t *testing.T) {
	t.Parallel()

	sd := &Shutdown{}
	sd.RequestKill()
	assert.Equal(t, ShutdownKill, sd.Phase())
}

func TestBuildContextOrder(t *testing.T) {
	t.Parallel()

	def, err := labdef.Parse([]byte(testLabdef))
	require.NoError(t, err)
	dir := t.TempDir()
	run := runstate.NewRun(dir)
	run.NetworkMode = "isolate"
	run.SetCredentials("admin", map[string]string{"password": "hunter2"})
	ledger := runstate.NewLedger(dir)
	ledger.Append(runstate.Entry{ID: "debug-flag", Tier: "weakening", Description: "APP_DEBUG=true", Active: true})

	out := BuildStaticContext(ContextInput{Def: def, Run: run, Published: run.Published}) +
		"\n" + BuildIterationContext(ContextInput{Run: run, Ledger: ledger}) +
		ReconSection("## Crawl surface\n\n/api/*")

	// Fixed order so models learn its shape.
	positions := []string{
		"## Lab: sample",
		"Network mode: isolate",
		"### Endpoints reachable from each vantage",
		"### Personas with credentials",
		"password=hunter2",
		"### Active intentional entries",
		"debug-flag (weakening)",
		"\nThese are deliberate and are never findings.\n",
		"### Recon summary",
	}
	last := -1
	for _, p := range positions {
		i := strings.Index(out, p)
		require.Greater(t, i, last, "%s out of order in:\n%s", p, out)
		last = i
	}
}

func TestBuildContextRecreateWarning(t *testing.T) {
	t.Parallel()

	run := runstate.NewRun(t.TempDir())
	run.NetworkMode = "isolate"

	out := BuildIterationContext(ContextInput{Run: run, Ledger: runstate.NewLedger(t.TempDir()), RecreateEvents: 2})
	assert.Contains(t, out, "2 recreate(s)")
	assert.Contains(t, out, "gone")
}

func TestBudgetsClamp(t *testing.T) {
	t.Parallel()

	b := Budgets{AutonomousBudget: 99, MaxWorkers: 12, StallWarnAfter: 2, StallStopAfter: 1}.Clamp()
	assert.Equal(t, 20, b.AutonomousBudget)
	assert.Equal(t, 5, b.MaxWorkers)
	assert.Equal(t, 2, b.StallWarnAfter, "configured warn floor is kept")
	assert.Equal(t, 3, b.StallStopAfter, "stop stays above warn")
}

func TestPrematureDoneGuardAllowsFindings(t *testing.T) {
	t.Parallel()

	g := &PrematureDoneGuard{MinIterations: 5}
	require.Error(t, g.AllowEndRun(2, 0))
	require.NoError(t, g.AllowEndRun(2, 3), "findings filed: guard does not apply")
	require.NoError(t, g.AllowEndRun(6, 0))
}

func TestFormatStallWarnings(t *testing.T) {
	t.Parallel()

	workers := []*workerState{
		{ID: 1, Alive: true, ProgressNoneStreak: 3},
		{ID: 2, Alive: true, ProgressNoneStreak: 1},
	}
	out := FormatStallWarnings(workers, 3)
	assert.Contains(t, out, "Worker 1")
	assert.NotContains(t, out, "Worker 2")

	LatchStallWarnings(workers, 3)
	assert.Empty(t, FormatStallWarnings(workers, 3))
}

func TestWorkerHistoryRing(t *testing.T) {
	t.Parallel()

	w := &workerState{ID: 1}
	assert.Nil(t, w.RecentHistory())

	// Entries read back oldest to newest and the ring wraps.
	for i := 1; i <= WorkerHistoryRing+2; i++ {
		w.AppendHistory(WorkerHistoryEntry{Iteration: i, Outcome: "silent"})
	}
	entries := w.RecentHistory()
	require.Len(t, entries, WorkerHistoryRing)
	assert.Equal(t, 3, entries[0].Iteration, "the oldest entries were overwritten")
	assert.Equal(t, WorkerHistoryRing+2, entries[len(entries)-1].Iteration)
}

func TestDeriveIterationOutcome(t *testing.T) {
	t.Parallel()

	newWorker := func(alive bool, escalation string) *workerState {
		return &workerState{ID: 1, Alive: alive, Assignment: "probe the admin panel"}
	}

	t.Run("stopped worker", func(t *testing.T) {
		pool := findings.NewCandidatePool()
		out := DeriveIterationOutcome(newWorker(false, ""), nil, pool, nil, nil, nil)
		assert.Equal(t, OutcomeStopped, out)
	})

	t.Run("finding link wins over pending", func(t *testing.T) {
		pool := findings.NewCandidatePool()
		cid := pool.Add(findings.AddInput{WorkerID: 1, Title: "idor", Endpoint: "GET /a"})
		out := DeriveIterationOutcome(newWorker(true, EscalationSilent),
			map[int]string{1: EscalationSilent}, pool, []string{cid},
			[]findings.FindingFiled{{Title: "idor", SupersedesCandidateIDs: []string{cid}}}, nil)
		assert.Equal(t, OutcomeFinding, out)
	})

	t.Run("tiered match is possible finding", func(t *testing.T) {
		pool := findings.NewCandidatePool()
		cid := pool.Add(findings.AddInput{WorkerID: 1, Title: "idor on orders", Endpoint: "GET /a"})
		out := DeriveIterationOutcome(newWorker(true, EscalationSilent),
			map[int]string{1: EscalationSilent}, pool, []string{cid},
			[]findings.FindingFiled{{Title: "idor on orders", Endpoint: "GET /a"}}, nil)
		assert.Equal(t, OutcomePossibleFinding, out)
	})

	t.Run("dismissal", func(t *testing.T) {
		pool := findings.NewCandidatePool()
		cid := pool.Add(findings.AddInput{WorkerID: 1, Title: "noise", Endpoint: "GET /a"})
		out := DeriveIterationOutcome(newWorker(true, EscalationSilent),
			map[int]string{1: EscalationSilent}, pool, []string{cid}, nil,
			[]verify.CandidateDismissal{{CandidateID: cid}})
		assert.Equal(t, OutcomeDismissed, out)
	})

	t.Run("pending candidate", func(t *testing.T) {
		pool := findings.NewCandidatePool()
		cid := pool.Add(findings.AddInput{WorkerID: 1, Title: "suspected", Endpoint: "GET /a"})
		out := DeriveIterationOutcome(newWorker(true, EscalationSilent),
			map[int]string{1: EscalationSilent}, pool, []string{cid}, nil, nil)
		assert.Equal(t, OutcomeCandidate, out)
	})

	t.Run("escalation classes", func(t *testing.T) {
		pool := findings.NewCandidatePool()
		cases := map[string]struct {
			escalation string
			want       IterationOutcome
		}{
			"error":             {escalation: EscalationError, want: OutcomeError},
			"budget":            {escalation: EscalationBudget, want: OutcomeBudget},
			"context exhausted": {escalation: EscalationContextExhausted, want: OutcomeContextExhausted},
			"silent":            {escalation: EscalationSilent, want: OutcomeSilent},
			"missing":           {escalation: "", want: OutcomeSilent},
		}
		for name, tc := range cases {
			t.Run(name, func(t *testing.T) {
				out := DeriveIterationOutcome(newWorker(true, tc.escalation),
					map[int]string{1: tc.escalation}, pool, nil, nil, nil)
				assert.Equal(t, tc.want, out)
			})
		}
	})
}

func TestRunPhaseAttemptRetries(t *testing.T) {
	t.Parallel()

	calls := 0
	_, err := RunPhaseAttempt(t.Context(), func(ctx context.Context) (int, error) {
		calls++
		if calls == 1 {
			return 0, errors.New("transient")
		}
		return 42, nil
	}, PhaseRecover{}, nil, "test")
	require.NoError(t, err)
	assert.Equal(t, 2, calls)
}

func TestRunPhaseAttemptExhausted(t *testing.T) {
	t.Parallel()

	calls := 0
	_, err := RunPhaseAttempt(t.Context(), func(ctx context.Context) (int, error) {
		calls++
		return 0, errors.New("always broken")
	}, PhaseRecover{}, nil, "test")
	require.Error(t, err)
	assert.Equal(t, 2, calls)
}

func TestWorkerSetSurvivesAndDirectorDecisionsApply(t *testing.T) {
	t.Parallel()

	var spawned int
	var closed []*agent.FakeAgent
	f := newFixture(t, Budgets{MaxWorkers: 2, MaxIterations: 2, StallWarnAfter: 3, StallStopAfter: 4, MaxMutations: 0})
	f.ctrl.deps.NewWorker = func(id int) (roles.Agent, error) {
		spawned++
		fa := &agent.FakeAgent{}
		closed = append(closed, fa)
		return fa, nil
	}
	f.ctrl.deps.NewVerifier = nil
	f.ctrl.deps.NewDirector = nil

	_, err := f.ctrl.Run(t.Context())
	require.NoError(t, err)

	// One worker set for the whole run: spawned once, closed at run end,
	// never respawned per iteration
	assert.Equal(t, 2, spawned)
	assert.Len(t, closed, 2)
	for _, fa := range closed {
		assert.True(t, fa.Closed, "worker agent closed at run end")
	}
}

func TestApplyPlanRejectsUnknownVantage(t *testing.T) {
	t.Parallel()

	f := newFixture(t, DefaultBudgets())
	f.ctrl.workers = &workerSet{}
	w := &workerState{ID: 1, Agent: &agent.FakeAgent{}, Alive: true, Vantage: "client", AutonomousBudget: 1}
	f.ctrl.workers.Add(w)

	f.ctrl.applyPlan(f.ctrl.workers, []labtools.PlanEntry{
		{WorkerID: 1, Assignment: "next", Vantage: "nosuch"},
		{WorkerID: 2, Assignment: "ghost", Vantage: "client"},
	})
	assert.Equal(t, "client", w.Vantage, "unknown vantage rejected")
	assert.Equal(t, "next", w.Assignment)
	// The plan names worker 2 with no worker: applyPlan spawns it and
	// delivers the assignment
	spawned := f.ctrl.workers.Get(2)
	require.NotNil(t, spawned)
	assert.Equal(t, "client", spawned.Vantage)
	assert.NotEmpty(t, spawned.Agent.(*agent.FakeAgent).QueriedInputs, "spawned worker queried with the assignment")

	f.ctrl.applyPlan(f.ctrl.workers, []labtools.PlanEntry{{WorkerID: 1, Assignment: "next2", Vantage: ""}})
	assert.Equal(t, "next2", w.Assignment)
}

func TestWorkerPoolRefillsAfterRetire(t *testing.T) {
	t.Parallel()

	budgets := DefaultBudgets()
	budgets.MaxWorkers = 1
	budgets.MaxIterations = 2
	f := newFixture(t, budgets)
	f.ctrl.deps.NewDirector = nil
	f.ctrl.deps.NewVerifier = nil
	f.ctrl.deps.NewWorker = func(id int) (roles.Agent, error) {
		fa := &agent.FakeAgent{Turns: []agent.TurnSummary{{ToolCalls: []agent.ToolCallRecord{{Name: "lab_exec"}}, FlowIDs: []string{"f1"}}}}
		f.workers = append(f.workers, fa)
		return fa, nil
	}

	// Worker 1 retires after iteration 1, so the refill must spawn
	// worker 2, not reuse the id
	f.ctrl.deps.Narrate = func(phase, msg string) {
		if phase == "iteration" && msg == "starting iteration 2" {
			f.ctrl.workers.Retire(f.ctrl.workers.Get(1))
		}
	}

	_, err := f.ctrl.Run(t.Context())
	require.NoError(t, err)
	all := f.ctrl.workers.All()
	require.Len(t, all, 2)
	assert.Equal(t, 2, all[1].ID, "the pool refill must not reuse the retired id")
}

func TestDrainWorkerClassifiesCandidate(t *testing.T) {
	t.Parallel()

	f := newFixture(t, DefaultBudgets())
	fa := &agent.FakeAgent{Turns: []agent.TurnSummary{{ToolCalls: []agent.ToolCallRecord{{Name: "lab_exec"}}}}}
	fa.OnDrain = func(int) {
		f.candidates.Add(findings.AddInput{Title: "t", Summary: "s", WorkerID: 1})
	}
	w := &workerState{ID: 1, Agent: fa, AutonomousBudget: 1, Alive: true}
	reason, _, err := f.ctrl.drainWorker(t.Context(), w)
	require.NoError(t, err)
	assert.Equal(t, EscalationCandidate, reason)
}

func TestDrainWorkerSilentTurn(t *testing.T) {
	t.Parallel()

	f := newFixture(t, DefaultBudgets())
	fa := &agent.FakeAgent{Turns: []agent.TurnSummary{{}}}
	w := &workerState{ID: 1, Agent: fa, AutonomousBudget: 1, Alive: true}
	reason, _, err := f.ctrl.drainWorker(t.Context(), w)
	require.NoError(t, err)
	assert.Equal(t, EscalationSilent, reason, "a silent turn classifies as silent, not budget")
}

func TestSectoolRefreshedAfterRecreate(t *testing.T) {
	t.Parallel()

	f := newFixture(t, DefaultBudgets())
	generation := 0
	f.ctrl.deps.Sectool = func(ctx context.Context) ([]agent.ToolDef, []agent.ToolDef, error) {
		generation++
		def := agent.ToolDef{Name: "mcp__sectool__x", Description: "gen-" + strconv.Itoa(generation)}
		return []agent.ToolDef{def}, nil, nil
	}
	f.ctrl.workers = &workerSet{}
	fa := &agent.FakeAgent{}
	f.ctrl.workers.Add(&workerState{ID: 1, Agent: fa, Alive: true, Vantage: "client"})

	// A recreate op lands in the queue, so the drain must refresh the defs.
	f.operator.BringUp = recRecreate{}
	_, err := f.ctrl.deps.Operator.Queue.Enqueue(operator.Request{
		Kind: operator.OpRecreate, Args: json.RawMessage(`{}`), Reason: "test", Tier: operator.TierWeakening,
	})
	require.NoError(t, err)
	f.ctrl.deps.NewDirector = nil
	f.ctrl.deps.NewVerifier = nil
	require.NoError(t, f.ctrl.drainOperator(t.Context()))

	// The refreshed defs ride the registry with the lab tools, all gated.
	var refreshed []string
	for _, def := range fa.Tools {
		if def.Name == "mcp__sectool__x" {
			refreshed = append(refreshed, def.Description)
		}
	}
	require.Len(t, refreshed, 1, "exactly one sectool def installed")
	assert.Equal(t, "gen-1", refreshed[0], "worker re-installed the post-recreate sectool defs")

	// A refresh triggered from verification or direction must still bind
	// the worker's autonomous set: the live phase never gates the rebind
	log := &captureLogger{}
	f.ctrl.deps.Log = log
	require.NoError(t, f.ctrl.refreshSectool(t.Context()))
	refreshed = nil
	for _, def := range fa.Tools {
		if def.Name == "mcp__sectool__x" {
			refreshed = append(refreshed, def.Description)
		}
	}
	require.Len(t, refreshed, 1, "exactly one sectool def installed")
	assert.Equal(t, "gen-2", refreshed[0], "worker re-installed the refreshed sectool defs off-phase")
	assert.NotContains(t, log.lines, "tool rebind failed")
}

func TestReconBindsSectoolCrawlDefs(t *testing.T) {
	t.Parallel()

	f := newFixture(t, DefaultBudgets())
	f.ctrl.deps.NewWorker = nil
	f.ctrl.deps.NewVerifier = nil
	f.ctrl.deps.NewDirector = nil
	crawl := agent.ToolDef{Name: "mcp__sectool__crawlhttp", Description: "crawl pages"}
	scan := agent.ToolDef{Name: "mcp__sectool__scan", Description: "deep scan"}
	f.ctrl.deps.Sectool = func(context.Context) ([]agent.ToolDef, []agent.ToolDef, error) {
		return []agent.ToolDef{crawl, scan}, []agent.ToolDef{crawl}, nil
	}
	var recon *agent.FakeAgent
	f.ctrl.deps.NewRecon = func() (roles.Agent, error) {
		recon = &agent.FakeAgent{Turns: []agent.TurnSummary{{}}}
		return recon, nil
	}

	_, err := f.ctrl.Run(t.Context())
	require.NoError(t, err)
	require.NotNil(t, recon)
	names := make([]string, 0, len(recon.Tools))
	for _, d := range recon.Tools {
		names = append(names, d.Name)
	}
	assert.Contains(t, names, crawl.Name, "recon receives the crawl surface its prompt promises")
	assert.NotContains(t, names, scan.Name, "the full sectool surface stays worker-only")
}

func TestVerifierReboundAfterRestore(t *testing.T) {
	t.Parallel()

	f := newFixture(t, Budgets{MaxWorkers: 1, MaxIterations: 1})
	f.ctrl.deps.RestorePolicy = verify.RestoreAlways
	f.candidates.Add(findings.AddInput{WorkerID: 1, Title: "c", Endpoint: "GET /a"})
	// The restore recreates the box, so the sectool forward rebinds and
	// the defs move to a second generation.
	var restored bool
	f.operator.Baseline = func() (operator.BaselineSnapshot, error) {
		return operator.BaselineSnapshot{Variant: "abc123"}, nil
	}
	f.operator.BringUp = recRecreate{fn: func(context.Context) error {
		restored = true
		return nil
	}}
	f.ctrl.deps.Sectool = func(context.Context) ([]agent.ToolDef, []agent.ToolDef, error) {
		desc := "gen-1"
		if restored {
			desc = "gen-2"
		}
		return []agent.ToolDef{{Name: "mcp__sectool__x", Description: desc}}, nil, nil
	}
	var verifier *agent.FakeAgent
	f.ctrl.deps.NewVerifier = func() (roles.Agent, error) {
		verifier = &agent.FakeAgent{Turns: []agent.TurnSummary{
			{ToolCalls: []agent.ToolCallRecord{{Name: "file_finding"}}},
		}}
		verifier.OnDrain = func(int) {
			if q := f.ctrl.deps.Lab.Verifier; q != nil {
				q.AddFinding(findings.FindingFiled{Title: "c", Severity: "high",
					Endpoint: "GET /a", SupersedesCandidateIDs: []string{"c001"}})
				q.SetVerificationDone("filed")
			}
		}
		return verifier, nil
	}
	f.ctrl.deps.NewDirector = nil

	_, err := f.ctrl.Run(t.Context())
	require.NoError(t, err)
	require.NotNil(t, verifier)
	descs := make([]string, 0, len(verifier.Tools))
	for _, d := range verifier.Tools {
		descs = append(descs, d.Description)
	}
	assert.Contains(t, descs, "gen-2", "the verifier is rebound with the post-restore sectool defs")
}

func TestShutdownFinishSubstepEndsWorkerRun(t *testing.T) {
	t.Parallel()

	f := newFixture(t, DefaultBudgets())
	fa := &agent.FakeAgent{Errors: []error{context.Canceled}}
	w := &workerState{ID: 1, Agent: fa, AutonomousBudget: 1, Alive: true}
	f.ctrl.sd.RequestFinishSubstep()

	_, _, err := f.ctrl.drainWorker(t.Context(), w)
	assert.ErrorIs(t, err, ErrShutdown)
}

func TestShutdownFinishPhaseSkipsVerification(t *testing.T) {
	t.Parallel()

	t.Run("stage two cuts verification", func(t *testing.T) {
		f := newFixture(t, DefaultBudgets())
		f.ctrl.sd.RequestFinishPhase()
		err := f.ctrl.runVerification(t.Context(), "ctx")
		assert.ErrorIs(t, err, ErrShutdown)
	})

	t.Run("stage one verifies pending", func(t *testing.T) {
		f := newFixture(t, Budgets{MaxWorkers: 1, MaxIterations: 1})
		f.ctrl.deps.RestorePolicy = verify.RestoreAlways
		f.candidates.Add(findings.AddInput{WorkerID: 1, Title: "c", Endpoint: "GET /a"})
		f.operator.Baseline = func() (operator.BaselineSnapshot, error) {
			return operator.BaselineSnapshot{Variant: "abc123"}, nil
		}
		var restores int
		f.operator.BringUp = recRecreate{fn: func(context.Context) error {
			restores++
			return nil
		}}
		var verified bool
		f.ctrl.deps.NewVerifier = func() (roles.Agent, error) {
			fa := &agent.FakeAgent{Turns: []agent.TurnSummary{{}}}
			fa.OnDrain = func(int) {
				verified = true
				if q := f.ctrl.deps.Lab.Verifier; q != nil {
					q.AddDismissal("c001", "no security impact", "")
					q.SetVerificationDone("dismissed")
				}
			}
			return fa, nil
		}
		f.ctrl.deps.NewDirector = nil
		// The signal lands mid-drain: the worker turn finishes, then the
		// run verifies the pending candidates instead of dumping them.
		f.ctrl.deps.NewWorker = func(id int) (roles.Agent, error) {
			fa := &agent.FakeAgent{Turns: []agent.TurnSummary{{}}}
			fa.OnDrain = func(int) { f.ctrl.sd.RequestFinishSubstep() }
			return fa, nil
		}

		_, err := f.ctrl.Run(t.Context())
		require.NoError(t, err)
		assert.True(t, verified, "stage 1 lets the verification pass finish")
		assert.Zero(t, restores, "no baseline restore runs during shutdown")
	})
}

func TestFirstSignalEndsRunCleanly(t *testing.T) {
	t.Parallel()

	f := newFixture(t, Budgets{MaxWorkers: 1, MaxIterations: 1})
	f.candidates.Add(findings.AddInput{WorkerID: 1, Title: "c", Endpoint: "GET /a"})
	f.ctrl.deps.NewWorker = func(id int) (roles.Agent, error) {
		fa := &agent.FakeAgent{Errors: []error{context.Canceled}}
		fa.OnDrain = func(int) { f.ctrl.sd.RequestFinishSubstep() }
		return fa, nil
	}
	f.ctrl.deps.NewVerifier = func() (roles.Agent, error) {
		fa := &agent.FakeAgent{Turns: []agent.TurnSummary{{}}}
		fa.OnDrain = func(int) {
			if q := f.ctrl.deps.Lab.Verifier; q != nil {
				q.AddFinding(findings.FindingFiled{Title: "c", Severity: "high",
					Endpoint: "GET /a", SupersedesCandidateIDs: []string{"c001"}})
				q.SetVerificationDone("filed")
			}
		}
		return fa, nil
	}
	f.ctrl.deps.NewDirector = nil

	count, err := f.ctrl.Run(t.Context())
	require.NoError(t, err, "the first signal must never escape Run as an error")
	assert.Equal(t, 1, count, "pending candidates were verified and filed")
}

func TestDirectionCutAtStageOne(t *testing.T) {
	t.Parallel()

	f := newFixture(t, DefaultBudgets())
	var directors int
	f.ctrl.deps.NewDirector = func(kind string) (roles.Agent, error) {
		directors++
		return &agent.FakeAgent{}, nil
	}
	f.ctrl.workers = &workerSet{}
	f.ctrl.workers.Add(&workerState{ID: 1, Agent: &agent.FakeAgent{}, Alive: true, AutonomousBudget: 1})
	f.ctrl.sd.RequestFinishSubstep()

	done, err := f.ctrl.runDirection(t.Context(), 1, f.ctrl.workers, "ctx")
	require.NoError(t, err)
	assert.False(t, done)
	assert.Zero(t, directors, "stage 1 cuts direction before any director spawns")
}

// recRecreate is the operator Recreator test double.
type recRecreate struct {
	fn func(context.Context) error
}

func (r recRecreate) Recreate(ctx context.Context) error {
	if r.fn == nil {
		return nil
	}
	return r.fn(ctx)
}

// captureLogger records structured loop diagnostics.
type captureLogger struct{ lines []string }

func (l *captureLogger) Log(tag, msg string, _ map[string]any) {
	l.lines = append(l.lines, msg)
}

func TestApplyDecisionsSkipsPlanTargetedQuery(t *testing.T) {
	t.Parallel()

	f := newFixture(t, DefaultBudgets())
	f.ctrl.workers = &workerSet{}
	w := &workerState{ID: 1, Agent: &agent.FakeAgent{}, Alive: true, Vantage: "client", AutonomousBudget: 1}
	f.ctrl.workers.Add(w)

	decisions := []labtools.WorkerDecision{
		{Kind: "continue", WorkerID: 1, Instruction: "decided"},
	}
	plan := []labtools.PlanEntry{{WorkerID: 1, Assignment: "planned"}}

	f.ctrl.iteration = 1
	f.ctrl.applyDecisions(f.ctrl.workers, decisions, plan)
	f.ctrl.applyPlan(f.ctrl.workers, plan)

	fa := w.Agent.(*agent.FakeAgent)
	require.Len(t, fa.QueriedInputs, 1, "a worker in both lists is queried exactly once")
	assert.Equal(t, "planned", w.Assignment, "the plan wins: it is applied after the decisions")
}

func TestSpawnedWorkerQueriedOnceWithContext(t *testing.T) {
	t.Parallel()

	budgets := DefaultBudgets()
	budgets.MaxWorkers = 1
	budgets.MaxIterations = 2
	f := newFixture(t, budgets)
	f.ctrl.deps.NewDirector = nil
	f.ctrl.deps.NewVerifier = nil
	f.ctrl.deps.NewWorker = func(id int) (roles.Agent, error) {
		fa := &agent.FakeAgent{Turns: []agent.TurnSummary{{}}}
		f.workers = append(f.workers, fa)
		return fa, nil
	}

	_, err := f.ctrl.Run(t.Context())
	require.NoError(t, err)

	// Iteration 1: the spawn query pairs the static block with the
	// assignment, then the iteration block rides. Iteration 2: the
	// survivor gets only the iteration block, never the assignment again.
	fa := f.workers[0]
	first := fa.QueriedInputs[0]
	assert.Contains(t, first, "## Lab: sample", "the static block rides with the assignment")
	assert.Contains(t, first, "You are worker-1 testing the lab from your assigned vantage")
	assert.NotContains(t, first, "### Active intentional entries", "static context excludes iteration state")
	for _, q := range fa.QueriedInputs[1:] {
		assert.NotContains(t, q, "You are worker-1 testing", "the assignment is delivered once")
		assert.NotContains(t, q, "## Recon summary", "the recon summary is anchored in the system prompt")
	}
	var iterationBlocks int
	for _, q := range fa.QueriedInputs {
		if strings.Contains(q, "### Active intentional entries") {
			iterationBlocks++
		}
	}
	assert.GreaterOrEqual(t, iterationBlocks, 2, "the iteration block rides every iteration")
}

func TestChronicleExcerptInjected(t *testing.T) {
	t.Parallel()

	budgets := DefaultBudgets()
	budgets.MaxWorkers = 1
	budgets.MaxIterations = 2
	f := newFixture(t, budgets)
	f.ctrl.deps.NewDirector = nil
	f.ctrl.deps.NewVerifier = nil
	f.ctrl.deps.NewWorker = func(id int) (roles.Agent, error) {
		fa := &agent.FakeAgent{Turns: []agent.TurnSummary{
			{ToolCalls: []agent.ToolCallRecord{{Name: "lab_exec"}}, EscalationReason: "candidate"},
		}}
		fa.OnDrain = func(int) {
			f.candidates.Add(findings.AddInput{Title: "idor on orders", Endpoint: "GET /a", WorkerID: id})
		}
		f.workers = append(f.workers, fa)
		return fa, nil
	}

	_, err := f.ctrl.Run(t.Context())
	require.NoError(t, err)

	// Nothing is queried back from the chronicle: the worker's
	// investigative memory lives in its own context.
	fa := f.workers[0]
	require.NotEmpty(t, fa.QueriedInputs)
	for _, q := range fa.QueriedInputs {
		assert.NotContains(t, q, "## Your last iteration")
	}

	// The host-side chronicle records the iteration's outcome block.
	raw, err := os.ReadFile(filepath.Join(f.run.Dir(), "chronicles", "worker-1.md"))
	require.NoError(t, err)
	body := string(raw)
	assert.Contains(t, body, "## Iteration 1")
	assert.Contains(t, body, "escalation: candidate")
	assert.Contains(t, body, "tool calls: 1")
	assert.Contains(t, body, "- c001 idor on orders")
}

func TestDirectionSeesWorkerActivity(t *testing.T) {
	t.Parallel()

	f := newFixture(t, Budgets{MaxWorkers: 1, MaxIterations: 1})
	f.ctrl.deps.NewWorker = func(id int) (roles.Agent, error) {
		fa := &agent.FakeAgent{Turns: []agent.TurnSummary{{
			ToolCalls:        []agent.ToolCallRecord{{Name: "lab_exec"}, {Name: "lab_read_source"}},
			FlowIDs:          []string{"flow-9"},
			EscalationReason: "candidate",
		}}}
		// The candidate is filed mid-drain, so the outcome derives as
		// candidate rather than from the escalation token.
		fa.OnDrain = func(int) {
			f.candidates.Add(findings.AddInput{WorkerID: id, Title: "idor", Endpoint: "GET /a"})
		}
		return fa, nil
	}
	f.ctrl.deps.NewVerifier = nil
	var directors []*agent.FakeAgent
	f.ctrl.deps.NewDirector = func(kind string) (roles.Agent, error) {
		fa := &agent.FakeAgent{Turns: []agent.TurnSummary{{}}}
		fa.OnDrain = func(int) {
			if f.ctrl.deps.Lab.Director != nil {
				f.ctrl.deps.Lab.Director.SetDirectionDone("closed")
			}
		}
		directors = append(directors, fa)
		return fa, nil
	}

	_, err := f.ctrl.Run(t.Context())
	require.NoError(t, err)

	// The decision director is created first and queried once: its prompt
	// carries the worker's tool names, escalation reason, and assignment.
	require.NotEmpty(t, directors)
	require.Len(t, directors[0].QueriedInputs, 1)
	out := directors[0].QueriedInputs[0]
	assert.Contains(t, out, "### Worker 1")
	assert.Contains(t, out, "lab_exec")
	assert.Contains(t, out, "lab_read_source")
	assert.Contains(t, out, "escalated: candidate")
	assert.Contains(t, out, "flows=[flow-9]")

	// The synthesis prompt carries the worker rows.
	require.Len(t, directors, 2)
	require.NotEmpty(t, directors[1].QueriedInputs)
	assert.Contains(t, directors[1].QueriedInputs[0], "## Workers after decisions")
	assert.Contains(t, directors[1].QueriedInputs[0], "outcome=candidate")
}

func TestWallClockExpiryCompletesCleanly(t *testing.T) {
	t.Parallel()

	f := newFixture(t, DefaultBudgets())
	f.ctrl.deps.NewRecon = nil
	f.ctrl.deps.NewVerifier = nil
	f.ctrl.deps.NewDirector = nil
	// The worker's drain blocks until the wall clock cancels it, the
	// way a long model call would: a clean completion, not a failure.
	f.ctrl.deps.NewWorker = func(id int) (roles.Agent, error) {
		return &ctxBoundAgent{}, nil
	}

	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
	defer cancel()
	_, err := f.ctrl.Run(ctx)
	require.NoError(t, err)
	assert.Contains(t, f.events[len(f.events)-1], "wall clock reached")
}

// ctxBoundAgent blocks every drain until its context ends, then
// reports the context error like a cancelled model call.
type ctxBoundAgent struct{ agent.FakeAgent }

func (a *ctxBoundAgent) Drain(ctx context.Context) (agent.TurnSummary, error) {
	<-ctx.Done()
	return agent.TurnSummary{}, ctx.Err()
}

func (a *ctxBoundAgent) DrainBounded(ctx context.Context, _ int) (agent.TurnSummary, error) {
	return a.Drain(ctx)
}

func TestSpawnFailureWithZeroWorkersErrors(t *testing.T) {
	t.Parallel()

	f := newFixture(t, Budgets{MaxWorkers: 1, MaxIterations: 1})
	f.ctrl.deps.NewWorker = func(id int) (roles.Agent, error) {
		return nil, errors.New("no agent")
	}
	f.ctrl.deps.NewVerifier = nil
	f.ctrl.deps.NewDirector = nil

	err := f.ctrl.runIterations(t.Context())
	require.Error(t, err)
	assert.Contains(t, err.Error(), "no worker could be spawned")
}

func TestDirectionSummaryNarrated(t *testing.T) {
	t.Parallel()

	f := newFixture(t, Budgets{MaxWorkers: 1, MaxIterations: 1})
	f.ctrl.deps.NewWorker = func(id int) (roles.Agent, error) {
		return &agent.FakeAgent{Turns: []agent.TurnSummary{{ToolCalls: []agent.ToolCallRecord{{Name: "lab_exec"}}}}}, nil
	}
	f.ctrl.deps.NewVerifier = nil
	f.ctrl.deps.NewDirector = func(kind string) (roles.Agent, error) {
		fa := &agent.FakeAgent{Turns: []agent.TurnSummary{{}}}
		fa.OnDrain = func(int) {
			if f.ctrl.deps.Lab.Director != nil {
				f.ctrl.deps.Lab.Director.SetDirectionDone("workers pivot to authz")
			}
		}
		return fa, nil
	}

	_, err := f.ctrl.Run(t.Context())
	require.NoError(t, err)
	var narrated bool
	for _, e := range f.events {
		if e == "direction: workers pivot to authz" {
			narrated = true
		}
	}
	assert.True(t, narrated, "the direction_done summary reaches the operator")
}

func TestPrematureDoneGuardIgnoresHardening(t *testing.T) {
	t.Parallel()

	w, err := findings.NewFindingWriter(t.TempDir())
	require.NoError(t, err)
	_, _, err = w.WriteHardening(findings.FindingFiled{
		Title: "note", Endpoint: "GET /a", HardeningReason: "weakened",
	})
	require.NoError(t, err)

	g := &PrematureDoneGuard{MinIterations: 5}
	require.Error(t, g.AllowEndRun(1, w.RunCount()), "a hardening note must not satisfy the guard")
}

func TestApplyPlanSpawnsUnknownWorker(t *testing.T) {
	t.Parallel()

	f := newFixture(t, DefaultBudgets())
	var spawned []int
	f.ctrl.deps.NewWorker = func(id int) (roles.Agent, error) {
		spawned = append(spawned, id)
		return &agent.FakeAgent{}, nil
	}
	f.ctrl.workers = &workerSet{}
	w1 := &workerState{ID: 1, Agent: &agent.FakeAgent{}, Alive: true, Vantage: "client", AutonomousBudget: 1}
	f.ctrl.workers.Add(w1)

	log := &captureLogger{}
	f.ctrl.deps.Log = log
	f.ctrl.iteration = 1
	f.ctrl.applyPlan(f.ctrl.workers, []labtools.PlanEntry{
		{WorkerID: 3, Assignment: "probe the admin panel", Vantage: "client"},
	})

	require.Contains(t, spawned, 3, "the plan spawned the unknown worker")
	w3 := f.ctrl.workers.Get(3)
	require.NotNil(t, w3)
	assert.Equal(t, "probe the admin panel", w3.Assignment)
	require.NotEmpty(t, w3.Agent.(*agent.FakeAgent).QueriedInputs)
	assert.Contains(t, w3.Agent.(*agent.FakeAgent).QueriedInputs[0], "probe the admin panel")
	// Regression: the plan applies during the direction phase, and the
	// spawned set must still be the worker's autonomous one, lab_exec included
	hasExec := slices.ContainsFunc(w3.Agent.(*agent.FakeAgent).Tools, func(d agent.ToolDef) bool { return d.Name == roles.ToolLabExec })
	assert.True(t, hasExec, "spawned worker carries lab_exec")
	assert.NotContains(t, log.lines, "plan spawn failed")
}

func TestApplyPlanRebindsVantage(t *testing.T) {
	t.Parallel()

	f := newFixture(t, DefaultBudgets())
	// A second vantage to move to, with its container in the compose model
	f.ctrl.deps.Def.Vantages["server"] = f.ctrl.deps.Def.Vantages["client"]
	f.ctrl.deps.Lab.Def = f.ctrl.deps.Def
	f.fake.ComposeModel.Containers["seclab-vantage-server"] = true
	f.ctrl.workers = &workerSet{}
	w1 := &workerState{ID: 1, Agent: &agent.FakeAgent{}, Alive: true, Vantage: "client", AutonomousBudget: 1}
	f.ctrl.workers.Add(w1)
	log := &captureLogger{}
	f.ctrl.deps.Log = log

	f.ctrl.iteration = 1
	f.ctrl.applyPlan(f.ctrl.workers, []labtools.PlanEntry{
		{WorkerID: 1, Assignment: "move to the server side", Vantage: "server"},
	})

	assert.Equal(t, "server", w1.Vantage, "the vantage moved once the rebind succeeded")
	assert.NotContains(t, log.lines, "rebind failed")
	hasExec := slices.ContainsFunc(w1.Agent.(*agent.FakeAgent).Tools, func(d agent.ToolDef) bool { return d.Name == roles.ToolLabExec })
	assert.True(t, hasExec, "rebound worker still carries lab_exec")
}

func TestControllerOperatorBudgetExhausted(t *testing.T) {
	t.Parallel()

	f := newFixture(t, Budgets{MaxWorkers: 1, MaxIterations: 1, MaxMutations: 1})
	f.operator.BringUp = recRecreate{}
	for _, kind := range []operator.Op{operator.OpRestartService, operator.OpRestartService} {
		_, err := f.operator.Queue.Enqueue(operator.Request{
			Kind: kind, Args: json.RawMessage(`{"service":"app"}`),
			Reason: "test", Requester: "worker", Tier: operator.TierWeakening,
		})
		require.NoError(t, err)
	}

	f.ctrl.deps.NewWorker = func(id int) (roles.Agent, error) {
		return &agent.FakeAgent{Turns: []agent.TurnSummary{{}}}, nil
	}
	f.ctrl.deps.NewVerifier = nil
	f.ctrl.deps.NewDirector = nil

	_, err := f.ctrl.Run(t.Context())
	require.NoError(t, err)

	var applied, rejected int
	for _, e := range f.events {
		if !strings.HasPrefix(e, "operator: ") {
			continue
		}
		applied += strings.Count(e, ": ok (")
		rejected += strings.Count(e, "rejected: mutation budget exhausted")
	}
	assert.Equal(t, 1, applied, "only the first op fit the budget")
	assert.Equal(t, 1, rejected, "the second op was rejected and narrated")
}

func TestControllerQueuedRecreateCounts(t *testing.T) {
	t.Parallel()

	f := newFixture(t, Budgets{MaxWorkers: 1, MaxIterations: 1})
	f.operator.BringUp = recRecreate{}
	_, err := f.operator.Queue.Enqueue(operator.Request{
		Kind: operator.OpRecreate, Args: json.RawMessage(`{}`), Reason: "test", Tier: operator.TierWeakening,
	})
	require.NoError(t, err)

	f.ctrl.deps.NewWorker = func(id int) (roles.Agent, error) {
		return &agent.FakeAgent{Turns: []agent.TurnSummary{{}}}, nil
	}
	f.ctrl.deps.NewVerifier = nil
	f.ctrl.deps.NewDirector = nil

	_, err = f.ctrl.Run(t.Context())
	require.NoError(t, err)
	assert.Equal(t, 1, f.ctrl.Recreates(), "a queued recreate counts toward lab_state's total")
}

func TestStaleVerificationStateCleared(t *testing.T) {
	t.Parallel()

	f := newFixture(t, Budgets{MaxWorkers: 1, MaxIterations: 2})
	f.candidates.Add(findings.AddInput{WorkerID: 1, Title: "c", Endpoint: "GET /a"})
	f.ctrl.deps.NewWorker = func(id int) (roles.Agent, error) {
		return &agent.FakeAgent{Turns: []agent.TurnSummary{{ToolCalls: []agent.ToolCallRecord{{Name: "lab_exec"}}}}}, nil
	}
	var pass int
	f.ctrl.deps.NewVerifier = func() (roles.Agent, error) {
		pass++
		first := pass == 1
		fa := &agent.FakeAgent{Turns: []agent.TurnSummary{{}}}
		fa.OnDrain = func(int) {
			if q := f.ctrl.deps.Lab.Verifier; q != nil {
				if first {
					q.AddFinding(findings.FindingFiled{Title: "stale hint", Severity: "high",
						Endpoint: "GET /a", SupersedesCandidateIDs: []string{"c001"}})
				}
				q.SetVerificationDone("filed one")
			}
		}
		return fa, nil
	}
	var synthesis []string
	f.ctrl.deps.NewDirector = func(kind string) (roles.Agent, error) {
		fa := &agent.FakeAgent{Turns: []agent.TurnSummary{{}}}
		if kind == "synthesis" {
			fa.OnDrain = func(int) {
				synthesis = append(synthesis, fa.QueriedInputs...)
				if q := f.ctrl.deps.Lab.Director; q != nil {
					q.SetDirectionDone("closed")
				}
			}
		}
		return fa, nil
	}

	_, err := f.ctrl.Run(t.Context())
	require.NoError(t, err)
	require.Len(t, synthesis, 2)
	assert.Contains(t, synthesis[0], "filed one", "iteration 1 carries its own summary")
	assert.NotContains(t, synthesis[1], "filed one", "stale verification state must not leak into the director")
	assert.Contains(t, synthesis[1], "No pending candidates this iteration.")
}

func TestReconSectoolFailureStops(t *testing.T) {
	t.Parallel()

	f := newFixture(t, Budgets{MaxWorkers: 1, MaxIterations: 1})
	f.ctrl.deps.Sectool = func(context.Context) ([]agent.ToolDef, []agent.ToolDef, error) {
		return nil, nil, errors.New("handshake: 404")
	}
	f.ctrl.deps.NewRecon = func() (roles.Agent, error) {
		return &agent.FakeAgent{Turns: []agent.TurnSummary{{}}}, nil
	}

	_, err := f.ctrl.Run(t.Context())
	require.Error(t, err)
	assert.Contains(t, err.Error(), "sectool MCP unreachable")
	assert.Contains(t, err.Error(), "handshake: 404")
}

func TestWorkersSectoolFailureStops(t *testing.T) {
	t.Parallel()

	f := newFixture(t, Budgets{MaxWorkers: 1, MaxIterations: 1})
	f.ctrl.deps.Sectool = func(context.Context) ([]agent.ToolDef, []agent.ToolDef, error) {
		return nil, nil, errors.New("handshake: 404")
	}

	_, err := f.ctrl.Run(t.Context())
	require.Error(t, err)
	assert.Contains(t, err.Error(), "sectool MCP unreachable")
	assert.Empty(t, f.workers, "no worker spawns against a dead sectool surface")
}

func TestDrainOperatorSectoolFailureStops(t *testing.T) {
	t.Parallel()

	f := newFixture(t, DefaultBudgets())
	f.ctrl.workers = &workerSet{}
	f.operator.BringUp = recRecreate{}
	_, err := f.operator.Queue.Enqueue(operator.Request{
		Kind: operator.OpRecreate, Args: json.RawMessage(`{}`), Reason: "test", Tier: operator.TierWeakening,
	})
	require.NoError(t, err)
	f.ctrl.deps.Sectool = func(context.Context) ([]agent.ToolDef, []agent.ToolDef, error) {
		return nil, nil, errors.New("handshake: 404")
	}

	err = f.ctrl.drainOperator(t.Context())
	require.Error(t, err)
	assert.Contains(t, err.Error(), "sectool MCP unreachable after recreate")
	assert.Contains(t, strings.Join(f.events, "\n"), "operator:", "the op results are narrated before the failure surfaces")
}

func TestVerifyRestorerSectoolFailureSurfaces(t *testing.T) {
	t.Parallel()

	f := newFixture(t, Budgets{MaxWorkers: 1, MaxIterations: 1})
	f.operator.Baseline = func() (operator.BaselineSnapshot, error) {
		return operator.BaselineSnapshot{Variant: "abc123"}, nil
	}
	f.operator.BringUp = recRecreate{}
	f.ctrl.deps.Sectool = func(context.Context) ([]agent.ToolDef, []agent.ToolDef, error) {
		return nil, nil, errors.New("handshake: 404")
	}

	_, err := f.ctrl.verifyRestorer().Restore(t.Context())
	require.Error(t, err)
	assert.Contains(t, err.Error(), "sectool MCP unreachable after restore")
}
