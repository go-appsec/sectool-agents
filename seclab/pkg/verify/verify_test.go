package verify

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/go-appsec/sectool-agents/secagent/agent"
	"github.com/go-appsec/sectool-agents/secagent/findings"
	"github.com/go-appsec/sectool-agents/seclab/pkg/operator"
	"github.com/go-appsec/sectool-agents/seclab/pkg/runstate"
)

// fakeVerifier is a scripted verifier agent whose tool calls are driven by
// the test through the queue.
type fakeVerifier struct {
	agent.FakeAgent
	queries []string
}

func (f *fakeVerifier) Query(content string) {
	f.queries = append(f.queries, content)
}

// restoreTracker counts Restores.
type restoreTracker struct {
	restores int
	err      error
}

func (r *restoreTracker) Restore(ctx context.Context) (operator.RestoreResult, error) {
	if r.err != nil {
		return operator.RestoreResult{}, r.err
	}
	r.restores++
	return operator.RestoreResult{Variant: "base"}, nil
}

func TestRunSkipsWithoutPending(t *testing.T) {
	t.Parallel()

	in := Input{
		Verifier:   &fakeVerifier{},
		Queue:      &DecisionQueue{},
		Candidates: findings.NewCandidatePool(),
		Writer:     newWriter(t),
	}
	out := Run(t.Context(), in)
	assert.Contains(t, out, "No pending candidates")
}

func TestRunFilesAndResolvesCandidate(t *testing.T) {
	t.Parallel()

	h := newFixture(t)
	h.candidates.Add(findings.AddInput{WorkerID: 1, Title: "Unrelated noise", Endpoint: "GET /other", Meta: findings.CandidateMeta{Variant: "base"}})
	h.verifier.turns = []func(){
		func() {
			h.queue.AddFinding(findings.FindingFiled{Title: "Broken access control on orders", Severity: "high",
				Endpoint: "GET /orders/1", VerificationNotes: "reproduced"})
		},
		func() { h.queue.SetVerificationDone("all resolved") },
	}

	out := Run(t.Context(), h.input(RestoreNever))
	assert.Equal(t, "all resolved", out)
	// The queue is drained per substep: the finding landed as a file.
	paths := h.writer.RunPaths()
	require.Len(t, paths, 1)

	c := h.candidates.ByID("c001")
	require.NotNil(t, c)
	assert.Equal(t, findings.CandidateStatusPending, c.Status, "no link between finding and candidate")
	assert.Equal(t, 0, h.restores.restores)
}

func TestRunDismisses(t *testing.T) {
	t.Parallel()

	h := newFixture(t)
	h.candidates.Add(findings.AddInput{WorkerID: 1, Title: "noise", Endpoint: "GET /x"})
	h.verifier.turns = []func(){
		func() { h.queue.AddDismissal("c001", "no security impact", "") },
		func() { h.queue.SetVerificationDone("dismissed") },
	}
	Run(t.Context(), h.input(RestoreNever))
	c := h.candidates.ByID("c001")
	require.NotNil(t, c)
	assert.Equal(t, findings.CandidateStatusDismissed, c.Status)
}

func TestRunHardeningNote(t *testing.T) {
	t.Parallel()

	h := newFixture(t)
	h.candidates.Add(findings.AddInput{WorkerID: 1, Title: "debug flag", Endpoint: "GET /e"})
	h.verifier.turns = []func(){
		func() {
			h.queue.AddFinding(findings.FindingFiled{
				Title: "debug flag", Severity: "informational", Endpoint: "GET /e",
				HardeningReason: "APP_DEBUG=true is intentional",
			})
		},
		func() { h.queue.SetVerificationDone("hardening") },
	}
	Run(t.Context(), h.input(RestoreNever))

	paths := h.writer.RunPaths()
	require.Len(t, paths, 1)
	assert.Contains(t, paths[0], "hardening-01-")
}

func TestRunRestoreOnVariantMismatch(t *testing.T) {
	t.Parallel()

	h := newFixture(t)
	h.candidates.Add(findings.AddInput{WorkerID: 1, Title: "idor", Endpoint: "GET /a",
		Meta: findings.CandidateMeta{Variant: "mutated"}})
	h.verifier.turns = []func(){
		func() { h.queue.SetVerificationDone("clean repro") },
	}
	out := Run(t.Context(), h.input(RestoreAuto))
	assert.Equal(t, "clean repro", out)
	assert.Equal(t, 1, h.restores.restores)
}

func TestRunRestoreOnVerifierRequest(t *testing.T) {
	t.Parallel()

	h := newFixture(t)
	h.candidates.Add(findings.AddInput{WorkerID: 1, Title: "idor", Endpoint: "GET /a",
		Meta: findings.CandidateMeta{Variant: "base"}})
	h.verifier.turns = []func(){
		func() { _ = h.queue.SetCleanReproduce("c001") },
		func() { h.queue.SetVerificationDone("clean") },
	}
	Run(t.Context(), h.input(RestoreAuto))
	assert.Equal(t, 1, h.restores.restores)
}

func TestRunNeverPolicySkipsRestore(t *testing.T) {
	t.Parallel()

	h := newFixture(t)
	h.candidates.Add(findings.AddInput{WorkerID: 1, Title: "idor", Endpoint: "GET /a",
		Meta: findings.CandidateMeta{Variant: "mutated"}})
	h.verifier.turns = []func(){
		func() { h.queue.SetVerificationDone("done") },
	}
	Run(t.Context(), h.input(RestoreNever))
	assert.Equal(t, 0, h.restores.restores)
}

func TestRunRestoreFailureContinues(t *testing.T) {
	t.Parallel()

	h := newFixture(t)
	h.restores.err = errors.New("replay failed")
	h.candidates.Add(findings.AddInput{WorkerID: 1, Title: "idor", Endpoint: "GET /a",
		Meta: findings.CandidateMeta{Variant: "mutated"}})
	h.verifier.turns = []func(){
		func() { h.queue.SetVerificationDone("done anyway") },
	}
	out := Run(t.Context(), h.input(RestoreAuto))
	assert.Equal(t, "done anyway", out)
}

func TestRunDrainErrorStopsButApplies(t *testing.T) {
	t.Parallel()

	h := newFixture(t)
	h.candidates.Add(findings.AddInput{WorkerID: 1, Title: "idor", Endpoint: "GET /a"})
	h.verifier.turns = []func(){
		func() { h.queue.AddFinding(findings.FindingFiled{Title: "idor", Severity: "high", Endpoint: "GET /a"}) },
	}
	h.verifier.errors = []error{nil, errors.New("boom")}
	Run(t.Context(), h.input(RestoreNever))
	assert.Len(t, h.writer.RunPaths(), 1, "findings recorded before the failure still write")
}

// fixture bundles the driver's collaborators.
type fixture struct {
	verifier   *scriptedVerifier
	queue      *DecisionQueue
	candidates *findings.CandidatePool
	writer     *findings.FindingWriter
	restores   *restoreTracker
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	f := &fixture{
		verifier:   &scriptedVerifier{},
		queue:      &DecisionQueue{},
		candidates: findings.NewCandidatePool(),
		writer:     newWriter(t),
		restores:   &restoreTracker{},
	}
	return f
}

func (f *fixture) input(policy RestorePolicy) Input {
	return Input{
		Verifier:       f.verifier,
		Queue:          f.queue,
		Candidates:     f.candidates,
		Writer:         f.writer,
		Restorer:       f.restores,
		Policy:         policy,
		CurrentVariant: func() string { return "base" },
		ContinuePrompt: func(pending []findings.FindingCandidate, filed, dismissed, substep, max int) string {
			return "continue"
		},
	}
}

// scriptedVerifier runs scripted closures as drain turns.
type scriptedVerifier struct {
	agent.FakeAgent
	turns  []func()
	errors []error
}

func (s *scriptedVerifier) Query(content string) {}

func (s *scriptedVerifier) Drain(ctx context.Context) (agent.TurnSummary, error) {
	if len(s.turns) == 0 {
		return agent.TurnSummary{}, errors.New("no scripted turns")
	}
	fn := s.turns[0]
	s.turns = s.turns[1:]
	fn()
	var err error
	if len(s.errors) > 0 {
		err = s.errors[0]
		s.errors = s.errors[1:]
	}
	return agent.TurnSummary{ToolCalls: []agent.ToolCallRecord{{Name: "file_finding"}}}, err
}

func (s *scriptedVerifier) Close() error { return nil }

func newWriter(t *testing.T) *findings.FindingWriter {
	t.Helper()
	w, err := findings.NewFindingWriter(t.TempDir())
	require.NoError(t, err)
	return w
}

func TestRestoreOncePerPass(t *testing.T) {
	t.Parallel()

	f := newFixture(t)
	// Three pending candidates across two variants: the first substep
	// files a finding and verification ends.
	for i := 0; i < 3; i++ {
		variant := "base"
		if i == 2 {
			variant = "variant-b"
		}
		f.candidates.Add(findings.AddInput{WorkerID: 1, Title: "c", Endpoint: "GET /x", Meta: findings.CandidateMeta{Variant: variant}})
	}
	f.verifier.turns = []func(){
		func() {
			f.queue.AddFinding(findings.FindingFiled{Title: "x", Severity: "high", Endpoint: "GET /x"})
		},
		func() { f.queue.SetVerificationDone("done") },
	}

	out := Run(t.Context(), f.input(RestoreAuto))
	assert.Equal(t, "done", out)
	assert.Equal(t, 1, f.restores.restores, "one policy restore per pass")
}

func TestRestoreOnLedgerDivergence(t *testing.T) {
	t.Parallel()

	f := newFixture(t)
	// The candidate's variant matches current, but the lab's active
	// variant diverged from the baseline, so auto restores.
	f.candidates.Add(findings.AddInput{WorkerID: 1, Title: "c", Endpoint: "GET /x", Meta: findings.CandidateMeta{Variant: "base"}})
	f.verifier.turns = []func(){
		func() { f.queue.SetVerificationDone("done") },
	}

	in := f.input(RestoreAuto)
	in.BaselineVariant = "base"
	// Current variant reads as diverged.
	in.CurrentVariant = func() string { return "mutated" }
	Run(t.Context(), in)
	assert.Equal(t, 1, f.restores.restores, "ledger divergence triggers one restore")
}

func TestRestoreOnExecDivergence(t *testing.T) {
	t.Parallel()

	// The ledger still reads baseline, but the verifier ran a raw exec
	// since the last restore, so auto treats the lab as diverged.
	newH := func() *fixture {
		h := newFixture(t)
		h.candidates.Add(findings.AddInput{WorkerID: 1, Title: "c", Endpoint: "GET /x", Meta: findings.CandidateMeta{Variant: "base"}})
		h.verifier.turns = []func(){func() { h.queue.SetVerificationDone("done") }}
		return h
	}

	h := newH()
	in := h.input(RestoreAuto)
	in.BaselineVariant = "base"
	in.DivergentExec = func() bool { return true }
	Run(t.Context(), in)
	assert.Equal(t, 1, h.restores.restores)

	// Other policies ignore it, and an unset hook reads as none.
	h = newH()
	in = h.input(RestoreNever)
	in.DivergentExec = func() bool { return true }
	Run(t.Context(), in)
	assert.Equal(t, 0, h.restores.restores)

	h = newH()
	Run(t.Context(), h.input(RestoreAuto))
	assert.Equal(t, 0, h.restores.restores)
}

func TestFindingWrittenOnceAcrossSubsteps(t *testing.T) {
	t.Parallel()

	f := newFixture(t)
	f.candidates.Add(findings.AddInput{WorkerID: 1, Title: "c", Endpoint: "GET /x", Meta: findings.CandidateMeta{Variant: "base"}})
	// Substep 1 files the same finding twice (the model repeating
	// itself). Substep 2 closes the phase.
	f.verifier.turns = []func(){
		func() {
			f.queue.AddFinding(findings.FindingFiled{Title: "dup", Severity: "high", Endpoint: "GET /x"})
			f.queue.AddFinding(findings.FindingFiled{Title: "dup", Severity: "high", Endpoint: "GET /x"})
		},
		func() { f.queue.SetVerificationDone("done") },
	}

	Run(t.Context(), f.input(RestoreNever))
	paths := f.writer.RunPaths()
	require.Len(t, paths, 1, "the same title+endpoint writes one file")
}

func TestContinuePromptCarriesCumulativeCounts(t *testing.T) {
	t.Parallel()

	f := newFixture(t)
	for i := 0; i < 3; i++ {
		f.candidates.Add(findings.AddInput{WorkerID: 1, Title: "c", Endpoint: "GET /x", Meta: findings.CandidateMeta{Variant: "base"}})
	}
	pending := f.candidates.Pending()
	// Substep 1 files one and dismisses one; substep 2 must be told so.
	f.verifier.turns = []func(){
		func() {
			f.queue.AddFinding(findings.FindingFiled{Title: "filed", Severity: "high", Endpoint: "GET /x"})
			f.queue.AddDismissal(pending[1].CandidateID, "not reachable", "")
		},
		func() { f.queue.SetVerificationDone("done") },
	}

	in := f.input(RestoreNever)
	var filedAt, dismissedAt []int
	in.ContinuePrompt = func(_ []findings.FindingCandidate, filed, dismissed, _, _ int) string {
		filedAt = append(filedAt, filed)
		dismissedAt = append(dismissedAt, dismissed)
		return "continue"
	}

	Run(t.Context(), in)

	require.Len(t, filedAt, 1, "one continue prompt for the second substep")
	assert.Equal(t, 1, filedAt[0], "the prompt carries the cumulative filed count")
	assert.Equal(t, 1, dismissedAt[0], "the prompt carries the cumulative dismissed count")
}

func TestHardeningNoteWrittenOnceAcrossSubsteps(t *testing.T) {
	t.Parallel()

	f := newFixture(t)
	f.candidates.Add(findings.AddInput{WorkerID: 1, Title: "c", Endpoint: "GET /x", Meta: findings.CandidateMeta{Variant: "base"}})
	// Substep 1 files the hardening note twice, then substep 2 closes.
	f.verifier.turns = []func(){
		func() {
			f.queue.AddFinding(findings.FindingFiled{Title: "harden", Severity: "informational", Endpoint: "GET /x", HardeningReason: "weakening"})
			f.queue.AddFinding(findings.FindingFiled{Title: "harden", Severity: "informational", Endpoint: "GET /x", HardeningReason: "weakening"})
		},
		func() { f.queue.SetVerificationDone("done") },
	}

	Run(t.Context(), f.input(RestoreNever))
	paths := f.writer.RunPaths()
	require.Len(t, paths, 1, "one hardening note per run")
}

func TestMaxSubstepsBoundsPass(t *testing.T) {
	t.Parallel()

	f := newFixture(t)
	f.candidates.Add(findings.AddInput{WorkerID: 1, Title: "c", Endpoint: "GET /x", Meta: findings.CandidateMeta{Variant: "base"}})
	// The verifier never completes: every turn issues one tool call.
	for i := 0; i < 20; i++ {
		f.verifier.turns = append(f.verifier.turns, func() {
			f.queue.AddFinding(findings.FindingFiled{Title: "t" + strconv.Itoa(i), Severity: "low", Endpoint: "GET /p" + strconv.Itoa(i)})
		})
	}

	in := f.input(RestoreNever)
	in.MaxSubsteps = 2
	out := Run(t.Context(), in)
	assert.Contains(t, out, "2 filed")
}

func TestHarnessContextStamped(t *testing.T) {
	t.Parallel()

	h := newFixture(t)
	h.candidates.Add(findings.AddInput{
		WorkerID: 1, Title: "idor on orders", Endpoint: "GET /orders/1",
		FlowIDs: []string{"flow-9"},
		Meta: findings.CandidateMeta{
			Variant: "base", Vantage: "client",
			LedgerActive: []string{"debug-flag"},
			LedgerEntries: []findings.LedgerRef{
				{ID: "debug-flag", Tier: "weakening"},
			},
		},
	})
	h.verifier.turns = []func(){
		func() {
			// The model supplies no harness fields at all.
			h.queue.AddFinding(findings.FindingFiled{Title: "idor on orders", Severity: "high",
				Endpoint: "GET /orders/1", VerificationNotes: "reproduced"})
		},
		func() { h.queue.SetVerificationDone("done") },
	}

	// The policy restores before the first drain, so the finding is a
	// clean reproduce.
	in := h.input(RestoreAlways)
	in.NetworkMode = "isolate"
	in.Ledger = runstate.NewLedger(t.TempDir())
	Run(t.Context(), in)

	require.Equal(t, 1, h.restores.restores, "policy always restores once per pass")
	paths := h.writer.RunPaths()
	require.Len(t, paths, 1)
	raw, err := os.ReadFile(paths[0])
	require.NoError(t, err)
	body := string(raw)
	assert.Contains(t, body, "- **Vantage**: client")
	assert.Contains(t, body, "- **Network Mode**: isolate")
	assert.Contains(t, body, "debug-flag")
	assert.Contains(t, body, "- **Clean Reproduce**: yes")
	assert.Contains(t, body, "## Flow IDs\n\n- flow-9")
}

func TestHarnessContextWithoutRestore(t *testing.T) {
	t.Parallel()

	h := newFixture(t)
	h.candidates.Add(findings.AddInput{WorkerID: 1, Title: "x", Endpoint: "GET /x", Meta: findings.CandidateMeta{Variant: "base"}})
	h.verifier.turns = []func(){
		func() {
			h.queue.AddFinding(findings.FindingFiled{Title: "x", Severity: "low", Endpoint: "GET /x"})
		},
		func() { h.queue.SetVerificationDone("done") },
	}
	Run(t.Context(), h.input(RestoreNever))
	raw, err := os.ReadFile(h.writer.RunPaths()[0])
	require.NoError(t, err)
	assert.Contains(t, string(raw), "- **Clean Reproduce**: no")
}

func TestWeakeningOnlyReproDowngraded(t *testing.T) {
	t.Parallel()

	// Baseline-tier entries are the lab's own setup and must not block the downgrade.
	h := newFixture(t)
	h.candidates.Add(findings.AddInput{
		WorkerID: 1, Title: "debug disclosure", Endpoint: "GET /e",
		Meta: findings.CandidateMeta{
			Variant:      "weakened",
			Vantage:      "client",
			LedgerActive: []string{"app-config", "debug-flag"},
			LedgerEntries: []findings.LedgerRef{
				{ID: "app-config", Tier: "baseline"},
				{ID: "debug-flag", Tier: "weakening"},
			},
		},
	})
	h.verifier.turns = []func(){
		func() {
			h.queue.AddFinding(findings.FindingFiled{Title: "debug disclosure", Severity: "medium",
				Endpoint: "GET /e", VerificationNotes: "reproduced under the flag"})
		},
		func() { h.queue.SetVerificationDone("done") },
	}

	// RestoreNever leaves the lab diverged, so the downgrade fires.
	in := h.input(RestoreNever)
	in.BaselineVariant = "base"
	Run(t.Context(), in)

	for _, path := range h.writer.RunPaths() {
		assert.Contains(t, filepath.Base(path), "hardening-", "weakening-only repro files as a hardening note")
		raw, err := os.ReadFile(path)
		require.NoError(t, err)
		assert.Contains(t, string(raw), "filed on a lab diverged from baseline with weakening entries active: debug-flag")
		assert.Contains(t, string(raw), "Reproduce from baseline to file as a finding")
	}

	// A baseline-variant candidate is not downgraded.
	h2 := newFixture(t)
	h2.candidates.Add(findings.AddInput{
		WorkerID: 1, Title: "real bug", Endpoint: "GET /real",
		Meta: findings.CandidateMeta{Variant: "base", Vantage: "client"},
	})
	h2.verifier.turns = []func(){
		func() {
			h2.queue.AddFinding(findings.FindingFiled{Title: "real bug", Severity: "high",
				Endpoint: "GET /real", VerificationNotes: "reproduced"})
		},
		func() { h2.queue.SetVerificationDone("done") },
	}
	Run(t.Context(), h2.input(RestoreNever))
	for _, path := range h2.writer.RunPaths() {
		assert.Contains(t, filepath.Base(path), "finding-")
	}
}

func TestWeakeningNotDowngradedAfterCleanRestore(t *testing.T) {
	t.Parallel()

	// The candidate carries weakening metadata, but the pass restored to
	// the baseline variant and the verifier reproduced there: the
	// verifier's verdict is trusted and the finding files as a finding.
	h := newFixture(t)
	h.candidates.Add(findings.AddInput{
		WorkerID: 1, Title: "idor on orders", Endpoint: "GET /e",
		Meta: findings.CandidateMeta{
			Variant:      "weakened",
			Vantage:      "client",
			LedgerActive: []string{"debug-flag"},
			LedgerEntries: []findings.LedgerRef{
				{ID: "debug-flag", Tier: "weakening"},
			},
		},
	})
	h.verifier.turns = []func(){
		func() {
			h.queue.AddFinding(findings.FindingFiled{Title: "idor on orders", Severity: "high",
				Endpoint: "GET /e", VerificationNotes: "reproduced from baseline"})
		},
		func() { h.queue.SetVerificationDone("done") },
	}

	in := h.input(RestoreAlways)
	in.BaselineVariant = "base"
	Run(t.Context(), in)

	require.Len(t, h.writer.RunPaths(), 1)
	path := h.writer.RunPaths()[0]
	assert.Contains(t, filepath.Base(path), "finding-", "a clean reproduce files as a finding")
	raw, err := os.ReadFile(path)
	require.NoError(t, err)
	assert.Contains(t, string(raw), "- **Clean Reproduce**: yes")
}

func TestWeakeningDowngradedWhenRestoreFails(t *testing.T) {
	t.Parallel()

	// The restore policy wanted a clean reproduce but the restore failed,
	// so the lab is still diverged and the downgrade still fires.
	h := newFixture(t)
	h.restores.err = errors.New("replay failed")
	h.candidates.Add(findings.AddInput{
		WorkerID: 1, Title: "debug disclosure", Endpoint: "GET /e",
		Meta: findings.CandidateMeta{
			Variant: "weakened",
			Vantage: "client",
			LedgerEntries: []findings.LedgerRef{
				{ID: "debug-flag", Tier: "weakening"},
			},
		},
	})
	h.verifier.turns = []func(){
		func() {
			h.queue.AddFinding(findings.FindingFiled{Title: "debug disclosure", Severity: "medium",
				Endpoint: "GET /e"})
		},
		func() { h.queue.SetVerificationDone("done") },
	}

	in := h.input(RestoreAlways)
	in.BaselineVariant = "base"
	Run(t.Context(), in)

	require.Len(t, h.writer.RunPaths(), 1)
	assert.Contains(t, filepath.Base(h.writer.RunPaths()[0]), "hardening-")
}

func TestWeakeningOnlyReproNotDowngradedWithOtherTiers(t *testing.T) {
	t.Parallel()

	h := newFixture(t)
	h.candidates.Add(findings.AddInput{
		WorkerID: 1, Title: "debug disclosure", Endpoint: "GET /e",
		Meta: findings.CandidateMeta{
			Variant:      "weakened",
			Vantage:      "client",
			LedgerActive: []string{"debug-flag", "mystery"},
			LedgerEntries: []findings.LedgerRef{
				{ID: "debug-flag", Tier: "weakening"},
				{ID: "mystery", Tier: "unmodeled"},
			},
		},
	})
	h.verifier.turns = []func(){
		func() {
			h.queue.AddFinding(findings.FindingFiled{Title: "debug disclosure", Severity: "medium",
				Endpoint: "GET /e", VerificationNotes: "reproduced under the flag"})
		},
		func() { h.queue.SetVerificationDone("done") },
	}

	in := h.input(RestoreNever)
	in.BaselineVariant = "base"
	Run(t.Context(), in)

	for _, path := range h.writer.RunPaths() {
		assert.Contains(t, filepath.Base(path), "finding-", "an unmodeled tier keeps the finding real")
	}
}

func TestRunIterationPolicyRestoresOnDivergence(t *testing.T) {
	t.Parallel()

	h := newFixture(t)
	h.candidates.Add(findings.AddInput{WorkerID: 1, Title: "idor", Endpoint: "GET /a"})
	h.verifier.turns = []func(){
		func() { h.queue.SetVerificationDone("done") },
	}

	// Mutations moved the lab off the baseline variant: iteration restores.
	in := h.input(RestoreIteration)
	in.BaselineVariant = "base"
	in.CurrentVariant = func() string { return "mutated" }
	Run(t.Context(), in)
	assert.Equal(t, 1, h.restores.restores)

	// The lab sits at the baseline variant: iteration does not restore,
	// even with raw exec divergence that auto would act on.
	h2 := newFixture(t)
	h2.candidates.Add(findings.AddInput{WorkerID: 1, Title: "idor", Endpoint: "GET /a"})
	h2.verifier.turns = []func(){
		func() { h2.queue.SetVerificationDone("done") },
	}
	in2 := h2.input(RestoreIteration)
	in2.BaselineVariant = "base"
	in2.DivergentExec = func() bool { return true }
	Run(t.Context(), in2)
	assert.Equal(t, 0, h2.restores.restores)

	// Auto restores on the same divergence.
	h3 := newFixture(t)
	h3.candidates.Add(findings.AddInput{WorkerID: 1, Title: "idor", Endpoint: "GET /a"})
	h3.verifier.turns = []func(){
		func() { h3.queue.SetVerificationDone("done") },
	}
	in3 := h3.input(RestoreAuto)
	in3.BaselineVariant = "base"
	in3.DivergentExec = func() bool { return true }
	Run(t.Context(), in3)
	assert.Equal(t, 1, h3.restores.restores)
}

func TestRunNeverDeclinesCleanReproduce(t *testing.T) {
	t.Parallel()

	h := newFixture(t)
	h.candidates.Add(findings.AddInput{WorkerID: 1, Title: "idor", Endpoint: "GET /a"})
	h.verifier.turns = []func(){
		func() { _ = h.queue.SetCleanReproduce("c001") },
		func() { h.queue.SetVerificationDone("done") },
	}
	Run(t.Context(), h.input(RestoreNever))
	assert.Equal(t, 0, h.restores.restores, "never is total: verifier requests included")
}
