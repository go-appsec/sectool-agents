package labtools

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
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
	"github.com/go-appsec/sectool-agents/seclab/pkg/operator"
	"github.com/go-appsec/sectool-agents/seclab/pkg/roles"
	"github.com/go-appsec/sectool-agents/seclab/pkg/runstate"
)

// rolePhases pins the single phase each role's tools bind under.
var rolePhases = map[string]roles.Phase{
	roles.ReconRole:    roles.PhaseRecon,
	roles.WorkerRole:   roles.PhaseAutonomous,
	roles.VerifierRole: roles.PhaseVerification,
	roles.DirectorRole: roles.PhaseDirection,
}

// sedRange extracts the line window the readSource handler rendered.
// The recorded command carries shell-escaped quotes around the range.
var sedRange = regexp.MustCompile(`sed -n [^0-9]*(\d+),(\d+)p`)

// harness wires a Deps against a FakeBox with recording sinks.
type harness struct {
	Deps       *Deps
	Fake       *boxtest.FakeBox
	Queue      *operator.Queue
	Candidates *findings.CandidatePool
	findings   []findings.FindingFiled
	dismissals []string
	cleans     []string
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	fake := boxtest.NewFakeBox()
	// The stricter in-box model: compose.yaml is pushed, the sample app
	// is the one compose service, and the vantage container exists.
	fake.ComposeModel = boxtest.NewComposeModel()
	fake.ComposeModel.Services["app"] = true
	fake.ComposeModel.Containers["seclab-vantage-client"] = true
	fake.ComposeModel.RegisterFile("/lab/src/compose.yaml")
	dir := t.TempDir()
	run := runstate.NewRun(dir)
	run.NetworkMode = "isolate"
	ledger := runstate.NewLedger(dir)
	require.NoError(t, ledger.Save())
	ev, err := evidence.NewWriter(dir)
	require.NoError(t, err)
	h := &harness{
		Fake:       fake,
		Queue:      &operator.Queue{},
		Candidates: findings.NewCandidatePool(),
	}
	writer, err := findings.NewFindingWriter(filepath.Join(dir, "findings"))
	require.NoError(t, err)
	h.Deps = &Deps{
		Box:        fake,
		Run:        run,
		Ledger:     ledger,
		Evidence:   ev,
		Queue:      h.Queue,
		Candidates: h.Candidates,
		Writer:     writer,
		Project:    "proj",
	}
	return h
}

// verifierSink implements VerifierSink on the harness.
func (h *harness) AddFinding(f findings.FindingFiled)   { h.findings = append(h.findings, f) }
func (h *harness) AddDismissal(id, reason, hint string) { h.dismissals = append(h.dismissals, id) }
func (h *harness) SetCleanReproduce(id string) error    { h.cleans = append(h.cleans, id); return nil }
func (h *harness) SetVerificationDone(string)           {}

// directorSink implements DirectorSink on the harness.
func (h *harness) AddDecision(d WorkerDecision)    {}
func (h *harness) SetPlan(entries []PlanEntry)     {}
func (h *harness) SetDirectionDone(summary string) {}
func (h *harness) SetEndRun(summary string)        {}

// bind assembles the gated defs for one role and returns a dispatch helper.
func (h *harness) bind(t *testing.T, role, vantage string) func(tool string, args string) (string, bool) {
	t.Helper()
	return h.bindID(t, Activation{Role: role, Vantage: vantage})
}

func (h *harness) bindID(t *testing.T, act Activation) func(tool string, args string) (string, bool) {
	t.Helper()
	reg := roles.NewRegistry()
	names := h.toolNames(act.Role)
	phase, ok := rolePhases[act.Role]
	require.True(t, ok)
	defs, err := h.Deps.Bind(reg, act, phase, names)
	require.NoError(t, err)
	byName := map[string]def{}
	for _, d := range defs {
		byName[d.Name] = d
	}
	return func(tool string, args string) (string, bool) {
		d, ok := byName[tool]
		require.True(t, ok, "tool %s not in %s set", tool, act.Role)
		res := d.Handler(t.Context(), json.RawMessage(args))
		return res.Text, res.IsError
	}
}

type def = agent.ToolDef

func (h *harness) toolNames(role string) []string {
	return roles.ToolsForRole(role)
}

func TestExecScopeEnforcement(t *testing.T) {
	t.Parallel()

	h := newHarness(t)
	worker := h.bind(t, roles.WorkerRole, "client")

	// Worker may exec its own vantage.
	out, isErr := worker(roles.ToolLabExec, `{"scope":"vantage:client","cmd":"curl http://app:8080"}`)
	assert.False(t, isErr, out)
	assert.Contains(t, h.Fake.ExecRecords()[0], "docker exec 'seclab-vantage-client'")

	// Worker may not exec another vantage.
	out, isErr = worker(roles.ToolLabExec, `{"scope":"vantage:other","cmd":"id"}`)
	assert.True(t, isErr)
	assert.Contains(t, out, "scoped to vantage")

	// Worker may not exec the box.
	out, isErr = worker(roles.ToolLabExec, `{"scope":"box","cmd":"id"}`)
	assert.True(t, isErr)
	assert.Contains(t, out, "recon-only")
}

func TestExecVerifierUnrestricted(t *testing.T) {
	t.Parallel()

	h := newHarness(t)
	verifier := h.bind(t, roles.VerifierRole, "client")

	// The box is the boundary: a mutating command runs and is recorded.
	assert.False(t, h.Deps.DivergentExec(), "no exec yet")
	_, isErr := verifier(roles.ToolLabExec, `{"scope":"service:app","cmd":"sed -i s/a/b/ config.py"}`)
	assert.False(t, isErr)
	_, isErr = verifier(roles.ToolLabExec, `{"scope":"vantage:client","cmd":"curl -X POST http://app"}`)
	assert.False(t, isErr)
	require.Len(t, h.Fake.ExecRecords(), 2)
	assert.Contains(t, h.Fake.ExecRecords()[0], "sed -i s/a/b/ config.py")
	assert.True(t, h.Deps.DivergentExec(), "verifier exec counts as divergence")
}

func TestExecEvidenceRecorded(t *testing.T) {
	t.Parallel()

	h := newHarness(t)
	worker := h.bind(t, roles.WorkerRole, "client")
	_, _ = worker(roles.ToolLabExec, `{"scope":"vantage:client","cmd":"id"}`)

	// Every role's exec lands in evidence, divergence roles or not.
	matches, err := filepath.Glob(filepath.Join(h.Deps.Evidence.Root(), "evidence", "exec", "exec-worker-*.log"))
	require.NoError(t, err)
	require.Len(t, matches, 1)
	body, err := os.ReadFile(matches[0])
	require.NoError(t, err)
	assert.Contains(t, string(body), "role=worker scope=vantage:client exit=0 cmd=id")
}

func TestLogsAndStateAndSource(t *testing.T) {
	t.Parallel()

	h := newHarness(t)
	verifier := h.bind(t, roles.VerifierRole, "client")

	out, isErr := verifier(roles.ToolLabLogs, `{"scope":"service:app","tail":50}`)
	assert.False(t, isErr, out)
	// service: scopes read through compose logs so the -f list matches
	// the exec path.
	assert.Contains(t, h.Fake.ExecRecords()[len(h.Fake.ExecRecords())-1],
		"docker compose -f 'compose.yaml' -p 'proj' logs --tail 50 'app'")

	out, isErr = verifier(roles.ToolLabState, `{}`)
	assert.False(t, isErr, out)
	assert.Contains(t, out, "network mode: isolate")
	assert.Contains(t, out, "ledger")
	assert.Contains(t, out, "oast mode: unknown")
	assert.Contains(t, out, "recreates: unknown")
	assert.Contains(t, out, "baseline divergence: unknown")

	out, isErr = verifier(roles.ToolLabReadSource, `{"path":"/lab/src/app/main.py"}`)
	assert.False(t, isErr, out)
	last := h.Fake.ExecRecords()[len(h.Fake.ExecRecords())-1]
	assert.Contains(t, last, "test -r")
	assert.Contains(t, last, "/lab/src/app/main.py")
	assert.Contains(t, last, "sed -n")
	assert.Contains(t, last, "1,400p", "the default window is 400 lines")

	// Traversal is refused.
	_, isErr = verifier(roles.ToolLabReadSource, `{"path":"/lab/src/../../etc/passwd"}`)
	assert.True(t, isErr)

	// Outside the roots is refused.
	_, isErr = verifier(roles.ToolLabReadSource, `{"path":"/etc/passwd"}`)
	assert.True(t, isErr)

	// The prefix must be exact: /lab/srcX is not under /lab/src.
	_, isErr = verifier(roles.ToolLabReadSource, `{"path":"/lab/srcX/app.py"}`)
	assert.True(t, isErr)
}

func TestExecWorkerServiceRejected(t *testing.T) {
	t.Parallel()

	h := newHarness(t)
	worker := h.bind(t, roles.WorkerRole, "client")

	out, isErr := worker(roles.ToolLabExec, `{"scope":"service:app","cmd":"id"}`)
	assert.True(t, isErr)
	assert.Contains(t, out, "workers exec from their vantage")
	assert.Contains(t, out, "request a mutation")
	assert.Empty(t, h.Fake.ExecRecords())
}

func TestExecReconBoxScope(t *testing.T) {
	t.Parallel()

	h := newHarness(t)
	recon := h.bind(t, roles.ReconRole, "")

	out, isErr := recon(roles.ToolLabExec, `{"scope":"box","cmd":"cat /etc/passwd"}`)
	assert.False(t, isErr, out)
	_, isErr = recon(roles.ToolLabExec, `{"scope":"box","cmd":"touch /tmp/notes"}`)
	assert.False(t, isErr)
	assert.Len(t, h.Fake.ExecRecords(), 2)
	assert.True(t, h.Deps.DivergentExec(), "recon exec counts as divergence")

	h.Deps.ClearExecDivergence()
	assert.False(t, h.Deps.DivergentExec())
}

func TestExecWorkerNotDivergent(t *testing.T) {
	t.Parallel()

	h := newHarness(t)
	worker := h.bind(t, roles.WorkerRole, "client")
	_, _ = worker(roles.ToolLabExec, `{"scope":"vantage:client","cmd":"touch /tmp/x"}`)

	// A worker's vantage is its own, so its exec never counts as divergence.
	assert.False(t, h.Deps.DivergentExec())
}

func TestExecFailureCarriesOutput(t *testing.T) {
	t.Parallel()

	h := newHarness(t)
	h.Fake.ExecScripts = []boxtest.ScriptedExec{{Stdout: "no match", ExitCode: 1}}
	worker := h.bind(t, roles.WorkerRole, "client")

	out, isErr := worker(roles.ToolLabExec, `{"scope":"vantage:client","cmd":"grep pattern file"}`)
	assert.True(t, isErr)
	assert.Contains(t, out, "no match")
	assert.Contains(t, out, "exit 1")
}

func TestExecTimeoutClamped(t *testing.T) {
	t.Parallel()

	assert.Equal(t, 60*time.Second, clampExecTimeout(0))
	assert.Equal(t, 90*time.Second, clampExecTimeout(90))
	assert.Equal(t, 600*time.Second, clampExecTimeout(99999))
	assert.Equal(t, 60*time.Second, clampExecTimeout(-5), "a negative timeout falls back to the default")
}

func TestComposeExecUsesAllFiles(t *testing.T) {
	t.Parallel()

	h := newHarness(t)
	h.Deps.ComposeFiles = func() []string { return []string{"compose.yaml", "override.yaml"} }
	got := h.Deps.composeExec("app", "id")
	assert.Contains(t, got, "-f 'compose.yaml'")
	assert.Contains(t, got, "-f 'override.yaml'")
}

func TestMutationQueueing(t *testing.T) {
	t.Parallel()

	h := newHarness(t)
	worker := h.bind(t, roles.WorkerRole, "client")

	out, isErr := worker(roles.ToolRequestMutation,
		`{"op":"set_env","args":{"service":"app","env":{"APP_DEBUG":"1"}},"reason":"probe error pages","tier":"weakening"}`)
	assert.False(t, isErr, out)
	assert.Contains(t, out, "queued as m001")
	assert.Equal(t, 1, h.Queue.Len())
	assert.Equal(t, "worker", h.Queue.Pending()[0].Requester)

	// Unknown ops are refused with the vocabulary spelled out.
	out, isErr = worker(roles.ToolRequestMutation, `{"op":"nuke","reason":"x"}`)
	assert.True(t, isErr)
	assert.Contains(t, out, "request_mutation: unknown op \"nuke\"")
	assert.Contains(t, out, "set_env (service, env)", "the error lists the ops and their args")

	// Missing reason is refused.
	_, isErr = worker(roles.ToolRequestMutation, `{"op":"set_env","args":{},"reason":""}`)
	assert.True(t, isErr)

	// baseline is the labdef's tier, never a mid-run request.
	out, isErr = worker(roles.ToolRequestMutation, `{"op":"set_env","args":{"service":"app","env":{"A":"b"}},"reason":"x","tier":"baseline"}`)
	assert.True(t, isErr, out)
	assert.Contains(t, out, "baseline is reserved")

	// The director's alias reports itself.
	director := h.bind(t, roles.DirectorRole, "")
	out, isErr = director(roles.ToolQueueMutation, `{"op":"nuke","reason":"x"}`)
	assert.True(t, isErr)
	assert.Contains(t, out, "queue_mutation: unknown op")
}

func TestToolSchemasDeclared(t *testing.T) {
	t.Parallel()

	h := newHarness(t)
	for _, role := range []string{roles.ReconRole, roles.WorkerRole, roles.VerifierRole, roles.DirectorRole} {
		reg := roles.NewRegistry()
		phase, ok := rolePhases[role]
		require.True(t, ok)
		defs, err := h.Deps.Bind(reg, Activation{Role: role}, phase, h.toolNames(role))
		require.NoError(t, err)
		for _, def := range defs {
			assert.NotNil(t, def.Schema, "%s/%s has no schema", role, def.Name)
			assert.Equal(t, "object", def.Schema["type"], def.Name)
		}
	}

	// The mutation tool's schema names the op and reason as required.
	reg := roles.NewRegistry()
	defs, err := h.Deps.Bind(reg, Activation{Role: roles.WorkerRole}, roles.PhaseAutonomous, []string{roles.ToolRequestMutation})
	require.NoError(t, err)
	require.Len(t, defs, 1)
	assert.Contains(t, defs[0].Description, "set_env (service, env)", "the description carries the vocabulary")
	assert.Equal(t, []string{"op", "reason"}, defs[0].Schema["required"])
}

func TestCandidateStampingFromRunState(t *testing.T) {
	t.Parallel()

	h := newHarness(t)
	h.Deps.Ledger.Append(runstate.Entry{ID: "debug-flag", Tier: "weakening", Active: true})

	worker := h.bindID(t, Activation{Role: roles.WorkerRole, Vantage: "insider", WorkerID: 2})
	out, isErr := worker(roles.ToolReportCandidate, `{
		"title":"IDOR on orders",
		"severity":"high",
		"endpoint":"GET /orders/123",
		"flow_ids":["abc123"],
		"summary":"other users orders readable",
		"evidence_notes":"see flow",
		"reproduction_hint":"increment id"
	}`)
	assert.False(t, isErr, out)
	assert.Contains(t, out, "c001")

	c := h.Candidates.ByID("c001")
	require.NotNil(t, c)
	assert.Equal(t, 2, c.WorkerID)
	assert.Equal(t, "insider", c.Meta.Vantage)
	assert.Equal(t, []string{"debug-flag"}, c.Meta.LedgerActive)
	assert.NotEmpty(t, c.Meta.Variant)
}

func TestVerifierSinks(t *testing.T) {
	t.Parallel()

	h := newHarness(t)
	h.Deps.Verifier = h
	verifier := h.bind(t, roles.VerifierRole, "client")

	out, isErr := verifier(roles.ToolRequestCleanReproduce, `{"candidate_id":"c001"}`)
	assert.False(t, isErr, out)
	assert.Equal(t, []string{"c001"}, h.cleans)

	out, isErr = verifier(roles.ToolFileFinding, `{"title":"x","severity":"high","endpoint":"GET /a"}`)
	assert.False(t, isErr, out)
	require.Len(t, h.findings, 1)
	assert.Equal(t, "x", h.findings[0].Title)

	out, isErr = verifier(roles.ToolDismissCandidate, `{"candidate_id":"c002","reason":"no impact"}`)
	assert.False(t, isErr, out)
	assert.Equal(t, []string{"c002"}, h.dismissals)
}

func TestFileFindingCitesExec(t *testing.T) {
	t.Parallel()

	h := newHarness(t)
	h.Deps.Verifier = h
	verifier := h.bind(t, roles.VerifierRole, "client")

	// Two execs before the first filing, one between filings, none before
	// the third: each finding cites only what ran since the previous one.
	_, _ = verifier(roles.ToolLabExec, `{"scope":"vantage:client","cmd":"curl -s http://app/a"}`)
	_, _ = verifier(roles.ToolLabExec, `{"scope":"service:app","cmd":"cat config.py"}`)
	_, _ = verifier(roles.ToolFileFinding, `{"title":"first","severity":"high","endpoint":"GET /a"}`)
	_, _ = verifier(roles.ToolLabExec, `{"scope":"vantage:client","cmd":"curl -s http://app/b"}`)
	_, _ = verifier(roles.ToolFileFinding, `{"title":"second","severity":"low","endpoint":"GET /b"}`)
	_, _ = verifier(roles.ToolFileFinding, `{"title":"third","severity":"low","endpoint":"GET /c"}`)

	require.Len(t, h.findings, 3)
	require.Len(t, h.findings[0].ExecRecords, 2)
	assert.Equal(t, "curl -s http://app/a", h.findings[0].ExecRecords[0].Command)
	assert.Equal(t, "vantage:client", h.findings[0].ExecRecords[0].Scope)
	assert.Regexp(t, `^evidence/exec/exec-verifier-\d{4}\.log$`, h.findings[0].ExecRecords[0].Path)
	assert.Equal(t, "service:app", h.findings[0].ExecRecords[1].Scope)
	require.Len(t, h.findings[1].ExecRecords, 1)
	assert.Equal(t, "curl -s http://app/b", h.findings[1].ExecRecords[0].Command)
	assert.Empty(t, h.findings[2].ExecRecords)

	// The evidence file carries the record the finding cites.
	body, err := os.ReadFile(filepath.Join(h.Deps.Evidence.Root(), h.findings[0].ExecRecords[0].Path))
	require.NoError(t, err)
	assert.Contains(t, string(body), "role=verifier scope=vantage:client exit=0 cmd=curl -s http://app/a")
}

func TestDirectorSinks(t *testing.T) {
	t.Parallel()

	h := newHarness(t)
	h.Deps.Director = h
	h.Deps.EndRunGuard = func(int, int) error { return nil }
	h.Deps.Iteration = func() int { return 0 }
	h.Deps.FindingsCount = func() int { return 0 }
	director := h.bind(t, roles.DirectorRole, "")

	out, isErr := director(roles.ToolPlanWorkers,
		`{"plans":[{"worker_id":2,"assignment":"probe /api","vantage":"client"}]}`)
	assert.False(t, isErr, out)

	out, isErr = director(roles.ToolDirectionDone, `{"summary":"iter done"}`)
	assert.False(t, isErr, out)

	out, isErr = director(roles.ToolEndRun, `{"summary":"exhausted"}`)
	assert.False(t, isErr, out)
}

func TestDirectorCannotExec(t *testing.T) {
	t.Parallel()

	h := newHarness(t)
	h.Deps.Director = h
	director := h.bind(t, roles.DirectorRole, "")
	_ = director
	// The director's tool set has no exec tool, enforced by assembly.
	assert.NotContains(t, h.toolNames(roles.DirectorRole), roles.ToolLabExec)
}

func TestEndRunGuardAtTool(t *testing.T) {
	t.Parallel()

	h := newHarness(t)
	h.Deps.Director = h
	h.Deps.EndRunGuard = func(iteration, findings int) error {
		if iteration < 5 && findings == 0 {
			return errors.New("end_run refused: iteration 1 of minimum 5 with no findings filed")
		}
		return nil
	}
	h.Deps.Iteration = func() int { return 1 }
	h.Deps.FindingsCount = func() int { return 0 }
	director := h.bind(t, roles.DirectorRole, "")

	out, isErr := director(roles.ToolEndRun, `{"summary":"done"}`)
	assert.True(t, isErr)
	assert.Contains(t, out, "end_run refused")
}

func TestRequesterAttribution(t *testing.T) {
	t.Parallel()

	h := newHarness(t)
	worker := h.bindID(t, Activation{Role: roles.WorkerRole, Vantage: "client", WorkerID: 3})

	_, isErr := worker(roles.ToolRequestMutation,
		`{"op":"set_env","args":{"service":"app","env":{"A":"1"}},"reason":"probe"}`)
	assert.False(t, isErr)
	assert.Equal(t, "worker:3", h.Queue.Pending()[0].Requester)

	assert.Equal(t, "director", requesterAttribution(activation{role: roles.DirectorRole}))
	assert.Equal(t, "recon", requesterAttribution(activation{role: roles.ReconRole}))
}

func TestToolNamesMatchGateTable(t *testing.T) {
	t.Parallel()

	for _, role := range []string{roles.ReconRole, roles.WorkerRole, roles.VerifierRole, roles.DirectorRole} {
		names := roles.ToolsForRole(role)
		assert.NotEmpty(t, names, role)
		for _, name := range names {
			// Every listed tool must be callable somewhere in the role's
			// phase set, and the assembly check at Bind is the same gate.
			assert.NotContains(t, name, "*", role)
		}
		// No duplicates.
		seen := map[string]bool{}
		for _, name := range names {
			assert.False(t, seen[name], "%s duplicates %s", role, name)
			seen[name] = true
		}
	}
}

func TestOutputCapAtOneMiB(t *testing.T) {
	t.Parallel()

	h := newHarness(t)
	h.Fake.ExecScripts = []boxtest.ScriptedExec{{Stdout: stringsRepeat("x", OutputCap+10)}}
	worker := h.bind(t, roles.WorkerRole, "client")
	out, isErr := worker(roles.ToolLabExec, `{"scope":"vantage:client","cmd":"cat big"}`)
	assert.False(t, isErr)
	assert.Len(t, out, OutputCap+len("\n... (output truncated at 1 MiB)"))
}

func stringsRepeat(s string, n int) string {
	out := make([]byte, 0, n)
	for len(out) < n {
		out = append(out, s...)
	}
	return string(out[:n])
}

func TestBindRejectsWrongPhase(t *testing.T) {
	t.Parallel()

	h := newHarness(t)
	names := h.toolNames(roles.WorkerRole)

	reg := roles.NewRegistry()
	_, err := h.Deps.Bind(reg, Activation{Role: roles.WorkerRole}, roles.PhaseDirection, names)
	require.Error(t, err)
	assert.Contains(t, err.Error(), roles.PhaseDirection.String())

	// The role's own phase assembles cleanly.
	reg2 := roles.NewRegistry()
	_, err = h.Deps.Bind(reg2, Activation{Role: roles.WorkerRole}, roles.PhaseAutonomous, names)
	require.NoError(t, err)
}

func TestResolveScopeServicePatternRejectsJunk(t *testing.T) {
	t.Parallel()

	h := newHarness(t)
	d := h.Deps
	_, _, err := d.resolveScope(activation{role: roles.VerifierRole}, "service:app; rm -rf /")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "not a compose service name")

	// A well-formed service name still resolves.
	svc, boxShell, err := d.resolveScope(activation{role: roles.VerifierRole}, "service:web-app.1")
	require.NoError(t, err)
	assert.Equal(t, "web-app.1", svc)
	assert.False(t, boxShell)
}

// stubCandidateReviewer returns a fixed verdict.
type stubCandidateReviewer struct {
	verdict findings.CandidateDedupVerdict
	err     error
}

func (s *stubCandidateReviewer) ClassifyCandidate(ctx context.Context, incoming findings.AddInput,
	digests []findings.FindingDigest) (findings.CandidateDedupVerdict, error) {
	return s.verdict, s.err
}

// stubMerger records Submit calls.
type stubMerger struct {
	files   []string
	candies []findings.AddInput
}

func (s *stubMerger) Submit(matchedFilename string, incoming findings.AddInput) {
	s.files = append(s.files, matchedFilename)
	s.candies = append(s.candies, incoming)
}

func candidateArgs() string {
	return `{
		"title":"IDOR on orders",
		"severity":"high",
		"endpoint":"GET /orders/123",
		"flow_ids":["abc123"],
		"summary":"other users orders readable"
	}`
}

func TestReportCandidateDedupDuplicate(t *testing.T) {
	t.Parallel()

	h := newHarness(t)
	_, err := h.Deps.Writer.Write(findings.FindingFiled{Title: "existing", Endpoint: "GET /a"})
	require.NoError(t, err)
	reviewer := &stubCandidateReviewer{verdict: findings.CandidateDedupVerdict{
		Action: findings.VerdictDuplicate, MatchedFilename: "finding-01-existing.md", Reason: "same bug",
	}}
	h.Deps.CandidateReviewer = reviewer
	h.Deps.Merger = &stubMerger{}

	worker := h.bindID(t, Activation{Role: roles.WorkerRole, Vantage: "insider", WorkerID: 2})
	out, isErr := worker(roles.ToolReportCandidate, candidateArgs())
	assert.False(t, isErr, out)
	assert.Contains(t, out, "finding-01-existing.md")

	c := h.Candidates.ByID("c001")
	require.NotNil(t, c, "a duplicate still joins the pool so the verifier can link it")
	assert.Equal(t, "finding-01-existing.md", c.Meta.DuplicateOf)
}

func TestReportCandidateDedupMerge(t *testing.T) {
	t.Parallel()

	h := newHarness(t)
	_, err := h.Deps.Writer.Write(findings.FindingFiled{Title: "existing", Endpoint: "GET /a"})
	require.NoError(t, err)
	reviewer := &stubCandidateReviewer{verdict: findings.CandidateDedupVerdict{
		Action: findings.VerdictMerge, MatchedFilename: "finding-01-existing.md", Reason: "fold in",
	}}
	merger := &stubMerger{}
	h.Deps.CandidateReviewer = reviewer
	h.Deps.Merger = merger

	worker := h.bindID(t, Activation{Role: roles.WorkerRole, Vantage: "insider", WorkerID: 2})
	out, isErr := worker(roles.ToolReportCandidate, candidateArgs())
	assert.False(t, isErr, out)
	assert.Contains(t, out, "queued for merge into finding-01-existing.md")

	require.Len(t, merger.files, 1)
	assert.Equal(t, "finding-01-existing.md", merger.files[0])
	assert.Nil(t, h.Candidates.ByID("c001"), "a merged candidate never joins the pool")
}

func TestReportCandidateRequiresFlowIDs(t *testing.T) {
	t.Parallel()

	h := newHarness(t)
	worker := h.bindID(t, Activation{Role: roles.WorkerRole, Vantage: "insider", WorkerID: 2})
	_, isErr := worker(roles.ToolReportCandidate, `{"title":"t","summary":"s"}`)
	assert.True(t, isErr)
	assert.Empty(t, h.Candidates.Pending())
}

func TestReadSourceLines(t *testing.T) {
	t.Parallel()

	lines := make([]string, 0, 10)
	for i := 1; i <= 10; i++ {
		lines = append(lines, fmt.Sprintf("line-%d", i))
	}
	h := newHarness(t)
	// Serve the canned file by slicing to the sed range the handler built.
	h.Fake.ScriptFunc = func(cmd string) (boxtest.ScriptedExec, bool) {
		m := sedRange.FindStringSubmatch(cmd)
		if m == nil {
			return boxtest.ScriptedExec{}, false
		}
		if strings.Contains(cmd, "missing.py") {
			return boxtest.ScriptedExec{Stderr: "no such file", ExitCode: 1}, true
		}
		start, err1 := strconv.Atoi(m[1])
		end, err2 := strconv.Atoi(m[2])
		require.NoError(t, err1)
		require.NoError(t, err2)
		var out []string
		for i := start; i <= end && i <= len(lines); i++ {
			if i >= 1 {
				out = append(out, lines[i-1])
			}
		}
		return boxtest.ScriptedExec{Stdout: strings.Join(out, "\n") + "\n"}, true
	}
	verifier := h.bind(t, roles.VerifierRole, "client")

	t.Run("offset and limit window the lines", func(t *testing.T) {
		out, isErr := verifier(roles.ToolLabReadSource, `{"path":"/lab/src/app/main.py","offset":2,"limit":3}`)
		assert.False(t, isErr, out)
		assert.Equal(t, "line-2\nline-3\nline-4\n", out)
	})

	t.Run("offset below one starts at the top", func(t *testing.T) {
		out, isErr := verifier(roles.ToolLabReadSource, `{"path":"/lab/src/app/main.py","offset":-5,"limit":2}`)
		assert.False(t, isErr, out)
		assert.Equal(t, "line-1\nline-2\n", out)
	})

	t.Run("limit clamps to the max", func(t *testing.T) {
		_, isErr := verifier(roles.ToolLabReadSource, `{"path":"/lab/src/app/main.py","limit":5000}`)
		assert.False(t, isErr)
		last := h.Fake.ExecRecords()[len(h.Fake.ExecRecords())-1]
		assert.Contains(t, last, "1,2000p")
	})

	t.Run("missing file errors", func(t *testing.T) {
		out, isErr := verifier(roles.ToolLabReadSource, `{"path":"/lab/src/app/missing.py"}`)
		assert.True(t, isErr)
		assert.Contains(t, out, "cannot read")
	})
}
