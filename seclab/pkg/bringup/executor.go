// Package bringup replays a lab definition onto a fresh box. Bring-up
// is deterministic: no step journal, no
// resume, every replay starts from step 1. The executor is the
// only path that changes the lab.
package bringup

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/go-analyze/bulk"

	"github.com/go-appsec/sectool-agents/seclab/pkg/box"
	"github.com/go-appsec/sectool-agents/seclab/pkg/evidence"
	"github.com/go-appsec/sectool-agents/seclab/pkg/labdef"
	"github.com/go-appsec/sectool-agents/seclab/pkg/logx"
	"github.com/go-appsec/sectool-agents/seclab/pkg/netpolicy"
	"github.com/go-appsec/sectool-agents/seclab/pkg/oast"
	"github.com/go-appsec/sectool-agents/seclab/pkg/runstate"
)

// Tuning defaults.
const (
	// DefaultPollInterval is the health gate poll cadence.
	DefaultPollInterval = 2 * time.Second

	// DefaultEvidenceInterval is the evidence poll cadence.
	DefaultEvidenceInterval = evidence.PollInterval

	// DefaultBuildStepTimeout bounds one build command.
	DefaultBuildStepTimeout = 15 * time.Minute

	// DefaultOASTWait bounds the interactsh registration health check.
	DefaultOASTWait = 60 * time.Second

	// DefaultPublishWait bounds the host port reachability check.
	DefaultPublishWait = 30 * time.Second

	// DefaultGateTimeout is used when the labdef did not set one, though
	// labdef defaults normally fill this in first.
	DefaultGateTimeout = labdef.DefaultGateTimeout

	// DefaultLogTailLines bounds LogTail when lines is not positive.
	DefaultLogTailLines = 200
)

// Executor performs the full bring-up from a fresh box. Not incremental.
type Executor struct {
	Box      box.BoxAPI
	Def      *labdef.Definition
	State    *runstate.Run
	Ledger   *runstate.Ledger
	Evidence *evidence.Writer
	Policy   netpolicy.Policy
	Sectool  SectoolConfig
	OAST     oast.Config

	// Publish mappings are pre-allocated at boot, one per labdef publish
	// entry: container port, guest port QEMU forwards to, host loopback port.
	Publish []runstate.PublishedMapping

	// HostRoot resolves labdef-relative host paths (source.path,
	// examples).
	HostRoot string

	// RecreateBox recreates the substrate, wired by the CLI to
	// Manager.Recreate.
	RecreateBox func(ctx context.Context) error

	// DockerSave writes a docker-loadable archive of image to dest for
	// host image seeding. The CLI wires a gzip-compressed stream, since
	// the archive crosses SFTP on every seed and recreate.
	DockerSave func(ctx context.Context, image, dest string) error

	// Log receives progress lines under the bringup tag, nil discards.
	Log logx.Logger

	// Tunables, mainly for tests.
	BuildStepTimeout time.Duration
	PollInterval     time.Duration
	EvidenceInterval time.Duration
	OASTWait         time.Duration
	// PublishWait bounds the host port reachability check, zero uses
	// DefaultPublishWait.
	PublishWait time.Duration

	// per-run state, reset by Run
	gateways     []string
	oastIP       string
	composeFiles []string
	appliedIDs   map[string]struct{}

	// captureBaseline is whether the replay in flight records
	// baseline.json on green, read by stepBaseline.
	recordBaseline bool

	// ReapplyMutations re-applies the ledger's active mutation entries
	// after a recreate, wired by the CLI to the operator executor.
	ReapplyMutations func(ctx context.Context) error

	evidenceCancel context.CancelFunc
	evidenceWG     sync.WaitGroup
}

// SetDefinition swaps the definition the next replay applies, called by
// the author's smoke loop between attempts.
func (e *Executor) SetDefinition(def *labdef.Definition) {
	e.Def = def
}

// BringUpResult is the outcome of one successful bring-up.
type BringUpResult struct {
	Variant      string
	BaselinePath string
	Published    []runstate.PublishedMapping
}

// errSkipped marks a step that had nothing to do.
var errSkipped = errors.New("skipped")

// Run performs one full bring-up from the current definition and
// captures the baseline on green. Not incremental. Every step writes its
// transcript to evidence/bringup/<step>.log and records its outcome in
// run.json.
func (e *Executor) Run(ctx context.Context) (BringUpResult, error) {
	return e.replay(ctx, true)
}

// replay runs bring-up once; captureBaseline decides whether a green
// run records baseline.json (the first run) or verifies against the
// stored one (after a recreate).
func (e *Executor) replay(ctx context.Context, recordBaseline bool) (BringUpResult, error) {
	var result BringUpResult
	if err := e.fillDefaults(); err != nil {
		return result, err
	}
	e.reset()
	e.recordBaseline = recordBaseline

	// Deferred start revives the poller even on a failed replay
	defer func() {
		if e.evidenceCancel == nil {
			e.startEvidence(ctx)
		}
	}()

	for _, s := range e.steps() {
		stepStart := time.Now()
		log := &stepLog{}
		detail, err := s.fn(ctx, log)

		rec := runstate.StepRecord{Name: s.name, Elapsed: time.Since(stepStart), Detail: detail}
		switch {
		case errors.Is(err, errSkipped):
			rec.Status = runstate.StepSkipped
		case err != nil:
			rec.Status = runstate.StepFailed
			rec.Error = err.Error()
		default:
			rec.Status = runstate.StepOK
		}
		e.State.RecordStep(rec)
		if err := e.State.Save(); err != nil {
			return result, fmt.Errorf("save run state: %w", err)
		}
		if err := e.Evidence.StepLog(s.name, log.Bytes()); err != nil {
			e.logf("evidence: %v", err)
		}
		if err != nil && !errors.Is(err, errSkipped) {
			e.logf("bring-up failed at %s: %v", s.name, err)
			return result, &StepError{Step: s.name, Err: err}
		}
		if detail != "" {
			e.logf("%s: %s", s.name, detail)
		}
	}

	// Detached context, the poller outlives bring-up and stops via StopEvidence
	result.Variant = e.State.Variant
	result.Published = e.State.Published
	result.BaselinePath = filepath.Join(e.State.Dir(), runstate.BaselineName)
	return result, nil
}

// stepSubstrate verifies docker and the in-box sectool binaries are
// live. Manager.Ensure booted the box and pushed the binaries, the
// step records docker info and the binary digests for the ledger.
func (e *Executor) stepSubstrate(ctx context.Context, log *stepLog) (string, error) {
	// The full info lands in the step transcript, the version query
	// produces the run.json detail line.
	if _, err := e.runSudo(ctx, log, "docker info"); err != nil {
		return "", fmt.Errorf("docker is not live in the box: %w", err)
	}
	version, err := e.runSudo(ctx, log, "docker info --format '{{.ServerVersion}}'")
	if err != nil {
		return "", err
	}
	interactshBin := e.OAST.Binary
	if interactshBin == "" {
		interactshBin = oast.DefaultBinary
	}
	if _, err := e.run(ctx, log, "test -x "+e.Sectool.Bin+" && test -x "+interactshBin); err != nil {
		return "", fmt.Errorf("sectool binaries are not in the box (substrate push failed?): %w", err)
	}
	digests, err := e.runSudo(ctx, log, "sha256sum "+e.Sectool.Bin+" "+interactshBin)
	if err != nil {
		return "", err
	}
	versions := parseSHA256Sum(digests.Stdout)
	if len(versions) == 0 {
		return "", errors.New("could not read in-box binary digests")
	}
	e.State.Versions = versions
	return "docker " + strings.TrimSpace(version.Stdout), nil
}

// parseSHA256Sum parses sha256sum output into name to digest.
func parseSHA256Sum(out string) map[string]string {
	versions := make(map[string]string)
	for _, line := range strings.Split(out, "\n") {
		digest, name, found := strings.Cut(strings.TrimSpace(line), " ")
		if !found || digest == "" {
			continue
		}
		name = strings.TrimPrefix(strings.TrimSpace(name), "*")
		if name == "" {
			continue
		}
		versions[path.Base(name)] = digest
	}
	return versions
}

// stepPolicyWarm applies the warm-phase ruleset. Under
// pre-run this is the cut ruleset and nothing later lifts it.
func (e *Executor) stepPolicyWarm(ctx context.Context, log *stepLog) (string, error) {
	if err := e.Policy.ApplyWarm(ctx, e.Box); err != nil {
		return "", err
	}
	return "net policy " + string(e.Policy.Mode) + " warm", nil
}

// stepPolicyCut applies the cutoff: the boundary ruleset under
// isolate, a no-op under open, a re-apply under pre-run.
func (e *Executor) stepPolicyCut(ctx context.Context, log *stepLog) (string, error) {
	if err := e.Policy.ApplyCut(ctx, e.Box); err != nil {
		return "", err
	}
	return "net policy " + string(e.Policy.Mode) + " cut", nil
}

// step is one bring-up stage.
type step struct {
	name string
	fn   func(ctx context.Context, log *stepLog) (string, error)
}

// steps is the replay order. Reset tears the previous replay down so a
// warm-box replay behaves like a fresh box. Networks are created before
// the resolver step because dnsmasq listens on the docker bridge
// gateways and the OAST container needs the tooling network, vantages
// start after the resolver so they resolve through it. Baseline-tier
// env lands before start so the first `compose up` already carries it,
// and accounts run between the two health passes. The pull step sits
// before the cut because the box image store lives on the per-run data
// disk and starts empty on every replay: non-pre-run modes pull while
// the network is warm, pre-run seeds every image from the host docker
// daemon instead.
func (e *Executor) steps() []step {
	return []step{
		{name: "substrate", fn: e.stepSubstrate},
		{name: "reset", fn: e.stepReset},
		{name: "policy-warm", fn: e.stepPolicyWarm},
		{name: "source", fn: e.stepSource},
		{name: "build", fn: e.stepBuild},
		{name: "pull-images", fn: e.stepPullImages},
		{name: "policy-cut", fn: e.stepPolicyCut},
		{name: "networks", fn: e.stepNetworks},
		{name: "resolver-oast", fn: e.stepResolverOAST},
		{name: "vantages", fn: e.stepVantages},
		{name: "baseline-env", fn: e.stepBaselineEnv},
		{name: "start", fn: e.stepStart},
		{name: "publish", fn: e.stepPublish},
		{name: "health-pre", fn: e.stepHealthPre},
		{name: "accounts", fn: e.stepAccounts},
		{name: "health", fn: e.stepHealth},
		{name: "baseline", fn: e.stepBaseline},
	}
}

// errRecreateHook marks a Recreate call with no substrate hook wired.
var errRecreateHook = errors.New("bringup: no recreate hook wired")

// Recreate replays bring-up on a fresh substrate and restores the
// pre-recreate ledger state. Baseline-tier entries are
// applied by the replay itself, active mutation entries re-apply
// through the ReapplyMutations hook. The baseline file is never
// rewritten, and the evidence poller stops before the box dies so its
// final pull targets a live box.
// Recreate discards the box's disks and replays bring-up from the top,
// then re-applies the active mutations through the replay's own hook.
func (e *Executor) Recreate(ctx context.Context) error {
	if e.RecreateBox == nil {
		return errRecreateHook
	}
	if e.Ledger == nil {
		return errors.New("bringup: no ledger wired")
	}
	// The re-apply requirement is checked before the box is discarded:
	// discovering a missing hook afterwards would leave a fresh lab with
	// its mutations silently dropped.
	active := e.Ledger.Active()
	mutations := bulk.SliceFilter(func(entry runstate.Entry) bool {
		return entry.Active && entry.Tier != string(labdef.TierBaseline)
	}, active)
	if len(mutations) > 0 && e.ReapplyMutations == nil {
		return fmt.Errorf("bringup: %d active mutation entries need a ReapplyMutations hook after recreate", len(mutations))
	}
	e.StopEvidence()
	if err := e.RecreateBox(ctx); err != nil {
		return fmt.Errorf("bringup: recreate failed: %w", err)
	}
	if _, err := e.replay(ctx, false); err != nil {
		return err
	}
	if len(mutations) == 0 {
		return nil
	}
	if err := e.ReapplyMutations(ctx); err != nil {
		return fmt.Errorf("bringup: re-apply mutations after recreate: %w", err)
	}
	return nil
}

// Reverify re-checks the controller-owned in-box config a role with box
// exec could have altered since bring-up: the nft ruleset is re-applied
// and asserted live, and the sectool and interactsh binaries must still
// hash to what the substrate step recorded.
func (e *Executor) Reverify(ctx context.Context) error {
	// Under open the alias drops are the whole ruleset, egress is never cut.
	if e.Policy.Mode == labdef.NetOpen {
		if err := e.Policy.ApplyWarm(ctx, e.Box); err != nil {
			return err
		}
	} else if err := e.Policy.ApplyCut(ctx, e.Box); err != nil {
		return err
	}
	interactshBin := e.OAST.Binary
	if interactshBin == "" {
		interactshBin = oast.DefaultBinary
	}
	res, err := e.runSudo(ctx, &stepLog{}, "sha256sum "+e.Sectool.Bin+" "+interactshBin)
	if err != nil {
		return err
	}
	if len(e.State.Versions) == 0 {
		return errors.New("reverify: no bring-up tool digests recorded to check against")
	}
	got := parseSHA256Sum(res.Stdout)
	for name, want := range e.State.Versions {
		if got[name] != want {
			return fmt.Errorf("reverify: in-box %s digest changed since bring-up", name)
		}
	}
	return nil
}

// StopEvidence cancels the evidence poll loop and waits for its final
// pull. Safe to call more than once.
func (e *Executor) StopEvidence() {
	if e.evidenceCancel == nil {
		return
	}
	cancel := e.evidenceCancel
	e.evidenceCancel = nil
	cancel()
	e.evidenceWG.Wait()
}

func (e *Executor) fillDefaults() error {
	if e.Box == nil || e.Def == nil || e.State == nil || e.Ledger == nil || e.Evidence == nil {
		return errors.New("bringup: Box, Def, State, Ledger, and Evidence are required")
	}
	if e.Policy.Mode == "" {
		e.Policy = netpolicy.FromLabdef(e.Def)
	}
	if e.PollInterval <= 0 {
		e.PollInterval = DefaultPollInterval
	}
	if e.EvidenceInterval <= 0 {
		e.EvidenceInterval = DefaultEvidenceInterval
	}
	if e.BuildStepTimeout <= 0 {
		e.BuildStepTimeout = DefaultBuildStepTimeout
	}
	e.Sectool = e.Sectool.withDefaults()
	if e.OAST.InBox {
		e.OAST = e.OAST.WithDefaults()
		// Attach the OAST server to every labdef network, tooling
		// first, so app callbacks reach it wherever it runs
		e.OAST.ToolingNet = labdef.ToolingNetwork
		e.OAST.Networks = bulk.SlicePrepend(labdef.ToolingNetwork, slices.Sorted(maps.Keys(e.Def.Networks)))
		e.OAST.StubNet = stubNetwork(e.Def)
	}
	return nil
}

// stubNetwork picks the network the OAST stub zone advertises: the
// internal network when declared, else the first labdef network.
func stubNetwork(def *labdef.Definition) string {
	if _, ok := def.Networks["internal"]; ok {
		return "internal"
	}
	names := slices.Sorted(maps.Keys(def.Networks))
	if len(names) > 0 {
		return names[0]
	}
	return labdef.ToolingNetwork
}

func (e *Executor) reset() {
	e.StopEvidence()
	e.gateways = nil
	e.oastIP = ""
	e.composeFiles = nil
	e.appliedIDs = make(map[string]struct{})
	// No stale mappings or variant from a failed replay
	e.State.Published = nil
	e.State.Variant = ""
}

func (e *Executor) logf(format string, args ...any) {
	logx.Emit(e.Log, "bringup", fmt.Sprintf(format, args...), nil)
}

// startEvidence launches the evidence poll loop on its own context.
// The first log window starts at run start so bring-up-time logs land.
func (e *Executor) startEvidence(ctx context.Context) {
	ctx, cancel := context.WithCancel(context.WithoutCancel(ctx))
	poller := evidence.NewPoller(e.Box, e.Evidence, e.Sectool.FlowsDir, e.Def.Artifacts, e.State.StartedAt)
	poller.Interval = e.EvidenceInterval
	poller.Project = e.Def.Start.Project
	poller.TopLevelFiles = map[string]string{e.Sectool.LogPath: "sectool.log"}
	poller.Logf = e.logf
	e.evidenceCancel = cancel
	e.evidenceWG.Add(1)
	go func() {
		defer e.evidenceWG.Done()
		poller.Run(ctx)
	}()
}

// stepLog accumulates one step's command transcript for the evidence log.
type stepLog struct {
	b strings.Builder
}

func (l *stepLog) printf(format string, args ...any) {
	fmt.Fprintf(&l.b, format, args...)
}

// cmd records one exec with its outcome.
func (l *stepLog) cmd(cmd string, res box.ExecResult, err error) {
	l.printf("$ %s\n", cmd)
	if out := strings.TrimRight(res.Stdout, "\n"); out != "" {
		l.printf("%s\n", out)
	}
	if errText := strings.TrimRight(res.Stderr, "\n"); errText != "" {
		l.printf("[stderr] %s\n", errText)
	}
	switch {
	case err != nil:
		l.printf("! error: %v\n", err)
	case res.Failed():
		l.printf("! exit %d\n", res.ExitCode)
	}
}

// Bytes returns the accumulated transcript.
func (l *stepLog) Bytes() []byte {
	return []byte(l.b.String())
}

// StepLogTail returns the last lines of one bring-up step's transcript
// under runDir's evidence/bringup, empty when the step has no transcript.
func StepLogTail(runDir, step string, lines int) string {
	if lines <= 0 {
		lines = DefaultLogTailLines
	}
	data, err := os.ReadFile(filepath.Join(runDir, evidence.BringupDir, step+".log"))
	if err != nil {
		return ""
	}
	return tailLines(string(data), lines)
}

// tailLines returns the last n lines of s.
func tailLines(s string, n int) string {
	all := strings.Split(strings.TrimRight(s, "\n"), "\n")
	if len(all) > n {
		all = all[len(all)-n:]
	}
	return strings.Join(all, "\n")
}

// LogTail returns the last lines of one bring-up step's transcript,
// for builder diagnostics.
func (e *Executor) LogTail(step string, lines int) string {
	return StepLogTail(e.State.Dir(), step, lines)
}

// probeSudo runs a command as root without touching a step transcript,
// for internal polls rather than recorded steps.
func (e *Executor) probeSudo(ctx context.Context, cmd string) (box.ExecResult, error) {
	return e.Box.ExecSudo(ctx, cmd)
}

// run executes a command as the seclab user, failing on transport or
// exit errors.
func (e *Executor) run(ctx context.Context, log *stepLog, cmd string) (box.ExecResult, error) {
	res, err := e.Box.Exec(ctx, cmd)
	log.cmd(cmd, res, err)
	if err != nil {
		return res, err
	}
	if res.Failed() {
		return res, execErr(cmd, res)
	}
	return res, nil
}

// runSudo executes a command as root, failing on transport or exit errors.
func (e *Executor) runSudo(ctx context.Context, log *stepLog, cmd string) (box.ExecResult, error) {
	res, err := e.Box.ExecSudo(ctx, cmd)
	log.cmd(cmd, res, err)
	if err != nil {
		return res, err
	}
	if res.Failed() {
		return res, execErr(cmd, res)
	}
	return res, nil
}

// runTolerant executes a sudo command whose failure is not fatal.
func (e *Executor) runTolerant(ctx context.Context, log *stepLog, cmd string) box.ExecResult {
	res, err := e.Box.ExecSudo(ctx, cmd)
	log.cmd(cmd, res, err)
	return res
}

func execErr(cmd string, res box.ExecResult) error {
	detail := strings.TrimSpace(res.Stderr)
	if detail == "" {
		detail = strings.TrimSpace(res.Stdout)
	}
	if detail == "" {
		detail = "no output"
	}
	if lines := strings.Split(detail, "\n"); len(lines) > 1 {
		detail = lines[len(lines)-1]
	}
	return fmt.Errorf("%q failed (exit %d): %s", cmd, res.ExitCode, detail)
}

// writeGuestFile pushes in-memory content to a root-owned guest path.
// Staging lives under the seclab
// user's home (0700 directory) instead of world-writable /tmp, so an
// in-box process cannot pre-create or swap the staged file.
func (e *Executor) writeGuestFile(ctx context.Context, log *stepLog, remote string, content []byte, mode uint32) error {
	tmp, err := osCreateTemp(content)
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(tmp) }()

	staging := "/home/seclab/.seclab/stage/" + filepath.Base(remote)
	// The stage directory is seclab-owned so SFTP can write it, no sudo.
	if _, err := e.run(ctx, log, "mkdir -p /home/seclab/.seclab/stage && chmod 700 /home/seclab/.seclab/stage"); err != nil {
		return fmt.Errorf("stage dir: %w", err)
	}
	if err := e.Box.PushFile(ctx, tmp, staging, mode); err != nil {
		return fmt.Errorf("stage %s: %w", remote, err)
	}
	_, err = e.runSudo(ctx, log, fmt.Sprintf("install -m %s %s %s && rm -f %s",
		strconv.FormatUint(uint64(mode), 8), staging, remote, staging))
	return err
}

// osCreateTemp stages content in a host temp file for PushFile.
func osCreateTemp(content []byte) (string, error) {
	f, err := os.CreateTemp("", "seclab-guest-")
	if err != nil {
		return "", err
	}
	name := f.Name()
	if _, err := f.Write(content); err != nil {
		_ = f.Close()
		_ = os.Remove(name)
		return "", err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(name)
		return "", err
	}
	return name, nil
}
