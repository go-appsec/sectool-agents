package operator

import (
	"context"
	"fmt"
	"os"
	"path"
	"strconv"
	"strings"
	"time"

	"github.com/go-analyze/bulk"

	"github.com/go-appsec/sectool-agents/secagent/util"
	"github.com/go-appsec/sectool-agents/seclab/pkg/box"
	"github.com/go-appsec/sectool-agents/seclab/pkg/logx"
	"github.com/go-appsec/sectool-agents/seclab/pkg/runstate"
	"github.com/go-appsec/sectool-agents/seclab/pkg/shellx"
)

// Intentional is the operator-shaped view of a labdef intentional entry.
type Intentional struct {
	ID          string
	Tier        string
	Description string
	Apply       Target
}

// Target is the operation an intentional entry applies.
type Target struct {
	Op      Op
	Service string
	Env     map[string]string
}

// BaselineSnapshot is the restore target the loop adapts from the captured
// baseline file.
type BaselineSnapshot struct {
	Variant       string
	Containers    []ContainerDigest
	LedgerEntries []runstate.Entry
}

// ContainerDigest is one baseline container's pinned image digest plus
// the local content-addressed image id, which catches tampered locally
// built images that carry no repo digest.
type ContainerDigest struct {
	Name        string
	ImageDigest string
	ImageID     string `json:",omitempty"`
}

// EgressPolicy applies the network boundary rulesets and names the mode
// the lab booted in. netpolicy.Policy implements it.
type EgressPolicy interface {
	ApplyWarm(ctx context.Context, b box.BoxAPI) error
	ApplyCut(ctx context.Context, b box.BoxAPI) error
	// BootMode is the labdef's network mode, the one an egress revert
	// returns to.
	BootMode() string
}

// BaselineFunc loads the baseline snapshot.
type BaselineFunc func() (BaselineSnapshot, error)

// ResultOutputCap bounds the output recorded in an OpResult.
const ResultOutputCap = 64 * 1024

// mutationOverrideFile is the compose override the operator renders from
// the active mutation entries. It is a pure function of the ledger.
const mutationOverrideFile = "seclab-mutation.yaml"

// Recreator is the bring-up replay seam. *bringup.Executor implements it.
type Recreator interface {
	// Recreate discards the box's disks and replays bring-up to green.
	Recreate(ctx context.Context) error
}

// ComposeFilesFunc supplies the resolved compose -f list bring-up used, so
// operator compose commands see the same overrides.
type ComposeFilesFunc func() []string

// NewExecutor returns an Executor with its own mutation queue.
// NewExecutor returns an executor over box and ledger. Ledger id
// sequences seed from the ledger so a restarted run never reuses an id
// (Append upserts by id, so a collision would silently overwrite).
func NewExecutor(box box.BoxAPI, ledger *runstate.Ledger, project, composeBase string) *Executor {
	ex := &Executor{
		Box:         box,
		Ledger:      ledger,
		Project:     project,
		ComposeBase: composeBase,
		Queue:       &Queue{},
	}
	for _, e := range ledger.All() {
		ex.mutationSeq = max(ex.mutationSeq, seqOf("mut-", e.ID))
		ex.restoreSeq = max(ex.restoreSeq, seqOf("res-", e.ID))
	}
	return ex
}

// seqOf parses the numeric suffix of a prefixed ledger id, 0 when the
// id does not carry the prefix.
func seqOf(prefix, id string) int {
	suffix, ok := strings.CutPrefix(id, prefix)
	if !ok {
		return 0
	}
	n, err := strconv.Atoi(suffix)
	if err != nil {
		return 0
	}
	return n
}

// Executor applies vocabulary ops. Box and Ledger are required and the rest
// fall back to usable defaults.
type Executor struct {
	Box    box.BoxAPI
	Ledger *runstate.Ledger
	// Project is the compose project name.
	Project string
	// ComposeBase is the labdef compose file used when ComposeFiles is nil.
	ComposeBase string
	// Intentionals are the labdef's intentional entries in operator shape.
	// apply_intentional looks entries up here.
	Intentionals []Intentional
	// BringUp replays bring-up for the recreate ops and the restore path.
	BringUp Recreator
	// ComposeFiles supplies the resolved -f list and nil uses ComposeBase.
	ComposeFiles ComposeFilesFunc
	// Policy drives cut_egress and open_egress. netpolicy.Policy satisfies it.
	Policy EgressPolicy
	// Baseline loads the restore target snapshot.
	Baseline BaselineFunc
	// Log receives progress lines under the operator tag, nil discards.
	Log logx.Logger

	// Run, when wired, follows the live egress mode so lab_state reports
	// the truth after cut_egress/open_egress.
	Run *runstate.Run

	// BackupDir holds patch_file pre-images for revert_intentional. The
	// CLI wires it under the run's evidence directory.
	BackupDir string

	// Iteration stamps ledger entries with the iteration that requested
	// them. The controller updates it per iteration.
	Iteration int

	// mutationSeq mints ledger ids for ops applied outside the queue.
	mutationSeq int

	// restoreSeq mints the inactive restore-event ids.
	restoreSeq int

	// Queue receives mutation requests from the lab tools and drains
	// through this executor.
	Queue *Queue
}

// Apply validates and executes one op. It never panics: failures come back
// as OpResult{OK: false} with the reason in Err.
func (ex *Executor) Apply(ctx context.Context, op Request) (res OpResult) {
	res = OpResult{Request: op}
	start := time.Now()
	defer func() { res.Elapsed = time.Since(start) }()

	if ex.Box == nil || ex.Ledger == nil {
		res.Err = "operator: Box and Ledger are required"
		return
	}
	output, err := ex.dispatch(ctx, op)
	res.Output = capOutput(output)
	if err != nil {
		res.Err = err.Error()
		ex.logf("%s %s failed: %v", op.Ticket, op.Kind, err)
		return
	}
	res.OK = true
	ex.logf("%s %s applied", op.Ticket, op.Kind)
	return
}

// compose renders and runs a compose command in /lab/src with the resolved
// -f list plus the mutation override. The override is refreshed from the
// ledger first, so every compose op sees the current override even when no
// env op ran before it. Non-zero exits surface as errors carrying the
// command output.
func (ex *Executor) compose(ctx context.Context, args string) (string, error) {
	if err := ex.renderMutations(ctx, ""); err != nil {
		return "", err
	}
	files := ex.composeFileList()
	quoted := make([]string, 0, len(files))
	for _, f := range files {
		quoted = append(quoted, "-f "+shellx.Quote(f))
	}
	cmd := fmt.Sprintf("cd %s && docker compose %s -p %s %s",
		guestSourceDir, strings.Join(quoted, " "), shellx.Quote(ex.Project), args)
	res, err := ex.execSudo(ctx, cmd)
	if err != nil {
		return res.Stdout + res.Stderr, err
	}
	if res.Failed() {
		return res.Stdout + res.Stderr, fmt.Errorf("compose %s: exit %d: %s",
			args, res.ExitCode, util.OrDefault(util.FirstLine(res.Stderr, res.Stdout), "no output"))
	}
	return res.Stdout, nil
}

// composeFileList returns the -f order: labdef compose, bring-up overrides,
// then the mutation override. Without a ComposeFiles hook the list is the
// labdef compose file alone.
func (ex *Executor) composeFileList() []string {
	files := []string{ex.ComposeBase}
	if ex.ComposeFiles != nil {
		files = ex.ComposeFiles()
	}
	if len(files) == 0 {
		files = []string{ex.ComposeBase}
	}
	return append(files, mutationOverrideFile)
}

// execSudo runs one command as root in the box.
func (ex *Executor) execSudo(ctx context.Context, cmd string) (box.ExecResult, error) {
	return ex.Box.ExecSudo(ctx, cmd)
}

// EntriesSince returns the active ledger entries applied in the given
// iteration or later, for the context block's "mutations since last
// iteration": the controller passes iteration-1 and the entries stamped
// with that iteration belong in the block.
func (ex *Executor) EntriesSince(iteration int) []runstate.Entry {
	return bulk.SliceFilter(func(e runstate.Entry) bool {
		return e.Active && e.AppliedIteration >= iteration
	}, ex.Ledger.Active())
}

// RecreateEventsSince returns the inactive recreate entries applied in
// the given iteration, for the context block's recreate line.
func (ex *Executor) RecreateEventsSince(iteration int) []runstate.Entry {
	return bulk.SliceFilter(func(e runstate.Entry) bool {
		return !e.Active && e.AppliedIteration == iteration &&
			Op(e.Op) == OpRecreate
	}, ex.Ledger.All())
}

// writeGuestFile stages content on the host and pushes it over SFTP. The
// file lands owned by the seclab user, world-readable, which is all compose
// needs.
func (ex *Executor) writeGuestFile(ctx context.Context, remote string, content []byte) error {
	tmp, err := os.CreateTemp("", "seclab-op-")
	if err != nil {
		return err
	}
	staging := tmp.Name()
	defer func() { _ = os.Remove(staging) }()
	if _, err := tmp.Write(content); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := ex.Box.PushFile(ctx, staging, remote, 0o644); err != nil {
		return fmt.Errorf("push %s: %w", remote, err)
	}
	return nil
}

// guestSourceRel validates path as a relative path under /lab/src,
// rejecting traversal and absolute escapes.
func guestSourceRel(p string) (string, error) {
	clean := path.Clean(strings.TrimSpace(p))
	if clean == "." || clean == "" || strings.HasPrefix(clean, "../") || strings.HasPrefix(clean, "/") {
		return "", fmt.Errorf("patch_file: path %q must stay under %s", p, guestSourceDir)
	}
	return clean, nil
}
