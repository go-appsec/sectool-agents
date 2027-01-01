package operator

// Labdef intentional entries applied and reverted mid-run, and the
// per-op undo each revert performs.

import (
	"context"
	"errors"
	"fmt"

	"github.com/go-appsec/sectool-agents/seclab/pkg/box"
	"github.com/go-appsec/sectool-agents/seclab/pkg/runstate"
	"github.com/go-appsec/sectool-agents/seclab/pkg/shellx"
)

// intentionalArgs is the apply_intentional / revert_intentional payload.
type intentionalArgs struct {
	ID string `json:"id"`
}

// applyIntentional activates a labdef intentional entry by id. The entry's
// tier is ledgered verbatim. Baseline entries cannot be applied mid-run
// because they define the captured baseline.
func (ex *Executor) applyIntentional(ctx context.Context, op Request) (string, error) {
	var args intentionalArgs
	if err := decodeArgs(op.Args, &args); err != nil {
		return "", err
	}
	entry, err := ex.labdefEntry(args.ID)
	if err != nil {
		return "", err
	}
	if entry.Tier == TierBaseline {
		return "", fmt.Errorf("apply_intentional: %q is baseline tier and already active", args.ID)
	}
	runEntry := runstate.Entry{
		ID:               entry.ID,
		Tier:             entry.Tier,
		Description:      entry.Description,
		Scope:            entry.Apply.Service,
		Op:               string(entry.Apply.Op),
		Env:              entry.Apply.Env,
		AppliedIteration: ex.Iteration,
		Active:           true,
	}
	switch Op(runEntry.Op) {
	case OpSetEnv:
		if runEntry.Scope == "" || len(runEntry.Env) == 0 {
			return "", fmt.Errorf("apply_intentional: entry %q needs a service and env", args.ID)
		}
		return ex.applyEnvMutation(ctx, runEntry)
	case OpComposeOverride:
		if runEntry.Scope == "" {
			return "", fmt.Errorf("apply_intentional: entry %q needs a service", args.ID)
		}
		if len(runEntry.Override) == 0 {
			runEntry.Override = envFragment(runEntry.Env)
		}
		return ex.applyEnvMutation(ctx, runEntry)
	default:
		return "", fmt.Errorf("apply_intentional: op %q is not supported mid-run", runEntry.Op)
	}
}

// revertIntentional deactivates a mutation entry and undoes its effect
// on the box, so the prior configuration returns. The undo follows the
// op kind: a patch_file restores its pre-patch backup (or deletes the
// file when none existed), an egress entry returns to the boot policy,
// and a service-scoped entry re-renders the mutation override for its
// service.
func (ex *Executor) revertIntentional(ctx context.Context, op Request) (string, error) {
	var args intentionalArgs
	if err := decodeArgs(op.Args, &args); err != nil {
		return "", err
	}
	entry, ok := ex.Ledger.Get(args.ID)
	if !ok {
		return "", fmt.Errorf("revert_intentional: no ledger entry %q", args.ID)
	}
	if entry.Tier == TierBaseline {
		return "", fmt.Errorf("revert_intentional: %q is baseline tier; restore instead", args.ID)
	}
	if err := ex.checkRevertable(entry); err != nil {
		return "", err
	}
	if !ex.Ledger.Deactivate(args.ID) {
		return "", fmt.Errorf("revert_intentional: %q is already inactive", args.ID)
	}
	if restoreErr := ex.revertEntry(ctx, entry); restoreErr != nil {
		ex.Ledger.Append(entry)
		ex.logf("rollback after failed revert of %s: %v", entry.ID, restoreErr)
		return "", restoreErr
	}
	detail := "reverted " + args.ID
	if serr := ex.saveLedger(); serr != nil {
		return ex.warnSave(detail, serr), nil
	}
	return detail, nil
}

// checkRevertable rejects reverts the box cannot honor before the ledger
// is touched.
func (ex *Executor) checkRevertable(entry runstate.Entry) error {
	if Op(entry.Op) == OpCutEgress && ex.Run != nil && ex.Run.NetworkMode == string(box.NetPreRun) {
		return errors.New("revert_intentional: pre-run never lifts the cutoff")
	}
	return nil
}

// revertEntry undoes one entry on the box.
func (ex *Executor) revertEntry(ctx context.Context, entry runstate.Entry) error {
	switch Op(entry.Op) {
	case OpPatchFile:
		return ex.restorePatchedFile(ctx, entry)
	case OpCutEgress, OpOpenEgress:
		return ex.revertEgress(ctx)
	case OpSetEnv, OpComposeOverride, OpScaleService, OpRunInService:
		return ex.renderMutations(ctx, "up -d --no-deps "+shellx.Quote(entry.Scope))
	default:
		return fmt.Errorf("revert_intentional: op %q has no box-side revert", entry.Op)
	}
}

// revertEgress restores the standing post-bring-up ruleset: the cut for
// isolate and pre-run labs, warm only when the lab boots open. The
// recorded network mode returns to the boot mode with it.
func (ex *Executor) revertEgress(ctx context.Context) error {
	if ex.Policy == nil {
		return errors.New("operator: egress revert needs a Policy")
	}
	boot := ex.Policy.BootMode()
	if boot == string(box.NetOpen) {
		if err := ex.Policy.ApplyWarm(ctx, ex.Box); err != nil {
			return err
		}
	} else if err := ex.Policy.ApplyCut(ctx, ex.Box); err != nil {
		return err
	}
	if ex.Run == nil {
		return nil
	}
	ex.Run.NetworkMode = boot
	if err := ex.Run.Save(); err != nil {
		ex.logf("save run: %v", err)
	}
	return nil
}
