package operator

// Egress ops: the cutoff and warm rulesets as ledgered weakening
// entries, with the run's network mode following the live state.

import (
	"context"
	"errors"

	"github.com/go-appsec/sectool-agents/seclab/pkg/box"
)

// egressArgs is the cut/open egress payload (no fields).
type egressArgs struct{}

// applyEgress applies the cutoff or warm ruleset. A nil Policy comes
// back as an op failure, never a panic. A contradictory op fails instead
// of landing in the ledger: the guard derives from the boot mode, so
// under isolate a cut is always available and open never becomes
// permanent. The ops are ledgered as active weakening entries so the
// variant reflects the live egress state, and the run's network mode
// follows so lab_state reports the truth.
func (ex *Executor) applyEgress(ctx context.Context, op Request, cut bool) (string, error) {
	var args egressArgs
	if err := decodeArgs(op.Args, &args); err != nil {
		return "", err
	}
	if ex.Policy == nil {
		return "", errors.New("operator: cut_egress/open_egress need a Policy")
	}
	boot := ex.Policy.BootMode()
	if cut && boot == string(box.NetOpen) {
		return "", errors.New("cut_egress has no effect under network.mode open, the mode is fixed at boot")
	}
	if !cut && boot == string(box.NetPreRun) {
		return "", errors.New("pre-run never lifts the cutoff")
	}
	mode := "open"
	opKind := OpOpenEgress
	if cut {
		if err := ex.Policy.ApplyCut(ctx, ex.Box); err != nil {
			return "", err
		}
		mode = "isolate"
		opKind = OpCutEgress
	} else {
		if err := ex.Policy.ApplyWarm(ctx, ex.Box); err != nil {
			return "", err
		}
	}
	if ex.Run != nil && ex.Run.NetworkMode != string(box.NetPreRun) {
		ex.Run.NetworkMode = mode
		if err := ex.Run.Save(); err != nil {
			ex.logf("save run: %v", err)
		}
	}
	// Deactivate the opposite egress entry so the active set never
	// contradicts the live ruleset
	opposite := OpCutEgress
	if cut {
		opposite = OpOpenEgress
	}
	for _, entry := range ex.Ledger.Active() {
		if Op(entry.Op) == opposite {
			ex.Ledger.Deactivate(entry.ID)
		}
	}
	entry := ex.baseEntry(op)
	entry.Op, entry.Mode, entry.Active = string(opKind), mode, true
	saveErr := ex.appendEntry(entry)
	if cut {
		return ex.warnSave("egress cut", saveErr), nil
	}
	return ex.warnSave("egress open", saveErr), nil
}
