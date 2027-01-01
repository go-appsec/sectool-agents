package operator

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"

	"github.com/go-analyze/bulk"
	"github.com/go-appsec/sectool-agents/seclab/pkg/logx"
	"github.com/go-appsec/sectool-agents/seclab/pkg/runstate"
	"github.com/go-appsec/sectool-agents/seclab/pkg/shellx"
)

// ValidateRequest decodes an op's args and runs the same field checks
// the apply funcs do, so a malformed request is rejected at enqueue
// time instead of failing mid-drain.
func ValidateRequest(op Request) error {
	switch op.Kind {
	case OpSetEnv:
		var args setEnvArgs
		if err := decodeArgs(op.Args, &args); err != nil {
			return err
		}
		if args.Service == "" || len(args.Env) == 0 {
			return errors.New("set_env needs service and env")
		}
	case OpRestartService:
		var args restartArgs
		if err := decodeArgs(op.Args, &args); err != nil {
			return err
		}
		if args.Service == "" {
			return errors.New("restart_service needs service")
		}
	case OpScaleService:
		var args scaleArgs
		if err := decodeArgs(op.Args, &args); err != nil {
			return err
		}
		if args.Service == "" || args.Replicas < 0 {
			return errors.New("scale_service needs service and non-negative replicas")
		}
	case OpPatchFile:
		var args patchArgs
		if err := decodeArgs(op.Args, &args); err != nil {
			return err
		}
		if _, err := guestSourceRel(args.Path); err != nil {
			return err
		}
	case OpComposeOverride:
		var args overrideArgs
		if err := decodeArgs(op.Args, &args); err != nil {
			return err
		}
		if args.Service == "" || len(args.Override) == 0 {
			return errors.New("compose_override needs service and override")
		}
	case OpRunInService:
		var args runInServiceArgs
		if err := decodeArgs(op.Args, &args); err != nil {
			return err
		}
		if args.Service == "" || args.Cmd == "" {
			return errors.New("run_in_service needs service and cmd")
		}
	case OpRecreate, OpCutEgress, OpOpenEgress:
		var args recreateArgs
		if err := decodeArgs(op.Args, &args); err != nil {
			return err
		}
	case OpApplyIntentional, OpRevertIntentional:
		var args intentionalArgs
		if err := decodeArgs(op.Args, &args); err != nil {
			return err
		}
		if args.ID == "" {
			return errors.New("needs an intentional entry id")
		}
	default:
		return fmt.Errorf("unknown op %q", op.Kind)
	}
	return nil
}

// dispatch routes one op to its implementation.
func (ex *Executor) dispatch(ctx context.Context, op Request) (string, error) {
	switch op.Kind {
	case OpSetEnv:
		return ex.applySetEnv(ctx, op)
	case OpRestartService:
		return ex.applyRestartService(ctx, op)
	case OpScaleService:
		return ex.applyScaleService(ctx, op)
	case OpPatchFile:
		return ex.applyPatchFile(ctx, op)
	case OpComposeOverride:
		return ex.applyComposeOverride(ctx, op)
	case OpRunInService:
		return ex.applyRunInService(ctx, op)
	case OpRecreate:
		return ex.applyRecreate(ctx, op)
	case OpCutEgress:
		return ex.applyEgress(ctx, op, true)
	case OpOpenEgress:
		return ex.applyEgress(ctx, op, false)
	case OpApplyIntentional:
		return ex.applyIntentional(ctx, op)
	case OpRevertIntentional:
		return ex.revertIntentional(ctx, op)
	}
	return "", fmt.Errorf("operator: unknown op %q", op.Kind)
}

// setEnvArgs is the set_env payload.
type setEnvArgs struct {
	Service string            `json:"service"`
	Env     map[string]string `json:"env"`
}

// applySetEnv records a set_env mutation and re-renders the mutation
// override. The env change lands only when the compose up succeeds.
func (ex *Executor) applySetEnv(ctx context.Context, op Request) (string, error) {
	var args setEnvArgs
	if err := decodeArgs(op.Args, &args); err != nil {
		return "", err
	}
	if args.Service == "" || len(args.Env) == 0 {
		return "", errors.New("set_env needs service and env")
	}
	entry := ex.baseEntry(op)
	entry.Scope, entry.Op, entry.Env, entry.Active = args.Service, string(OpSetEnv), args.Env, true
	return ex.applyEnvMutation(ctx, entry)
}

// applyEnvMutation activates entry, re-renders the mutation override, and
// rolls the ledger back when compose fails. The rollback also re-runs
// compose so the container converges back to the previous config.
func (ex *Executor) applyEnvMutation(ctx context.Context, entry runstate.Entry) (string, error) {
	previous, had := ex.Ledger.Get(entry.ID)
	ex.Ledger.Append(entry)
	if err := ex.renderMutations(ctx, "up -d --no-deps "+shellx.Quote(entry.Scope)); err != nil {
		if had {
			ex.Ledger.Append(previous)
		} else {
			ex.Ledger.Remove(entry.ID)
		}
		_ = ex.renderMutations(ctx, "up -d --no-deps "+shellx.Quote(entry.Scope))
		return "", err
	}
	detail := describeMutation(entry)
	if serr := ex.saveLedger(); serr != nil {
		return ex.warnSave(detail, serr), nil
	}
	return detail, nil
}

// warnSave folds a ledger save failure into the op output as a warning.
// The mutation itself already applied.
func (ex *Executor) warnSave(out string, err error) string {
	if err == nil {
		return out
	}
	return out + "\nwarning: ledger save failed: " + err.Error()
}

// restartArgs is the restart_service payload.
type restartArgs struct {
	Service string `json:"service"`
}

// applyRestartService restarts one compose service.
func (ex *Executor) applyRestartService(ctx context.Context, op Request) (string, error) {
	var args restartArgs
	if err := decodeArgs(op.Args, &args); err != nil {
		return "", err
	}
	if args.Service == "" {
		return "", errors.New("restart_service needs service")
	}
	out, err := ex.compose(ctx, "restart "+shellx.Quote(args.Service))
	if err != nil {
		return out, err
	}
	// A restart is an event, not a config: inactive entry, variant hash
	// unchanged, no replay re-restart
	entry := ex.baseEntry(op)
	entry.Scope, entry.Op = args.Service, string(OpRestartService)
	saveErr := ex.appendEntry(entry)
	return ex.warnSave("restarted "+args.Service, saveErr), nil
}

// scaleArgs is the scale_service payload.
type scaleArgs struct {
	Service  string `json:"service"`
	Replicas int    `json:"replicas"`
}

// applyScaleService scales one compose service.
func (ex *Executor) applyScaleService(ctx context.Context, op Request) (string, error) {
	var args scaleArgs
	if err := decodeArgs(op.Args, &args); err != nil {
		return "", err
	}
	if args.Service == "" || args.Replicas < 0 {
		return "", errors.New("scale_service needs service and non-negative replicas")
	}
	out, err := ex.compose(ctx, fmt.Sprintf("up -d --no-deps --scale %s=%d %s",
		shellx.Quote(args.Service), args.Replicas, shellx.Quote(args.Service)))
	if err != nil {
		return out, err
	}
	entry := ex.baseEntry(op)
	entry.Scope, entry.Op, entry.Replicas, entry.Active = args.Service, string(OpScaleService), args.Replicas, true
	saveErr := ex.appendEntry(entry)
	return ex.warnSave(fmt.Sprintf("scaled %s to %d", args.Service, args.Replicas), saveErr), nil
}

// overrideArgs is the compose_override payload: a compose config fragment
// merged into the mutation override for service.
type overrideArgs struct {
	Service  string         `json:"service"`
	Override map[string]any `json:"override"`
}

// applyComposeOverride records a compose_override mutation and re-renders.
func (ex *Executor) applyComposeOverride(ctx context.Context, op Request) (string, error) {
	var args overrideArgs
	if err := decodeArgs(op.Args, &args); err != nil {
		return "", err
	}
	if args.Service == "" || len(args.Override) == 0 {
		return "", errors.New("compose_override needs service and override")
	}
	entry := ex.baseEntry(op)
	entry.Scope, entry.Op, entry.Override, entry.Active = args.Service, string(OpComposeOverride), args.Override, true
	return ex.applyEnvMutation(ctx, entry)
}

// runInServiceArgs is the run_in_service payload: the ledgered escape hatch.
type runInServiceArgs struct {
	Service string `json:"service"`
	Cmd     string `json:"cmd"`
}

// applyRunInService execs one command inside a compose service.
func (ex *Executor) applyRunInService(ctx context.Context, op Request) (string, error) {
	var args runInServiceArgs
	if err := decodeArgs(op.Args, &args); err != nil {
		return "", err
	}
	if args.Service == "" || args.Cmd == "" {
		return "", errors.New("run_in_service needs service and cmd")
	}
	out, err := ex.compose(ctx, fmt.Sprintf("exec -T %s sh -c %s",
		shellx.Quote(args.Service), shellx.Quote(args.Cmd)))
	if err != nil {
		return out, err
	}
	entry := ex.baseEntry(op)
	entry.Scope, entry.Op, entry.Cmd, entry.Active = args.Service, string(OpRunInService), args.Cmd, true
	saveErr := ex.appendEntry(entry)
	return ex.warnSave(out, saveErr), nil
}

// recreateArgs is the recreate payload (no fields).
type recreateArgs struct{}

// applyRecreate recreates the substrate and replays bring-up. The op is
// ledgered as an inactive event: it names what happened without
// changing the variant hash. The replay's own re-apply hook restores
// the mutation entries, so this path must not re-apply again.
// applyRecreate discards the box's disks, reboots, and replays bring-up
// from the top. Every mutation is lost, so the entry is ledgered as an
// inactive event that names what happened without changing the variant.
func (ex *Executor) applyRecreate(ctx context.Context, op Request) (string, error) {
	var args recreateArgs
	if err := decodeArgs(op.Args, &args); err != nil {
		return "", err
	}
	if ex.BringUp == nil {
		return "", errors.New("recreate needs a bring-up replay hook")
	}
	if err := ex.BringUp.Recreate(ctx); err != nil {
		return "", fmt.Errorf("recreate: %w", err)
	}
	entry := ex.baseEntry(op)
	entry.Op = string(OpRecreate)
	saveErr := ex.appendEntry(entry)
	return ex.warnSave("recreate replayed to green", saveErr), nil
}

// appendEntry records one op's ledger entry and persists, returning the
// save error so the op can surface it without failing.
func (ex *Executor) appendEntry(entry runstate.Entry) error {
	ex.Ledger.Append(entry)
	return ex.saveLedger()
}

// ReapplyMutations re-renders the mutation override from the active
// mutation entries, restores every active patch post-image, and
// recreates affected services. Called after any recreate: bring-up
// replays baseline entries, mutations do not survive.
func (ex *Executor) ReapplyMutations(ctx context.Context) error {
	active := ex.mutationEntries()
	if len(active) == 0 {
		return nil
	}
	// The post-image travels with the entry, the fresh box has the
	// pre-patch content from the replayed source
	for _, entry := range bulk.SliceFilter(func(e runstate.Entry) bool {
		return Op(e.Op) == OpPatchFile && e.After != ""
	}, active) {
		content, err := os.ReadFile(entry.After)
		if err != nil {
			return fmt.Errorf("reapply patch %s: %w", entry.ID, err)
		}
		if err := ex.writeGuestFileMode(ctx, entry.Path, content, entry.Mode); err != nil {
			return fmt.Errorf("reapply patch %s: %w", entry.ID, err)
		}
	}
	services := bulk.MapKeysSlice(mutationServices(active))
	slices.Sort(services)
	if len(services) > 0 {
		if err := ex.renderMutations(ctx, "up -d --no-deps "+shellx.QuoteJoin(services)); err != nil {
			return err
		}
		return nil
	}
	// Patch-only sets still render the override file so later compose ops
	// see a consistent file
	return ex.renderMutations(ctx, "")
}

// mutationEntries returns the active non-baseline ledger entries.
func (ex *Executor) mutationEntries() []runstate.Entry {
	return bulk.SliceFilter(func(e runstate.Entry) bool {
		return e.Active && e.Tier != TierBaseline
	}, ex.Ledger.Active())
}

// labdefEntry finds a labdef intentional entry by id.
func (ex *Executor) labdefEntry(id string) (Intentional, error) {
	for _, in := range ex.Intentionals {
		if in.ID == id {
			return in, nil
		}
	}
	return Intentional{}, fmt.Errorf("apply_intentional: no labdef entry %q", id)
}

// decodeArgs unmarshals an op payload. Null and empty decode to zero.
func decodeArgs(raw json.RawMessage, v any) error {
	if len(raw) == 0 || string(raw) == "null" {
		return nil
	}
	return json.Unmarshal(raw, v)
}

// baseEntry prefills the ledger entry an op applies: id, tier, the
// ledgered rationale, the requester attribution, and the iteration.
func (ex *Executor) baseEntry(op Request) runstate.Entry {
	return runstate.Entry{
		ID:               ex.mutationID(op),
		Tier:             ex.tierOr(op, TierWeakening),
		Description:      op.Reason,
		Requester:        op.Requester,
		AppliedIteration: ex.Iteration,
	}
}

// mutationID derives the ledger id for a queued op: the queue ticket when
// drained through the queue, a per-executor sequence for direct applies.
func (ex *Executor) mutationID(op Request) string {
	if op.Ticket != "" {
		return "mut-" + op.Ticket
	}
	ex.mutationSeq++
	return fmt.Sprintf("mut-%03d", ex.mutationSeq)
}

// tierOr returns op's tier or def when unset.
func (ex *Executor) tierOr(op Request, def string) string {
	if op.Tier != "" {
		return op.Tier
	}
	return def
}

// capOutput truncates op output to the result cap.
func capOutput(out string) string {
	if len(out) <= ResultOutputCap {
		return out
	}
	return out[:ResultOutputCap] + "\n... (truncated)"
}

// saveLedger persists the ledger, returning the error so callers can
// surface it without failing an op whose lab mutation already succeeded.
func (ex *Executor) saveLedger() error {
	if err := ex.Ledger.Save(); err != nil {
		ex.logf("save ledger: %v", err)
		return err
	}
	return nil
}

func (ex *Executor) logf(format string, args ...any) {
	logx.Emit(ex.Log, "operator", fmt.Sprintf(format, args...), nil)
}
