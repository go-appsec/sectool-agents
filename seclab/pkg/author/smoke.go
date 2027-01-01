package author

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/go-appsec/sectool-agents/seclab/pkg/bringup"
	"github.com/go-appsec/sectool-agents/seclab/pkg/labdef"
)

// SmokeRunner replays the labdef for /smoke. *bringup.Executor satisfies it,
// and the CLI wires one behind a booted substrate.
type SmokeRunner interface {
	Run(ctx context.Context) (bringup.BringUpResult, error)
	// SetDefinition swaps the definition the next replay applies.
	SetDefinition(*labdef.Definition)
	// LogTail returns the tail of one step's transcript for the packet.
	LogTail(step string, lines int) string
}

var _ SmokeRunner = (*bringup.Executor)(nil)

// Smoke tuning.
const (
	// MaxSmokeAttempts caps the /smoke replay attempts.
	MaxSmokeAttempts = 8
	// smokeOverhead is the fixed per-attempt allowance on top of the
	// build and gate timeouts.
	smokeOverhead = 5 * time.Minute
	// smokeLogTailLines bounds the step transcript in the failure packet.
	smokeLogTailLines = 200
)

// BudgetFor derives one /smoke attempt's timeout from the labdef: one
// build step timeout per build entry, twice the gate timeout sum (the
// two health passes), plus fixed overhead.
func BudgetFor(def *labdef.Definition) time.Duration {
	total := smokeOverhead
	total += time.Duration(len(def.Build)) * bringup.DefaultBuildStepTimeout
	for _, gate := range def.Health {
		timeout := gate.Timeout
		if timeout <= 0 {
			timeout = labdef.DefaultGateTimeout
		}
		total += 2 * timeout
	}
	return total
}

// smoke runs the bring-up executor against the last written labdef, handing
// each failure to the author for a fix and a new write_labdef, up to
// MaxSmokeAttempts runs. A Ctrl-C during the prompt loop is recorded and
// honored after the pump, so the abort cannot be swallowed by the read.
func (s *session) smoke(ctx context.Context) error {
	draft := s.lastDraft()
	if draft == "" {
		_, _ = fmt.Fprintln(s.cfg.Out, "smoke: no labdef written yet; use /write first")
		return nil
	}
	if s.cfg.NewRunner == nil {
		_, _ = fmt.Fprintln(s.cfg.Out, "smoke: no substrate wired; /smoke is unavailable")
		return nil
	}
	runner, err := s.cfg.NewRunner(ctx, s.currentDef())
	if err != nil {
		_, _ = fmt.Fprintf(s.cfg.Out, "smoke: substrate: %v\n", err)
		return nil
	}
	var lastErr error
	for attempt := 1; attempt <= MaxSmokeAttempts; attempt++ {
		def := s.currentDef()
		if attempt > 1 {
			// Re-acquire so a drifted boot shape (network mode, allow
			// list, publish set) re-boots instead of replaying stale.
			runner, err = s.cfg.NewRunner(ctx, def)
			if err != nil {
				_, _ = fmt.Fprintf(s.cfg.Out, "smoke: substrate: %v\n", err)
				return nil
			}
		}
		runCtx, cancel := context.WithTimeout(ctx, BudgetFor(def))
		runner.SetDefinition(def)
		_, err := runner.Run(runCtx)
		cancel()
		if err == nil {
			_, _ = fmt.Fprintf(s.cfg.Out, "smoke: green on attempt %d\n", attempt)
			return nil
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		lastErr = err
		tail := runner.LogTail(stepName(err), smokeLogTailLines)
		kind := bringup.ClassifyFailure(err)
		_, _ = fmt.Fprintf(s.cfg.Out, "smoke: attempt %d failed (%s): %v\n", attempt, kind, err)
		if tail != "" {
			_, _ = fmt.Fprintf(s.cfg.Out, "smoke: step log tail:\n%s\n", tail)
		}
		s.gate.BeginStageB(kind)
		draft := s.lastDraft()
		s.pump(ctx, DiagPacket(attempt, err, tail, Assumptions(draft)))
		s.gate.EndStageB()
		if s.stopRequested() {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return errors.New("smoke interrupted")
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if s.lastDraft() == draft {
			// The stage B ask gate round is spent either way: a re-run of
			// /smoke after the author writes a new draft is the intended
			// path, replaying the identical definition would only burn it.
			_, _ = fmt.Fprintf(s.cfg.Out,
				"smoke: labdef unchanged after attempt %d; fix it with write_labdef, then run /smoke again\n", attempt)
			return nil
		}
	}
	return fmt.Errorf("still failing after %d attempts: %w", MaxSmokeAttempts, lastErr)
}

// stepName extracts the failed replay step from a bring-up error.
func stepName(err error) string {
	var stepErr *bringup.StepError
	if !errors.As(err, &stepErr) {
		return ""
	}
	return stepErr.Step
}

// DiagPacket renders the failure packet the author gets after a failed
// /smoke attempt: the failure kind from bringup.ClassifyFailure, the
// step, the log tail, and the assumptions still standing.
func DiagPacket(attempt int, err error, logTail string, assumptions []string) string {
	kind := bringup.ClassifyFailure(err)
	var b strings.Builder
	_, _ = fmt.Fprintf(&b, "## /smoke attempt %d failed\n\n- Step: %s\n- Failure kind: %s\n- Cause: %s\n\n",
		attempt, stepName(err), kind, err)
	switch kind {
	case bringup.FailureStart, bringup.FailureHealth:
		b.WriteString("You may spend this stage's one ask_user round on this failure, then fix.\n")
	case bringup.FailureWarmup:
		b.WriteString("Ask only when a secret or an external dependency is missing; otherwise fix.\n")
	default:
		_, _ = fmt.Fprintf(&b, "A %s failure never becomes a question: fix or report.\n", kind)
	}
	if len(assumptions) > 0 {
		b.WriteString("\nAssumptions still standing:\n")
		for _, a := range assumptions {
			_, _ = fmt.Fprintf(&b, "- %s\n", a)
		}
	}
	if logTail != "" {
		b.WriteString("\n### Step log tail\n\n```\n" + logTail + "\n```\n")
	}
	b.WriteString("\nFix the definition with write_labdef; the next attempt replays it from the top.")
	return b.String()
}
