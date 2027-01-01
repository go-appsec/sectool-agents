package loop

import (
	"context"
	"errors"
	"time"

	"github.com/go-appsec/sectool-agents/seclab/pkg/logx"
)

// PhaseRecover holds the optional hook for one-shot phase recovery.
type PhaseRecover struct {
	Compact func() // optional, runs between attempts
}

// turnHeartbeat is how long an LLM turn runs before the loop logs that
// it is still in progress, so a slow model is never mistaken for a hang.
var turnHeartbeat = 2 * time.Minute

// RunPhaseAttempt runs one phase attempt and, on a recoverable failure,
// compacts and retries once. Context errors pass through untouched.
// Each attempt emits a progress line every turnHeartbeat while running.
func RunPhaseAttempt[T any](ctx context.Context, attempt func(context.Context) (T, error),
	policy PhaseRecover, log logx.Logger, phase string) (T, error) {
	out, err := withHeartbeat(ctx, log, phase, attempt)
	if err == nil {
		return out, nil
	}
	if isCtxErr(err) {
		return out, err
	}
	logx.Emit(log, phase, "recover", map[string]any{"attempt": 1, "err": err.Error()})
	if policy.Compact != nil {
		policy.Compact()
	}
	out, err = withHeartbeat(ctx, log, phase, attempt)
	if err == nil {
		return out, nil
	}
	if isCtxErr(err) {
		return out, err
	}
	logx.Emit(log, phase, "retry exhausted", map[string]any{"err": err.Error()})
	return out, err
}

// withHeartbeat runs attempt, logging the elapsed time every
// turnHeartbeat until it returns. A turn shorter than the interval
// logs nothing.
func withHeartbeat[T any](ctx context.Context, log logx.Logger, phase string, attempt func(context.Context) (T, error)) (T, error) {
	done := make(chan struct{})
	start := time.Now()
	interval := turnHeartbeat
	go func() {
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-done:
				return
			case <-ticker.C:
				logx.Emit(log, phase, "turn in progress", map[string]any{"elapsed": time.Since(start).Round(time.Second).String()})
			}
		}
	}()
	out, err := attempt(ctx)
	close(done)
	return out, err
}

func isCtxErr(err error) bool {
	return errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded)
}
