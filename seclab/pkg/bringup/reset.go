package bringup

import (
	"context"

	"github.com/go-appsec/sectool-agents/seclab/pkg/shellx"
)

// stepReset returns the box to a clean slate before the replay: every
// vantage container and the previous compose project are removed and
// /lab/src and /lab/examples are wiped, so a warm-box replay (the
// author's /smoke loop) behaves like a fresh box. Tolerant of a fresh
// box where none of it exists.
func (e *Executor) stepReset(ctx context.Context, log *stepLog) (string, error) {
	// Stale vantage containers from an earlier replay hold the names
	// the fresh start would collide with.
	e.runTolerant(ctx, log, "docker ps -aq --filter label=seclab.role=vantage | xargs -r docker rm -f")
	// The previous compose project goes down with its volumes; a fresh
	// box has no /lab/src yet and the cd fails harmlessly.
	e.runTolerant(ctx, log, "cd /lab/src 2>/dev/null && docker compose -p "+shellx.Quote(e.Def.Start.Project)+" down -v --remove-orphans || true")
	if _, err := e.runSudo(ctx, log, "rm -rf /lab/src /lab/examples"); err != nil {
		return "", err
	}
	return "previous replay torn down, source wiped", nil
}
