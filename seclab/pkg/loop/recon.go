package loop

import (
	"context"
	"fmt"
	"os"
	"path/filepath"

	"github.com/go-appsec/sectool-agents/secagent/agent"
	"github.com/go-appsec/sectool-agents/seclab/pkg/labtools"
	"github.com/go-appsec/sectool-agents/seclab/pkg/logx"
	"github.com/go-appsec/sectool-agents/seclab/pkg/prompts"
	"github.com/go-appsec/sectool-agents/seclab/pkg/roles"
)

// runRecon drives the white-box recon phase: bounded turns, no
// candidates, recon.md written through the lab tool.
func (c *Controller) runRecon(ctx context.Context) error {
	a, err := c.deps.NewRecon()
	if err != nil {
		return err
	}
	defer func() { _ = a.Close() }()

	// The refresh binds the recon crawl defs, so it must run before the
	// tool set assembles: the defs ride the registry bind. Without the
	// in-box server recon has no crawl surface, so the run fails here
	// rather than testing blind.
	if err := c.refreshSectool(ctx); err != nil {
		return fmt.Errorf("recon: sectool MCP unreachable: %w", err)
	}
	tools, err := c.bind(labtools.Activation{Role: roles.ReconRole}, roles.PhaseRecon)
	if err != nil {
		return err
	}
	a.SetTools(tools)
	a.Query(c.labContext(0))

	dctx, cancel := context.WithCancel(ctx)
	c.sd.BindSubstep(cancel)
	summary, err := RunPhaseAttempt(dctx, func(dctx context.Context) (agent.TurnSummary, error) {
		return a.DrainBounded(dctx, c.budgets.ReconTurns)
	}, PhaseRecover{Compact: func() { a.Query(prompts.RecoverNudge) }}, c.deps.Log, "recon")
	cancel()
	if c.sd.Phase() >= ShutdownFinishSubstep {
		c.narrate("shutdown", "shutdown: recon cut, ending the run")
		return nil
	}

	if ctx.Err() == nil && c.sd.Phase() < ShutdownFinishSubstep {
		// Recon holds box exec, so re-check the boundary before testing
		// inherits the lab: a broken ruleset or swapped binary ends the run
		if verr := c.deps.BringUp.Reverify(ctx); verr != nil {
			return fmt.Errorf("recon: boundary re-verify failed: %w", verr)
		}
		c.narrate("recon", "nft ruleset and tool binaries re-verified")
	}

	fields := map[string]any{"turns": len(summary.ToolCalls), "tool_calls": len(summary.ToolCalls)}
	if err != nil {
		fields["err"] = err.Error()
	}
	logx.Emit(c.deps.Log, "recon", "complete", fields)
	if err != nil && ctx.Err() == nil {
		c.narrate("recon", "recon activation failed; continuing without a summary")
		return nil
	}
	// The recon summary lands via write_recon_summary, read back from the
	// run directory for the context block.
	c.reconSummary = c.readRecon()
	c.narrate("recon", fmt.Sprintf("recon summary captured (%d chars)", len(c.reconSummary)))
	return nil
}

// readRecon reads recon.md from the run directory, empty when recon did not
// write one.
func (c *Controller) readRecon() string {
	raw, err := os.ReadFile(filepath.Join(c.deps.Run.Dir(), "recon.md"))
	if err != nil {
		return ""
	}
	return string(raw)
}
