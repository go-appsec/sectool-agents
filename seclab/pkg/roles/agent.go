package roles

import (
	"context"

	"github.com/go-appsec/sectool-agents/secagent/agent"
)

// Agent is the subset of secagent's agent.Agent a role drives: queued
// queries, bounded drains, a tool set, interruption, and teardown. Roles
// depend on this so the lab's loop, verifier, and author stay decoupled
// from the orchestrator-side history and compaction surface.
type Agent interface {
	Query(content string)
	Drain(ctx context.Context) (agent.TurnSummary, error)
	DrainBounded(ctx context.Context, maxRounds int) (agent.TurnSummary, error)
	Interrupt()
	SetTools(defs []agent.ToolDef)
	Close() error
}

// Every secagent agent satisfies the role contract.
var _ Agent = (agent.Agent)(nil)
