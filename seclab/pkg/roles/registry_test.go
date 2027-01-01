package roles

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/go-appsec/sectool-agents/secagent/agent"
)

func TestRegistryToolDefs(t *testing.T) {
	t.Parallel()

	reg := NewRegistry()
	var called bool
	reg.Register(ToolLabState, "lab state", nil, func(ctx context.Context, args json.RawMessage) agent.ToolResult {
		called = true
		return agent.ToolResult{Text: "state"}
	})

	defs, err := reg.ToolDefs(WorkerRole, PhaseAutonomous, []string{ToolLabState})
	require.NoError(t, err)
	require.Len(t, defs, 1)
	assert.Equal(t, ToolLabState, defs[0].Name)
	assert.Equal(t, "lab state", defs[0].Description)

	res := defs[0].Handler(t.Context(), nil)
	assert.False(t, res.IsError)
	assert.True(t, called)
}

func TestRegistryToolDefsCarriesSchema(t *testing.T) {
	t.Parallel()

	schema := map[string]any{"type": "object", "properties": map[string]any{"x": map[string]any{"type": "string"}}}
	reg := NewRegistry()
	reg.Register(ToolLabState, "lab state", schema, func(ctx context.Context, args json.RawMessage) agent.ToolResult {
		return agent.ToolResult{Text: "state"}
	})

	// An allowed pair assembles with description and schema carried through.
	defs, err := reg.ToolDefs(WorkerRole, PhaseAutonomous, []string{ToolLabState})
	require.NoError(t, err)
	require.Len(t, defs, 1)
	assert.Equal(t, "lab state", defs[0].Description)
	assert.Equal(t, schema, defs[0].Schema)
	res := defs[0].Handler(t.Context(), nil)
	assert.False(t, res.IsError)

	// Assembly in a disallowed phase or role fails before any dispatch.
	_, err = reg.ToolDefs(WorkerRole, PhaseDirection, []string{ToolLabState})
	require.Error(t, err)
	_, err = reg.ToolDefs(DirectorRole, PhaseDirection, []string{ToolLabExec})
	require.Error(t, err)

	// An unregistered name fails assembly.
	_, err = reg.ToolDefs(WorkerRole, PhaseAutonomous, []string{ToolEndRun})
	require.Error(t, err)
}

func TestRegistryRegisterExternalKeepsSchema(t *testing.T) {
	t.Parallel()

	schema := map[string]any{"type": "object"}
	reg := NewRegistry()
	reg.RegisterExternal([]agent.ToolDef{{
		Name: SectoolPrefix + "proxy", Description: "proxy", Schema: schema,
		Handler: func(ctx context.Context, args json.RawMessage) agent.ToolResult { return agent.ToolResult{} },
	}})
	defs, err := reg.ToolDefs(WorkerRole, PhaseAutonomous, []string{SectoolPrefix + "proxy"})
	require.NoError(t, err)
	require.Len(t, defs, 1)
	assert.Equal(t, schema, defs[0].Schema)
	assert.Equal(t, "proxy", defs[0].Description)
}

func TestRegistryRejectsWrongRole(t *testing.T) {
	t.Parallel()

	reg := NewRegistry()
	reg.Register(ToolLabExec, "exec", nil, func(ctx context.Context, args json.RawMessage) agent.ToolResult {
		return agent.ToolResult{Text: "ran"}
	})

	// recon assembles lab_exec in its phase and the handler runs
	defs, err := reg.ToolDefs(ReconRole, PhaseRecon, []string{ToolLabExec})
	require.NoError(t, err)
	res := defs[0].Handler(t.Context(), nil)
	assert.False(t, res.IsError)

	// director-phase assembly of the same tool is refused up front
	_, err = reg.ToolDefs(DirectorRole, PhaseDirection, []string{ToolLabExec})
	assert.Error(t, err)
}

func TestRegistryUnknownTool(t *testing.T) {
	t.Parallel()

	reg := NewRegistry()
	_, err := reg.ToolDefs(WorkerRole, PhaseAutonomous, []string{"missing"})
	assert.ErrorContains(t, err, "no handler registered")
}

func TestRegistryReplace(t *testing.T) {
	t.Parallel()

	reg := NewRegistry()
	reg.Register(ToolLabState, "one", nil, func(ctx context.Context, args json.RawMessage) agent.ToolResult {
		return agent.ToolResult{Text: "one"}
	})
	reg.Register(ToolLabState, "two", nil, func(ctx context.Context, args json.RawMessage) agent.ToolResult {
		return agent.ToolResult{Text: "two"}
	})
	defs, err := reg.ToolDefs(WorkerRole, PhaseAutonomous, []string{ToolLabState})
	require.NoError(t, err)
	assert.Equal(t, "two", defs[0].Handler(t.Context(), nil).Text)
}

func TestRegistryGatesSectool(t *testing.T) {
	t.Parallel()

	reg := NewRegistry()
	reg.RegisterExternal([]agent.ToolDef{
		{Name: "mcp__sectool__replay_send", Handler: func(ctx context.Context, args json.RawMessage) agent.ToolResult {
			return agent.ToolResult{Text: "sent"}
		}},
		{Name: "mcp__sectool__crawl_start", Handler: func(ctx context.Context, args json.RawMessage) agent.ToolResult {
			return agent.ToolResult{Text: "started"}
		}},
	})

	// assembly refuses the send tool for recon outright
	_, err := reg.ToolDefs(ReconRole, PhaseRecon, []string{
		"mcp__sectool__replay_send", "mcp__sectool__crawl_start",
	})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "mcp__sectool__replay_send")

	defs, err := reg.ToolDefs(ReconRole, PhaseRecon, []string{"mcp__sectool__crawl_start"})
	require.NoError(t, err)
	require.Len(t, defs, 1)
	res := defs[0].Handler(t.Context(), nil)
	assert.False(t, res.IsError)
	assert.Equal(t, "started", res.Text)

	// a worker may hold the send tool, but only in the autonomous phase
	workerDefs, err := reg.ToolDefs(WorkerRole, PhaseAutonomous, []string{"mcp__sectool__replay_send"})
	require.NoError(t, err)
	require.Len(t, workerDefs, 1)
	assert.False(t, workerDefs[0].Handler(t.Context(), nil).IsError)
}

func TestToolsForRoleExpandsWildcards(t *testing.T) {
	t.Parallel()

	names := ToolsForRole(ReconRole, "mcp__sectool__crawl_start", "mcp__sectool__replay_send")
	assert.Contains(t, names, "mcp__sectool__crawl_start")
	assert.NotContains(t, names, "mcp__sectool__replay_send")

	// without registered names the wildcard rows expand to nothing, the
	// in-process list is unchanged
	plain := ToolsForRole(WorkerRole)
	assert.Contains(t, plain, ToolLabExec)
	assert.NotContains(t, plain, "mcp__sectool__x")
}
