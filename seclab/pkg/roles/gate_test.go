package roles

import (
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestGateAllowTable(t *testing.T) {
	t.Parallel()

	allPhases := []Phase{PhaseRecon, PhaseAutonomous, PhaseVerification, PhaseDirection}
	cases := []struct {
		role  string
		phase Phase
		tools []string
	}{
		{ReconRole, PhaseRecon, []string{
			ToolLabExec, ToolLabLogs, ToolLabState, ToolLabReadSource,
			ToolReadLabdef, ToolWriteReconSummary,
		}},
		{WorkerRole, PhaseAutonomous, []string{
			ToolLabExec, ToolLabLogs, ToolLabState,
			ToolReadLabdef, ToolRequestMutation, ToolReportCandidate,
		}},
		{VerifierRole, PhaseVerification, []string{
			ToolLabExec, ToolLabLogs, ToolLabState, ToolLabReadSource,
			ToolReadLabdef, ToolRequestCleanReproduce, ToolFileFinding,
			ToolDismissCandidate, ToolVerificationDone,
		}},
		{DirectorRole, PhaseDirection, []string{
			ToolLabState, ToolReadLabdef, ToolDecideWorker, ToolPlanWorkers,
			ToolQueueMutation, ToolDirectionDone, ToolEndRun,
		}},
	}

	allowed := map[string]bool{}
	for _, c := range cases {
		for _, tool := range c.tools {
			allowed[key(c.role, c.phase, tool)] = true
			require.NoError(t, Allow(c.role, c.phase, tool), key(c.role, c.phase, tool))
		}
	}

	// sectool MCP namespace expectations.
	assert.NoError(t, Allow(WorkerRole, PhaseAutonomous, SectoolPrefix+"replay_send"))
	assert.NoError(t, Allow(VerifierRole, PhaseVerification, SectoolPrefix+"request_send"))
	assert.NoError(t, Allow(ReconRole, PhaseRecon, SectoolPrefix+"crawl_start"))
	require.Error(t, Allow(ReconRole, PhaseRecon, SectoolPrefix+"replay_send"), "recon is crawl only")

	// every unlisted (role, phase, tool) combination is denied, tools under
	// a wildcard rule the role holds in that phase are implicitly allowed
	for _, role := range []string{ReconRole, WorkerRole, VerifierRole, DirectorRole} {
		for _, phase := range allPhases {
			for _, tool := range []string{
				ToolLabExec, ToolLabLogs, ToolLabState, ToolLabReadSource,
				ToolReadLabdef, ToolRequestMutation,
				ToolReportCandidate, ToolRequestCleanReproduce, ToolFileFinding,
				ToolDismissCandidate, ToolVerificationDone, ToolWriteReconSummary,
				ToolDecideWorker, ToolPlanWorkers, ToolQueueMutation,
				ToolDirectionDone, ToolEndRun,
				SectoolPrefix + "replay_send", SectoolPrefix + "crawl_start",
			} {
				if allowed[key(role, phase, tool)] || wildcardCovered(role, phase, tool) {
					continue
				}
				require.Error(t, Allow(role, phase, tool), key(role, phase, tool))
			}
		}
	}
}

// wildcardCovered reports whether the gate table has a wildcard rule for
// role/phase whose pattern covers tool.
func wildcardCovered(role string, phase Phase, tool string) bool {
	for _, r := range gateTable {
		if r.role != role || !slices.Contains(r.phases, phase) {
			continue
		}
		if suffix, ok := strings.CutSuffix(r.tool, "*"); ok && strings.HasPrefix(tool, suffix) {
			return true
		}
	}
	return false
}

func TestGateWrongPhase(t *testing.T) {
	t.Parallel()

	// allowed tools in the wrong phase are denied with a phase-specific reason
	err := Allow(WorkerRole, PhaseVerification, ToolReportCandidate)
	require.ErrorContains(t, err, "phase verification")

	err = Allow(VerifierRole, PhaseAutonomous, ToolFileFinding)
	require.ErrorContains(t, err, "phase autonomous")

	err = Allow(ReconRole, PhaseVerification, ToolLabExec)
	require.ErrorContains(t, err, "phase verification")
}

func TestGateUnknownRoleAndTool(t *testing.T) {
	t.Parallel()

	require.Error(t, Allow("author", PhaseRecon, ToolLabExec))
	require.Error(t, Allow(WorkerRole, PhaseAutonomous, "nonexistent_tool"))
}

func TestPhaseString(t *testing.T) {
	t.Parallel()

	assert.Equal(t, "recon", PhaseRecon.String())
	assert.Equal(t, "operator_drain", PhaseOperatorDrain.String())
	assert.Equal(t, "unknown", Phase(99).String())
}

func key(role string, phase Phase, tool string) string {
	return role + "/" + phase.String() + "/" + tool
}
