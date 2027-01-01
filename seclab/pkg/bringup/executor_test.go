package bringup

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/go-appsec/sectool-agents/seclab/pkg/box"
	"github.com/go-appsec/sectool-agents/seclab/pkg/labdef"
	"github.com/go-appsec/sectool-agents/seclab/pkg/operator"
	"github.com/go-appsec/sectool-agents/seclab/pkg/runstate"
)

func TestExecutorRunEndToEnd(t *testing.T) {
	t.Parallel()

	env := newTestEnv(t, nil)
	result := env.runExec(t)

	// Every step ran and recorded ok (skips only where nothing to do).
	statuses := stepStatuses(t, env.runDir)
	assert.Equal(t, runstate.StepOK, wantStepStatus(t, statuses, "substrate"))
	assert.Equal(t, runstate.StepOK, wantStepStatus(t, statuses, "policy-warm"))
	assert.Equal(t, runstate.StepOK, wantStepStatus(t, statuses, "source"))
	assert.Equal(t, runstate.StepOK, wantStepStatus(t, statuses, "build"))
	assert.Equal(t, runstate.StepOK, wantStepStatus(t, statuses, "pull-images"))
	assert.Equal(t, runstate.StepOK, wantStepStatus(t, statuses, "policy-cut"))
	assert.Equal(t, runstate.StepOK, wantStepStatus(t, statuses, "networks"))
	assert.Equal(t, runstate.StepOK, wantStepStatus(t, statuses, "resolver-oast"))
	assert.Equal(t, runstate.StepOK, wantStepStatus(t, statuses, "vantages"))
	assert.Equal(t, runstate.StepOK, wantStepStatus(t, statuses, "start"))
	assert.Equal(t, runstate.StepOK, wantStepStatus(t, statuses, "publish"))
	assert.Equal(t, runstate.StepOK, wantStepStatus(t, statuses, "health-pre"))
	assert.Equal(t, runstate.StepOK, wantStepStatus(t, statuses, "accounts"))
	assert.Equal(t, runstate.StepOK, wantStepStatus(t, statuses, "health"))
	assert.Equal(t, runstate.StepOK, wantStepStatus(t, statuses, "baseline"))

	// The result carries the variant, publish mappings, and baseline path.
	assert.NotEmpty(t, result.Variant)
	assert.Equal(t, env.ex.State.Variant, result.Variant)
	require.Len(t, result.Published, 1)
	assert.Equal(t, env.listener.Addr().String(), "127.0.0.1:"+strconv.Itoa(result.Published[0].HostPort))
	assert.FileExists(t, result.BaselinePath)

	// Step transcripts landed in evidence.
	for _, step := range []string{"substrate", "build", "health", "baseline"} {
		assert.FileExists(t, filepath.Join(env.runDir, "evidence", "bringup", step+".log"), step)
	}
}

func TestExecutorRunRecordsCredentials(t *testing.T) {
	t.Parallel()

	env := newTestEnv(t, nil)
	env.runExec(t)

	state, err := runstate.LoadRun(env.runDir)
	require.NoError(t, err)
	assert.Equal(t, map[string]string{"user": "admin", "password": "secret"}, state.Credentials["admin"])
}

func TestExecutorRunAppliesOnlyBaselineIntentional(t *testing.T) {
	t.Parallel()

	env := newTestEnv(t, nil)
	env.runExec(t)

	// The weakening entry is a ledger seed but never applied by bring-up.
	ledger, err := runstate.LoadLedger(env.runDir)
	require.NoError(t, err)
	ids := ledger.ActiveIDs()
	assert.Contains(t, ids, "debug-flag")
	assert.NotContains(t, ids, "weakened-auth")

	// The baseline override carries the env and the compose up applied it.
	override := env.stagedFile(t, "/lab/src/seclab-baseline.yaml")
	assert.Contains(t, override, "APP_DEBUG")
	assert.Contains(t, override, "true")

	var upCalls int
	for _, rec := range env.fb.ExecRecords() {
		if strings.Contains(rec, "up -d --no-deps") {
			upCalls++
		}
	}
	assert.Equal(t, 1, upCalls, "baseline env applied exactly once")
}

func TestExecutorRunWritesSectoolConfig(t *testing.T) {
	t.Parallel()

	env := newTestEnv(t, nil)
	env.runExec(t)

	config := env.stagedFile(t, "/lab/sectool.json")
	assert.Contains(t, config, "interactsh_server_url")
	assert.Contains(t, config, "http://172.21.0.5:80", "points at the in-box OAST server")
	assert.Contains(t, config, "mcp_port")
	assert.Contains(t, config, "proxy_port")

	// The resolver config carries the stub zone and the docker dns servers.
	dnsmasq := env.stagedFile(t, "/etc/dnsmasq.d/seclab.conf")
	assert.Contains(t, dnsmasq, "address=/oast.lab/172.21.0.5")
	assert.Contains(t, dnsmasq, "listen-address=172.20.0.1")
	assert.Contains(t, dnsmasq, "server=10.0.2.3")

	daemon := env.stagedFile(t, "/etc/docker/daemon.json")
	assert.Contains(t, daemon, "172.20.0.1")
}

func TestExecutorRunPublicOASTOmitsStub(t *testing.T) {
	t.Parallel()

	env := newTestEnv(t, func(def *labdef.Definition) {
		// Public OAST requires open mode.
		def.Network.Mode = labdef.NetOpen
		def.OAST.Mode = labdef.OASTPublic
	})
	env.ex.OAST.InBox = false
	env.runExec(t)

	dnsmasq := env.stagedFile(t, "/etc/dnsmasq.d/seclab.conf")
	assert.NotContains(t, dnsmasq, "address=/")

	config := env.stagedFile(t, "/lab/sectool.json")
	assert.NotContains(t, config, "interactsh_server_url")
}

func TestExecutorRunBuildFailure(t *testing.T) {
	t.Parallel()

	env := newTestEnv(t, nil)
	env.fake.failCommands = []string{"make deps"}

	_, err := env.ex.Run(t.Context())
	require.Error(t, err)
	assert.Contains(t, err.Error(), "build")
	assert.Equal(t, FailureWarmup, ClassifyFailure(err))

	// The failed step is recorded and earlier steps are kept.
	statuses := stepStatuses(t, env.runDir)
	assert.Equal(t, runstate.StepFailed, wantStepStatus(t, statuses, "build"))
	assert.Equal(t, runstate.StepOK, wantStepStatus(t, statuses, "source"))

	// The evidence poll loop never started, stop is safe anyway.
	env.ex.StopEvidence()
}

func TestExecutorRunComposeFailure(t *testing.T) {
	t.Parallel()

	env := newTestEnv(t, nil)
	env.fake.failCommands = []string{"up -d --wait"}

	_, err := env.ex.Run(t.Context())
	require.Error(t, err)
	assert.Contains(t, err.Error(), "start")
	assert.Equal(t, FailureStart, ClassifyFailure(err))

	statuses := stepStatuses(t, env.runDir)
	assert.Equal(t, runstate.StepFailed, wantStepStatus(t, statuses, "start"))
}

func TestExecutorRunHealthRedFailsWithDiagnostics(t *testing.T) {
	t.Parallel()

	env := newTestEnv(t, func(def *labdef.Definition) {
		for i := range def.Health {
			def.Health[i].Timeout = 100 * time.Millisecond
		}
	})
	env.fake.healthStatus = "500"

	_, err := env.ex.Run(t.Context())
	require.Error(t, err)
	assert.Contains(t, err.Error(), "health gate")
	assert.Contains(t, err.Error(), "500")
	assert.Equal(t, FailureHealth, ClassifyFailure(err))

	// The red gate pulled the vantage and compose logs for diagnosis.
	transcript, err := os.ReadFile(filepath.Join(env.runDir, "evidence", "bringup", "health-pre.log"))
	require.NoError(t, err)
	assert.Contains(t, string(transcript), "diagnostics")
	assert.Contains(t, string(transcript), "docker logs --tail 100")
	assert.Contains(t, string(transcript), "logs --tail 100")

	statuses := stepStatuses(t, env.runDir)
	assert.Equal(t, runstate.StepFailed, wantStepStatus(t, statuses, "health-pre"))
}

func TestExecutorRunAccountServiceMissing(t *testing.T) {
	t.Parallel()

	env := newTestEnv(t, nil)
	env.fake.composeServices = map[string]string{"web": "myapp:latest"}

	_, err := env.ex.Run(t.Context())
	require.Error(t, err)
	assert.Contains(t, err.Error(), "not in the compose file")
}

func TestExecutorRunEvidencePollerStreams(t *testing.T) {
	t.Parallel()

	env := newTestEnv(t, nil)
	env.ex.EvidenceInterval = 20 * time.Millisecond
	env.runExec(t)

	// Poller runs after green, wait for the sectool log to land
	logPath := filepath.Join(env.runDir, "evidence", "sectool.log")
	require.Eventually(t, func() bool {
		_, err := os.Stat(logPath)
		return err == nil
	}, 2*time.Second, 5*time.Millisecond)
	env.ex.StopEvidence()
}

func TestExecutorRecreateReplaysAndReappliesLedger(t *testing.T) {
	t.Parallel()

	env := newTestEnv(t, nil)
	env.runExec(t)
	firstRun := env.fb.ExecRecords()

	// A runtime entry the operator would have applied since green.
	env.ex.Ledger.Append(runstate.Entry{
		ID: "runtime-flag", Tier: "weakening", Description: "runtime",
		Scope: "app", Op: "set_env", Env: map[string]string{"RUNTIME": "1"}, Active: true,
	})
	require.NoError(t, env.ex.Ledger.Save())

	// Same wiring as the CLI, the real operator over the same fake box
	opEx := &operator.Executor{Box: env.fb, Ledger: env.ex.Ledger, Project: env.ex.Def.Start.Project}
	env.ex.ReapplyMutations = opEx.ReapplyMutations

	require.NoError(t, env.ex.Recreate(t.Context()))
	assert.Equal(t, 1, env.recreates, "the recreate routed through the hook")

	// The replay runs the same step sequence from the top.
	secondRun := env.fb.ExecRecords()
	require.Greater(t, len(secondRun), len(firstRun))
	assert.Equal(t, firstRun, secondRun[:len(firstRun)])

	// Runtime entry re-applied once, baseline entry not applied twice
	ledger, err := runstate.LoadLedger(env.runDir)
	require.NoError(t, err)
	assert.Contains(t, ledger.ActiveIDs(), "runtime-flag")

	var runtimeUps int
	for _, rec := range secondRun[len(firstRun):] {
		if strings.Contains(rec, "up -d --no-deps") {
			runtimeUps++
		}
	}
	assert.Equal(t, 2, runtimeUps, "baseline replay plus the runtime entry re-apply")

	// The stored baseline file survived the recreate untouched.
	stored, err := LoadBaseline(env.runDir)
	require.NoError(t, err)
	assert.NotEmpty(t, stored.Containers)
	assert.Equal(t, string(env.ex.Def.Network.Mode), stored.NetworkMode)
}

func TestExecutorReverify(t *testing.T) {
	t.Parallel()

	env := newTestEnv(t, nil)
	env.runExec(t)
	policies := len(env.fb.NetPolicies)

	// The cut ruleset re-applies and the binaries still hash to bring-up's record.
	require.NoError(t, env.ex.Reverify(t.Context()))
	require.Len(t, env.fb.NetPolicies, policies+1)
	assert.Equal(t, box.NetCut, env.fb.NetPolicies[len(env.fb.NetPolicies)-1].Phase)
	assert.Contains(t, strings.Join(env.fb.ExecRecords(), "\n"), "sha256sum /usr/local/bin/sectool /usr/local/bin/interactsh-srv")

	// A binary swapped since bring-up fails the re-verify.
	env.fake.digestOutput = "ccc333  /usr/local/bin/sectool\nbbb222  /usr/local/bin/interactsh-srv\n"
	err := env.ex.Reverify(t.Context())
	require.Error(t, err)
	assert.Contains(t, err.Error(), "sectool digest changed")
}

func TestExecutorRecreateRequiresHook(t *testing.T) {
	t.Parallel()

	env := newTestEnv(t, nil)
	env.ex.RecreateBox = nil
	err := env.ex.Recreate(t.Context())
	require.Error(t, err)
	assert.ErrorIs(t, err, errRecreateHook)
}

func TestExecutorRunRequiresFields(t *testing.T) {
	t.Parallel()

	env := newTestEnv(t, nil)
	env.ex.Box = nil
	_, err := env.ex.Run(t.Context())
	require.Error(t, err)
}

func TestExecutorRunTwiceIsIdempotent(t *testing.T) {
	t.Parallel()

	env := newTestEnv(t, nil)
	env.runExec(t)
	firstRun := env.fb.ExecRecords()

	// Re-run without recreate, networks and vantages are re-entrant
	_, err := env.ex.replay(t.Context(), false)
	require.NoError(t, err)

	secondRun := env.fb.ExecRecords()
	require.Greater(t, len(secondRun), len(firstRun))
	assert.Equal(t, firstRun, secondRun[:len(firstRun)])
}

func TestBaselineEnvBeforeStart(t *testing.T) {
	t.Parallel()

	env := newTestEnv(t, func(def *labdef.Definition) {
		def.Intentional = []labdef.Intentional{{
			ID:          "baseline-env",
			Tier:        labdef.TierBaseline,
			Description: "seed flag",
			Apply:       labdef.Apply{Op: operator.OpSetEnv, Service: "app", Env: map[string]string{"SEED": "1"}},
		}}
	})

	_, err := env.ex.Run(t.Context())
	require.NoError(t, err)

	// Baseline env must precede start, whose compose up already
	// includes the override file
	records := env.fb.ExecRecords()
	baselineIdx, startIdx := -1, -1
	for i, rec := range records {
		if strings.Contains(rec, "install -m") && strings.Contains(rec, baselineOverrideFile) && baselineIdx == -1 {
			baselineIdx = i
		}
		if strings.Contains(rec, "up -d --wait") && startIdx == -1 {
			startIdx = i
		}
	}
	require.NotEqual(t, -1, baselineIdx)
	require.NotEqual(t, -1, startIdx)
	assert.Less(t, baselineIdx, startIdx, "baseline env renders before the start compose up")
	assert.Contains(t, records[startIdx], baselineOverrideFile,
		"start's compose up already carries the baseline override")
}

func TestTailLines(t *testing.T) {
	t.Parallel()
	assert.Equal(t, "3\n4", tailLines("1\n2\n3\n4\n", 2))
	assert.Equal(t, "1\n2", tailLines("1\n2", 5))
	assert.Empty(t, tailLines("", 5))
}

func TestStepLogTail(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	assert.Empty(t, StepLogTail(dir, "health", 10))
	assert.Empty(t, StepLogTail(dir, "", 10))
	stepDir := filepath.Join(dir, "evidence", "bringup")
	require.NoError(t, os.MkdirAll(stepDir, 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(stepDir, "health.log"), []byte("1\n2\n3\n"), 0o644))
	assert.Equal(t, "2\n3", StepLogTail(dir, "health", 2))
	assert.Equal(t, "1\n2\n3", StepLogTail(dir, "health", 0), "a non-positive count uses the default")
}
