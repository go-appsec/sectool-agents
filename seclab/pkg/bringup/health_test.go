package bringup

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/go-appsec/sectool-agents/seclab/pkg/box"
	"github.com/go-appsec/sectool-agents/seclab/pkg/labdef"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestHealthGateHTTPGreen(t *testing.T) {
	t.Parallel()

	env := newTestEnv(t, nil)
	gate := env.def.Health[0]

	result := env.ex.runGate(t.Context(), &stepLog{}, gate)
	assert.True(t, result.OK)
	assert.Contains(t, result.Detail, "200")

	var probe string
	for _, rec := range env.fb.ExecRecords() {
		if strings.Contains(rec, "curl -s -o /dev/null -w '%{http_code}'") {
			probe = rec
		}
	}
	require.NotEmpty(t, probe)
	assert.Contains(t, probe, "docker exec 'seclab-vantage-client'")
	assert.Contains(t, probe, "'http://app:8080/healthz'", "the gate evaluates through the vantage container")
}

func TestHealthGateRedOnWrongStatus(t *testing.T) {
	t.Parallel()

	env := newTestEnv(t, nil)
	env.fake.healthStatus = "404"
	gate := env.def.Health[0]
	gate.Timeout = 100 * time.Millisecond

	result := env.ex.runGate(t.Context(), &stepLog{}, gate)
	assert.False(t, result.OK)
	assert.Contains(t, result.Detail, "404")
	assert.Contains(t, result.Detail, "timeout")
}

func TestHealthGateRedOnTimeout(t *testing.T) {
	t.Parallel()

	env := newTestEnv(t, nil)
	env.fake.healthStatus = "503"
	env.def.Health[0].Timeout = 50 * time.Millisecond

	result := env.ex.runGate(t.Context(), &stepLog{}, env.def.Health[0])
	assert.False(t, result.OK)
}

func TestHealthGateScriptExitZero(t *testing.T) {
	t.Parallel()

	env := newTestEnv(t, nil)
	gate := env.def.Health[1]

	result := env.ex.runGate(t.Context(), &stepLog{}, gate)
	assert.True(t, result.OK)

	var script string
	for _, rec := range env.fb.ExecRecords() {
		if strings.Contains(rec, "docker cp") {
			script = rec
		}
	}
	require.NotEmpty(t, script)
	assert.Contains(t, script, "'/lab/src/scripts/check-login.sh'")
	assert.Contains(t, script, "sh /tmp/seclab-gate.sh")
}

func TestHealthGateScriptNonZeroFails(t *testing.T) {
	t.Parallel()

	env := newTestEnv(t, nil)
	env.fake.scriptExit = 7
	env.def.Health[1].Timeout = 80 * time.Millisecond

	result := env.ex.runGate(t.Context(), &stepLog{}, env.def.Health[1])
	assert.False(t, result.OK)
}

func TestHealthTwoPassOrdering(t *testing.T) {
	t.Parallel()

	env := newTestEnv(t, nil)
	_, err := env.ex.stepHealthPre(t.Context(), &stepLog{})
	require.NoError(t, err)
	_, err = env.ex.stepHealth(t.Context(), &stepLog{})
	require.NoError(t, err)

	// The http gate runs in both passes, hence two probes
	var curlProbes int
	for _, rec := range env.fb.ExecRecords() {
		if strings.Contains(rec, "curl -s -o /dev/null") {
			curlProbes++
		}
	}
	assert.Equal(t, 2, curlProbes, "http gate evaluated in both passes")
}

func TestHealthPreSkippedWithoutAccounts(t *testing.T) {
	t.Parallel()

	env := newTestEnv(t, func(def *labdef.Definition) {
		def.Accounts = nil
	})
	_, err := env.ex.stepHealthPre(t.Context(), &stepLog{})
	require.ErrorIs(t, err, errSkipped)
}

func TestHealthRunGatesFailsFirstRed(t *testing.T) {
	t.Parallel()

	env := newTestEnv(t, nil)
	env.fake.healthStatus = "500"
	env.def.Health[0].Timeout = 60 * time.Millisecond

	err := env.ex.runGates(t.Context(), &stepLog{}, env.def.Health)
	require.Error(t, err)
	assert.Contains(t, err.Error(), `health gate "http-up"`)
}

func TestHealthDiagnosticsLandInTranscript(t *testing.T) {
	t.Parallel()

	env := newTestEnv(t, nil)
	env.fake.healthStatus = "500"
	env.def.Health[0].Timeout = 60 * time.Millisecond

	log := &stepLog{}
	err := env.ex.runGates(t.Context(), log, env.def.Health[:1])
	require.Error(t, err)

	transcript := string(log.Bytes())
	assert.Contains(t, transcript, "docker logs --tail 100 'seclab-vantage-client'")
	assert.Contains(t, transcript, "logs --tail 100", "compose project logs are included")
}

func TestHealthGateSubSecondTimeout(t *testing.T) {
	t.Parallel()

	env := newTestEnv(t, nil)
	gate := env.def.Health[0]
	gate.HTTP.Timeout = 300 * time.Millisecond
	gate.Timeout = 150 * time.Millisecond
	env.fake.healthStatus = "503"

	result := env.ex.runGate(t.Context(), &stepLog{}, gate)
	assert.False(t, result.OK)

	// --max-time clamped to one second, sub-second timeouts cannot hang
	var probe string
	for _, rec := range env.fb.ExecRecords() {
		if strings.Contains(rec, "curl -s -o /dev/null") {
			probe = rec
		}
	}
	require.NotEmpty(t, probe)
	assert.Contains(t, probe, "--max-time 1")
}

func TestScriptGateHonorsTimeout(t *testing.T) {
	t.Parallel()

	env := newTestEnv(t, nil)
	env.ex.PollInterval = time.Millisecond

	// Blocking exec, runGate must bound each probe so the gate returns
	gate := env.def.Health[0]
	gate.HTTP = nil
	gate.Script = "./scripts/check-login.sh"
	gate.Timeout = 100 * time.Millisecond

	release := make(chan struct{})
	t.Cleanup(func() { close(release) })
	env.ex.Box = blockingExecBox{next: env.ex.Box, release: release, match: "docker exec"}

	done := make(chan GateResult, 1)
	go func() {
		done <- env.ex.runGate(t.Context(), &stepLog{}, gate)
	}()
	select {
	case result := <-done:
		assert.False(t, result.OK)
		assert.Contains(t, result.Detail, "timeout")
	case <-time.After(5 * time.Second):
		t.Fatal("script gate did not honor its timeout")
	}
}

// blockingExecBox delegates to a BoxAPI but blocks matching execs on
// ctx.Done or release, simulating a hung remote command.
type blockingExecBox struct {
	next    box.BoxAPI
	release <-chan struct{}
	match   string
}

func (b blockingExecBox) Exec(ctx context.Context, cmd string) (box.ExecResult, error) {
	return b.block(ctx, cmd, func() (box.ExecResult, error) { return b.next.Exec(ctx, cmd) })
}

func (b blockingExecBox) ExecSudo(ctx context.Context, cmd string) (box.ExecResult, error) {
	return b.block(ctx, cmd, func() (box.ExecResult, error) { return b.next.ExecSudo(ctx, cmd) })
}

func (b blockingExecBox) block(ctx context.Context, cmd string, next func() (box.ExecResult, error)) (box.ExecResult, error) {
	if strings.Contains(cmd, b.match) {
		select {
		case <-b.release:
			return box.ExecResult{}, nil
		case <-ctx.Done():
			return box.ExecResult{}, ctx.Err()
		}
	}
	return next()
}

func (b blockingExecBox) PushFile(ctx context.Context, local, remote string, mode uint32) error {
	return b.next.PushFile(ctx, local, remote, mode)
}

func (b blockingExecBox) PullFile(ctx context.Context, remote, local string) error {
	return b.next.PullFile(ctx, remote, local)
}

func (b blockingExecBox) Forward(ctx context.Context, guestAddr string, guestPort int) (int, error) {
	return b.next.Forward(ctx, guestAddr, guestPort)
}

func (b blockingExecBox) CloseForward(localPort int) error {
	return b.next.CloseForward(localPort)
}

func (b blockingExecBox) ApplyNetPolicy(ctx context.Context, p box.NetPolicy) error {
	return b.next.ApplyNetPolicy(ctx, p)
}
