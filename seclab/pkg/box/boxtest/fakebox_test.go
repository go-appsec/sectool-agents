package boxtest

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestComposeModelNilKeepsOldBehavior(t *testing.T) {
	t.Parallel()

	f := NewFakeBox()
	res, err := f.ExecSudo(t.Context(), "cd /lab/src && docker compose -f 'nope.yaml' up -d")
	require.NoError(t, err)
	assert.False(t, res.Failed())
}

func TestComposeModelGatesFilesServicesAndContainers(t *testing.T) {
	t.Parallel()

	f := NewFakeBox()
	m := NewComposeModel()
	m.Services["app"] = true
	m.Containers["seclab-vantage-client"] = true
	f.ComposeModel = m
	f.PushedFiles["/lab/src/compose.yaml"] = []byte("services: {}\n")

	// A -f file that was never pushed fails.
	res, err := f.ExecSudo(t.Context(), "cd /lab/src && docker compose -f 'nope.yaml' -p 'p' up -d")
	require.NoError(t, err)
	assert.True(t, res.Failed())
	assert.Contains(t, res.Stderr, "no such file: nope.yaml")

	// A registered in-box file passes without a push.
	m.RegisterFile("/lab/src/override.yaml")
	res, err = f.ExecSudo(t.Context(), "cd /lab/src && docker compose -f 'compose.yaml' -f 'override.yaml' -p 'p' ps --format json")
	require.NoError(t, err)
	assert.False(t, res.Failed())

	// An unknown service fails, a known one passes.
	res, err = f.ExecSudo(t.Context(), "cd /lab/src && docker compose -f 'compose.yaml' -p 'p' restart 'ghost'")
	require.NoError(t, err)
	assert.True(t, res.Failed())
	assert.Contains(t, res.Stderr, "no such service: ghost")

	res, err = f.ExecSudo(t.Context(), "cd /lab/src && docker compose -f 'compose.yaml' -p 'p' restart 'app'")
	require.NoError(t, err)
	assert.False(t, res.Failed())

	// An unknown container fails, a known one passes.
	res, err = f.ExecSudo(t.Context(), "docker logs --tail 10 'seclab-vantage-client'")
	require.NoError(t, err)
	assert.False(t, res.Failed())

	res, err = f.ExecSudo(t.Context(), "docker exec 'nope' sh -c 'id'")
	require.NoError(t, err)
	assert.True(t, res.Failed())
	assert.Contains(t, res.Stderr, "no such container: nope")

	// Unmodeled commands fall through untouched.
	res, err = f.ExecSudo(t.Context(), "find /lab/src -type f")
	require.NoError(t, err)
	assert.False(t, res.Failed())
}

func TestComposeModelNetworksAndNames(t *testing.T) {
	t.Parallel()

	f := NewFakeBox()
	f.ComposeModel = NewComposeModel()
	m := f.ComposeModel

	// inspect || create records the network and is idempotent.
	for i := 0; i < 2; i++ {
		res, err := f.ExecSudo(t.Context(),
			"docker network inspect 'edge' >/dev/null 2>&1 || docker network create edge")
		require.NoError(t, err)
		assert.False(t, res.Failed(), "run %d", i)
	}
	assert.True(t, m.Networks["edge"])

	// docker run records the name. A second run without rm collides.
	res, err := f.ExecSudo(t.Context(), "docker run -d --name 'seclab-vantage-client' curlimages/curl")
	require.NoError(t, err)
	assert.False(t, res.Failed())
	res, err = f.ExecSudo(t.Context(), "docker run -d --name 'seclab-vantage-client' curlimages/curl")
	require.NoError(t, err)
	assert.True(t, res.Failed())
	assert.Contains(t, res.Stderr, "already in use")

	// The tolerant rm prefix clears the name.
	res, err = f.ExecSudo(t.Context(),
		"docker rm -f 'seclab-vantage-client' 2>/dev/null || true; docker run -d --name 'seclab-vantage-client' curlimages/curl")
	require.NoError(t, err)
	assert.False(t, res.Failed())
}

func TestComposeModelPgrepTable(t *testing.T) {
	t.Parallel()

	f := NewFakeBox()
	f.ComposeModel = NewComposeModel()

	// dnsmasq is the box baseline. Sectool is absent until registered.
	res, err := f.Exec(t.Context(), "pgrep -x dnsmasq")
	require.NoError(t, err)
	assert.False(t, res.Failed())

	res, err = f.Exec(t.Context(), "pgrep -x sectool")
	require.NoError(t, err)
	assert.True(t, res.Failed(), "a self-matching pgrep cannot pass by accident")

	res, err = f.Exec(t.Context(), "pgrep -f 'sectool mcp'")
	require.NoError(t, err)
	assert.True(t, res.Failed())

	f.ComposeModel.Processes["sectool"] = true
	res, err = f.Exec(t.Context(), "pgrep -x sectool")
	require.NoError(t, err)
	assert.False(t, res.Failed())
}

func TestComposeModelDockerPs(t *testing.T) {
	t.Parallel()

	f := NewFakeBox()
	f.ComposeModel = NewComposeModel()
	res, err := f.ExecSudo(t.Context(),
		"docker ps -aq --filter label=seclab.role=vantage | xargs -r docker rm -f")
	require.NoError(t, err)
	assert.False(t, res.Failed())
	assert.Empty(t, res.Stdout)
}

func TestComposeModelComposeDown(t *testing.T) {
	t.Parallel()

	f := NewFakeBox()
	f.ComposeModel = NewComposeModel()
	f.PushedFiles["/lab/src/compose.yaml"] = []byte("services: {}\n")
	res, err := f.ExecSudo(t.Context(),
		"cd /lab/src && docker compose -f 'compose.yaml' -p 'myapp' down -v --remove-orphans || true")
	require.NoError(t, err)
	assert.False(t, res.Failed())
}

func TestComposeModelScriptFuncWins(t *testing.T) {
	t.Parallel()

	f := NewFakeBox()
	f.ComposeModel = NewComposeModel()
	f.ScriptFunc = func(cmd string) (ScriptedExec, bool) {
		if cmd == "docker logs 'nope'" {
			return ScriptedExec{Stdout: "scripted"}, true
		}
		return ScriptedExec{}, false
	}
	res, err := f.ExecSudo(t.Context(), "docker logs 'nope'")
	require.NoError(t, err)
	assert.Equal(t, "scripted", res.Stdout)
	assert.False(t, res.Failed())
}
