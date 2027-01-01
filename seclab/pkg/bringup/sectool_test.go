package bringup

import (
	"strings"
	"testing"
	"time"

	"github.com/go-appsec/sectool-agents/seclab/pkg/box"
	"github.com/go-appsec/sectool-agents/seclab/pkg/box/boxtest"
	"github.com/go-appsec/sectool-agents/seclab/pkg/labdef"
	"github.com/go-appsec/sectool-agents/seclab/pkg/oast"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRenderSectoolConfigWithInBoxOAST(t *testing.T) {
	t.Parallel()

	cfg := DefaultSectoolConfig()
	out, err := RenderSectoolConfig(cfg, "http://172.21.0.5:80")
	require.NoError(t, err)

	content := string(out)
	assert.Contains(t, content, `"interactsh_server_url":"http://172.21.0.5:80"`)
	assert.Contains(t, content, `"mcp_port":8877`)
	assert.Contains(t, content, `"proxy_port":8878`)
}

func TestRenderSectoolConfigPublicOAST(t *testing.T) {
	t.Parallel()

	out, err := RenderSectoolConfig(DefaultSectoolConfig(), "")
	require.NoError(t, err)
	assert.NotContains(t, string(out), "interactsh_server_url", "public mode keeps sectool's default")
}

func TestOASTNetworksFollowLabdef(t *testing.T) {
	t.Parallel()

	env := newTestEnv(t, func(def *labdef.Definition) {
		def.Networks = map[string]labdef.Network{"edge": {}}
	})
	require.NoError(t, env.ex.fillDefaults())

	// OAST attaches to the tooling network plus the labdef networks,
	// the stub-zone IP comes from the last attachment
	assert.Equal(t, []string{"tooling", "edge"}, env.ex.OAST.Networks)
	assert.Equal(t, "edge", env.ex.OAST.AppNetwork())

	connects := env.ex.OAST.ConnectCommands()
	require.Len(t, connects, 1)
	assert.Equal(t, "docker network connect 'edge' 'seclab-oast'", connects[0])
}

func TestSectoolLaunch(t *testing.T) {
	t.Parallel()

	env := newTestEnv(t, nil)
	env.ex.gateways = []string{"172.20.0.1"}
	// A sectool from a previous same-box replay is still running
	env.fb.ComposeModel.Processes["sectool"] = true

	detail, err := env.ex.stepResolverOAST(t.Context(), &stepLog{})
	require.NoError(t, err)
	assert.Contains(t, detail, "oast at 172.21.0.5")

	var kill, gone, launch, pgrep int
	for _, rec := range env.fb.ExecRecords() {
		switch {
		case strings.Contains(rec, "pkill -x sectool"):
			if launch > 0 {
				kill = -100
			} else {
				kill++
			}
		case strings.Contains(rec, "nohup /usr/local/bin/sectool mcp --config /lab/sectool.json --workflow=multi"):
			launch++
		case strings.Contains(rec, "pgrep -x sectool"):
			if launch == 0 {
				gone++
			} else {
				pgrep++
			}
		}
	}
	assert.Equal(t, 1, kill, "the stale sectool is killed before the launch")
	assert.GreaterOrEqual(t, gone, 1, "the stale process is confirmed gone first")
	assert.Equal(t, 1, launch, "sectool launched once under nohup")
	assert.GreaterOrEqual(t, pgrep, 1, "launch verified by process poll")
	assert.True(t, env.fb.ComposeModel.Processes["sectool"], "the new process is visible")
}

func TestResolverOASTWritesDaemonAndResolver(t *testing.T) {
	t.Parallel()

	env := newTestEnv(t, nil)
	env.ex.gateways = []string{"172.20.0.1"}

	_, err := env.ex.stepResolverOAST(t.Context(), &stepLog{})
	require.NoError(t, err)

	var daemonRestarts, dnsmasqRestarts int
	for _, rec := range env.fb.ExecRecords() {
		switch {
		case strings.Contains(rec, "systemctl restart docker"):
			daemonRestarts++
		case strings.Contains(rec, "systemctl restart dnsmasq"):
			dnsmasqRestarts++
		}
	}
	assert.Equal(t, 1, daemonRestarts)
	assert.Equal(t, 2, dnsmasqRestarts, "resolver config is written, then rewritten once with the stub zone")

	dnsmasq := env.stagedFile(t, "/etc/dnsmasq.d/seclab.conf")
	assert.Contains(t, dnsmasq, "address=/oast.lab/172.21.0.5")
}

func TestResolverOASTPublicSkipsServer(t *testing.T) {
	t.Parallel()

	env := newTestEnv(t, nil)
	env.ex.gateways = []string{"172.20.0.1"}
	env.ex.OAST.InBox = false

	_, err := env.ex.stepResolverOAST(t.Context(), &stepLog{})
	require.NoError(t, err)

	for _, rec := range env.fb.ExecRecords() {
		assert.NotContains(t, rec, "docker import", "no interactsh container under public OAST")
	}
	var launched bool
	for _, rec := range env.fb.ExecRecords() {
		if strings.Contains(rec, "nohup") {
			launched = true
		}
	}
	assert.True(t, launched, "sectool still launches under public OAST")
}

func TestLaunchOASTCommands(t *testing.T) {
	t.Parallel()

	env := newTestEnv(t, nil)

	ip, err := env.ex.launchOAST(t.Context(), &stepLog{})
	require.NoError(t, err)
	assert.Equal(t, "172.21.0.5", ip)

	var imported, ran, connected int
	for _, rec := range env.fb.ExecRecords() {
		switch {
		case strings.Contains(rec, "docker import --change"):
			imported++
		case strings.Contains(rec, "docker run -d --name 'seclab-oast'"):
			ran++
			assert.Contains(t, rec, "--network 'tooling'")
		case strings.Contains(rec, "docker network connect 'internal' 'seclab-oast'"):
			connected++
		}
	}
	assert.Equal(t, 1, imported)
	assert.Equal(t, 1, ran)
	assert.Equal(t, 1, connected)
}

func TestLaunchOASTRegistrationTimeout(t *testing.T) {
	t.Parallel()

	env := newTestEnv(t, nil)
	env.fake.failCommands = []string{"timeout 3 bash -c"}
	env.ex.OASTWait = 50 * time.Millisecond

	_, err := env.ex.launchOAST(t.Context(), &stepLog{})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "registration endpoint")
}

func TestLaunchOASTCrashDiagnostics(t *testing.T) {
	t.Parallel()

	env := newTestEnv(t, nil)
	// An exited container leaves no network IPs.
	env.fake.oastIPs = ""

	_, err := env.ex.launchOAST(t.Context(), &stepLog{})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "seclab-oast is not running (crashed at start)")
	assert.Contains(t, err.Error(), "log line")
}

func TestSlirpConstantsMirrorBox(t *testing.T) {
	t.Parallel()

	assert.Equal(t, box.SlirpDNS, oast.SlirpDNS)
	assert.Equal(t, box.SlirpGuestIP, oast.SlirpGuestIP)
}

func TestLaunchOASTBundlesSharedObjects(t *testing.T) {
	t.Parallel()

	env := newTestEnv(t, nil)
	// A dynamically linked interactsh-srv reports its loader and libc.
	base := env.fb.ScriptFunc
	env.fb.ScriptFunc = func(cmd string) (boxtest.ScriptedExec, bool) {
		if strings.HasPrefix(cmd, "ldd ") {
			return boxtest.ScriptedExec{Stdout: "\tlibc.so.6 => /lib/x86_64-linux-gnu/libc.so.6 (0x1)\n\t/lib64/ld-linux-x86-64.so.2 (0x1)\n"}, true
		}
		return base(cmd)
	}

	_, err := env.ex.launchOAST(t.Context(), &stepLog{})
	require.NoError(t, err)

	var bundled bool
	for _, rec := range env.fb.ExecRecords() {
		if strings.Contains(rec, "docker import") {
			bundled = strings.Contains(rec, "tar -C '/usr/local/bin' -chf - 'interactsh-srv' -C / 'lib/x86_64-linux-gnu/libc.so.6' 'lib64/ld-linux-x86-64.so.2' | docker import")
		}
	}
	assert.True(t, bundled, "the import carries the binary's shared objects for the base-layer-free image")
}
