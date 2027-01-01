package bringup

import (
	"net"
	"strings"
	"testing"
	"time"

	"github.com/go-analyze/bulk"
	"github.com/go-appsec/sectool-agents/seclab/pkg/labdef"
	"github.com/go-appsec/sectool-agents/seclab/pkg/runstate"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// composeRecords returns the executor's compose command lines matching
// a fragment.
func composeRecords(env *testEnv, fragment string) []string {
	var out []string
	for _, rec := range env.fb.ExecRecords() {
		if strings.Contains(rec, "docker compose") && strings.Contains(rec, fragment) {
			out = append(out, rec)
		}
	}
	return out
}

func TestStartRunsComposeUp(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t, nil)
	detail, err := env.ex.stepStart(t.Context(), &stepLog{})
	require.NoError(t, err)
	assert.Contains(t, detail, "compose up")

	ups := composeRecords(env, "up -d --wait")
	require.Len(t, ups, 1)
	assert.Contains(t, ups[0], "cd /lab/src && docker compose -f 'compose.yaml' -f 'seclab.override.yaml' -p 'myapp' up -d --wait")
	assert.Contains(t, ups[0], "-p 'myapp'", "project name comes from the labdef")

	// Post commands run after the up.
	posts := composeRecords(env, "echo ready")
	assert.Empty(t, posts, "post commands are plain exec, not compose")

	var post bool
	for _, rec := range env.fb.ExecRecords() {
		if strings.Contains(rec, "cd /lab/src && echo ready") {
			post = true
		}
	}
	assert.True(t, post)
}

func TestStartWaitTimeoutInSeconds(t *testing.T) {
	t.Parallel()

	// The 5s+5s gate sum sits under the 60s floor.
	env := newTestEnv(t, nil)
	_, err := env.ex.stepStart(t.Context(), &stepLog{})
	require.NoError(t, err)
	ups := composeRecords(env, "up -d --wait")
	require.Len(t, ups, 1)
	assert.Contains(t, ups[0], "--wait-timeout 60")

	// A 90s gate sum renders as 90 seconds, not nanoseconds.
	env = newTestEnv(t, func(def *labdef.Definition) {
		for i := range def.Health {
			def.Health[i].Timeout = 45 * time.Second
		}
	})
	_, err = env.ex.stepStart(t.Context(), &stepLog{})
	require.NoError(t, err)
	ups = composeRecords(env, "up -d --wait")
	require.Len(t, ups, 1)
	assert.Contains(t, ups[0], "--wait-timeout 90")
	assert.NotContains(t, ups[0], "--wait-timeout 90000000000")
}

func TestStartPreRunPullsNothing(t *testing.T) {
	t.Parallel()

	env := newTestEnv(t, func(def *labdef.Definition) {
		def.Network.Mode = labdef.NetPreRun
	})
	env.ex.Policy.Mode = labdef.NetPreRun

	_, err := env.ex.stepStart(t.Context(), &stepLog{})
	require.NoError(t, err)

	ups := composeRecords(env, "up -d --wait")
	require.Len(t, ups, 1)
	assert.Contains(t, ups[0], "--pull never")
	assert.Contains(t, ups[0], "--wait-timeout", "compose up is bounded by the gate timeout sum")

	var imageChecks int
	for _, rec := range env.fb.ExecRecords() {
		if strings.Contains(rec, "docker image inspect 'myapp:latest'") {
			imageChecks++
		}
	}
	assert.Equal(t, 1, imageChecks, "pre-run verifies every image is present before up")

	_, err = env.ex.stepVantages(t.Context(), &stepLog{})
	require.NoError(t, err)
	var vantagePullPolicy int
	for _, rec := range env.fb.ExecRecords() {
		if strings.Contains(rec, "docker run -d --name 'seclab-vantage-client'") && strings.Contains(rec, "--pull never") {
			vantagePullPolicy++
		}
	}
	assert.Equal(t, 1, vantagePullPolicy, "vantages also refuse to pull under pre-run")
}

func TestStartIsolatePullsNothing(t *testing.T) {
	t.Parallel()

	// isolate pulls during the pull-images step, so start and vantages
	// refuse to pull and a missed image fails loudly instead of timing
	// out on the cut uplink.
	env := newTestEnv(t, nil)
	assert.Equal(t, labdef.NetIsolate, env.ex.Policy.Mode)

	_, err := env.ex.stepStart(t.Context(), &stepLog{})
	require.NoError(t, err)
	ups := composeRecords(env, "up -d --wait")
	require.Len(t, ups, 1)
	assert.Contains(t, ups[0], "--pull never")

	_, err = env.ex.stepVantages(t.Context(), &stepLog{})
	require.NoError(t, err)
	var vantagePullPolicy int
	for _, rec := range env.fb.ExecRecords() {
		if strings.Contains(rec, "docker run -d --name 'seclab-vantage-client'") && strings.Contains(rec, "--pull never") {
			vantagePullPolicy++
		}
	}
	assert.Equal(t, 1, vantagePullPolicy, "vantages refuse to pull under isolate")
}

func TestStartOpenMayPull(t *testing.T) {
	t.Parallel()

	env := newTestEnv(t, func(def *labdef.Definition) {
		def.Network.Mode = labdef.NetOpen
	})
	env.ex.Policy.Mode = labdef.NetOpen

	_, err := env.ex.stepStart(t.Context(), &stepLog{})
	require.NoError(t, err)
	ups := composeRecords(env, "up -d --wait")
	require.Len(t, ups, 1)
	assert.NotContains(t, ups[0], "--pull never", "open mode leaves pulls to docker")
}

func TestStartWritesPublishOverride(t *testing.T) {
	t.Parallel()

	env := newTestEnv(t, nil)
	_, err := env.ex.stepStart(t.Context(), &stepLog{})
	require.NoError(t, err)

	override := env.stagedFile(t, "/lab/src/seclab.override.yaml")
	assert.Contains(t, override, "8080:8080")
	assert.Contains(t, override, "app:")

	// A udp mapping renders with the /udp suffix.
	env = newTestEnv(t, nil)
	env.ex.Publish = []runstate.PublishedMapping{{
		Service: "app", ContainerPort: 9999, GuestPort: 9999,
		HostPort: env.listener.Addr().(*net.TCPAddr).Port, Proto: "udp",
	}}
	env.fake.serviceExposes = map[string][]string{"app": {"9999/udp"}}
	_, err = env.ex.stepStart(t.Context(), &stepLog{})
	require.NoError(t, err)
	assert.Contains(t, env.stagedFile(t, "/lab/src/seclab.override.yaml"), "9999:9999/udp")
}

func TestStartSkipsOverrideWithoutPublish(t *testing.T) {
	t.Parallel()

	env := newTestEnv(t, func(def *labdef.Definition) {
		def.Publish = nil
	})
	env.ex.Publish = nil

	_, err := env.ex.stepStart(t.Context(), &stepLog{})
	require.NoError(t, err)

	ups := composeRecords(env, "up -d --wait")
	require.Len(t, ups, 1)
	assert.NotContains(t, ups[0], "seclab.override.yaml")
}

func TestStartRejectsUnknownPublishService(t *testing.T) {
	t.Parallel()

	env := newTestEnv(t, nil)
	env.fake.composeServices = map[string]string{"web": "myapp:latest"}

	_, err := env.ex.stepStart(t.Context(), &stepLog{})
	require.Error(t, err)
	assert.Contains(t, err.Error(), `publish app:8080`)
}

func TestVantagesStartOneContainerPerKey(t *testing.T) {
	t.Parallel()

	env := newTestEnv(t, func(def *labdef.Definition) {
		def.Vantages["browser"] = labdef.Vantage{Image: "playwright", Networks: []string{"edge"}}
	})

	detail, err := env.ex.stepVantages(t.Context(), &stepLog{})
	require.NoError(t, err)
	assert.Contains(t, detail, "2 vantages")

	var client, browser bool
	for _, rec := range env.fb.ExecRecords() {
		if strings.Contains(rec, "docker run -d --name 'seclab-vantage-client'") {
			client = strings.Contains(rec, "'curlimages/curl'")
		}
		if strings.Contains(rec, "docker run -d --name 'seclab-vantage-browser'") {
			browser = strings.Contains(rec, "'playwright'")
		}
	}
	assert.True(t, client, "client vantage started with its image")
	assert.True(t, browser, "browser vantage started with its image")

	// The second declared network is attached after the run.
	var connect bool
	for _, rec := range env.fb.ExecRecords() {
		if strings.Contains(rec, "docker network connect 'tooling' 'seclab-vantage-client'") {
			connect = true
		}
	}
	assert.True(t, connect)
}

func TestNetworksCreatesControllerNetworks(t *testing.T) {
	t.Parallel()

	env := newTestEnv(t, nil)
	detail, err := env.ex.stepNetworks(t.Context(), &stepLog{})
	require.NoError(t, err)
	assert.Contains(t, detail, "2 labdef networks")

	var tooling, internal bool
	for _, rec := range env.fb.ExecRecords() {
		if strings.Contains(rec, "docker network create tooling") {
			tooling = true
		}
		if strings.Contains(rec, "docker network create --internal 'internal'") {
			internal = true
		}
	}
	assert.True(t, tooling, "the tooling network is implicit")
	assert.True(t, internal, "internal networks get the --internal flag")

	// Gateway IPs feed the resolver config.
	assert.Equal(t, []string{"172.20.0.1", "172.20.0.1", "172.20.0.1"}, env.ex.gateways)
}

func TestNetworksFailsWithoutGateway(t *testing.T) {
	t.Parallel()

	env := newTestEnv(t, nil)
	env.fake.failCommands = []string{"docker network inspect 'edge'"}

	_, err := env.ex.stepNetworks(t.Context(), &stepLog{})
	require.Error(t, err)
}

func TestVantageRunFlags(t *testing.T) {
	t.Parallel()

	vantage := labdef.Vantage{
		Image:    "ghcr.io/go-appsec/seclab-toolkit",
		Networks: []string{"edge"},
		Caps:     []string{"NET_ADMIN"},
		Devices:  []string{"/dev/net/tun"},
		DNS:      "100.100.100.100",
		Hostname: "vpn-client",
		Env:      map[string]string{"OVPN_CONFIG": "/lab/src/vpn.conf", "A": "b c"},
	}
	flags := vantageRunFlags(vantage)
	assert.Contains(t, flags, "--cap-add 'NET_ADMIN'")
	assert.Contains(t, flags, "--device '/dev/net/tun'")
	assert.Contains(t, flags, "--dns '100.100.100.100'")
	assert.Contains(t, flags, "--hostname 'vpn-client'")
	assert.Contains(t, flags, `-e 'A=b c'`, "env values are shell-quoted")
	assert.Contains(t, flags, "-e 'OVPN_CONFIG=/lab/src/vpn.conf'")

	// Both docker run branches carry the flags between the network part
	// and the image.
	env := newTestEnv(t, func(def *labdef.Definition) {
		def.Vantages["client"] = vantage
	})
	_, err := env.ex.stepVantages(t.Context(), &stepLog{})
	require.NoError(t, err)
	var defaultKeepalive string
	for _, rec := range env.fb.ExecRecords() {
		if strings.Contains(rec, "docker run -d --name 'seclab-vantage-client'") {
			defaultKeepalive = rec
		}
	}
	require.NotEmpty(t, defaultKeepalive)
	assert.Less(t, strings.Index(defaultKeepalive, "--cap-add 'NET_ADMIN'"), strings.Index(defaultKeepalive, "'ghcr.io/go-appsec/seclab-toolkit'"),
		"capability flags ride before the image")

	// The explicit-command branch renders them too.
	env = newTestEnv(t, func(def *labdef.Definition) {
		v := vantage
		v.Command = []string{"sleep", "infinity"}
		def.Vantages["client"] = v
	})
	_, err = env.ex.stepVantages(t.Context(), &stepLog{})
	require.NoError(t, err)
	var explicit string
	for _, rec := range env.fb.ExecRecords() {
		if strings.Contains(rec, "docker run -d --name 'seclab-vantage-client'") {
			explicit = rec
		}
	}
	require.NotEmpty(t, explicit)
	assert.Contains(t, explicit, "--cap-add 'NET_ADMIN'")
	assert.Contains(t, explicit, "'sleep' 'infinity'")
}

func TestStartRejectsPublishWithoutMatchingProto(t *testing.T) {
	t.Parallel()

	udpPublish := func(env *testEnv) {
		env.ex.Publish = []runstate.PublishedMapping{{
			Service: "app", ContainerPort: 8080, GuestPort: 8080,
			HostPort: env.listener.Addr().(*net.TCPAddr).Port, Proto: "udp",
		}}
	}

	t.Run("udp publish without udp exposure", func(t *testing.T) {
		env := newTestEnv(t, func(def *labdef.Definition) {
			def.Publish = []string{"app:8080/udp"}
		})
		udpPublish(env)
		_, err := env.ex.stepStart(t.Context(), &stepLog{})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "udp")
	})

	t.Run("expose udp accepted", func(t *testing.T) {
		env := newTestEnv(t, func(def *labdef.Definition) {
			def.Publish = []string{"app:8080/udp"}
		})
		udpPublish(env)
		env.fake.serviceExposes = map[string][]string{"app": {"8080/udp"}}
		_, err := env.ex.stepStart(t.Context(), &stepLog{})
		require.NoError(t, err)
	})
}

func TestPublishUdpSkipsHttpProbe(t *testing.T) {
	t.Parallel()

	env := newTestEnv(t, nil)
	log := &stepLog{}
	env.ex.Publish = []runstate.PublishedMapping{{
		Service: "app", ContainerPort: 9999, GuestPort: 9999,
		HostPort: env.listener.Addr().(*net.TCPAddr).Port, Proto: "udp",
	}}
	detail, err := env.ex.stepPublish(t.Context(), log)
	require.NoError(t, err)
	assert.Contains(t, detail, "1 published ports live")
	assert.Contains(t, string(log.Bytes()), "publish app:9999 udp: no HTTP probe, health gates cover it")
}

func TestCheckPublishTargetsImageFallback(t *testing.T) {
	t.Parallel()

	publish := func(env *testEnv) {
		env.ex.Publish = []runstate.PublishedMapping{{
			Service: "app", ContainerPort: 8080, GuestPort: 8080,
			HostPort: env.listener.Addr().(*net.TCPAddr).Port,
		}}
	}
	// A service that declares nothing, so the image metadata decides.
	bareCfg := func() composeConfig {
		return composeConfig{Services: map[string]composeServiceConfig{
			"app": {Image: "myapp:latest"},
		}}
	}
	inspectRecords := func(env *testEnv) []string {
		return bulk.SliceFilter(func(rec string) bool {
			return strings.Contains(rec, "--format '{{json .Config.ExposedPorts}}'")
		}, env.fb.ExecRecords())
	}

	t.Run("service declares expose", func(t *testing.T) {
		env := newTestEnv(t, nil)
		publish(env)
		env.fake.serviceExposes = map[string][]string{"app": {"8080"}}
		cfg, err := env.ex.resolveComposeConfig(t.Context(), &stepLog{})
		require.NoError(t, err)
		require.NoError(t, env.ex.checkPublishTargets(t.Context(), &stepLog{}, cfg))
		assert.Empty(t, inspectRecords(env), "the image is not inspected when the service declares the port")
	})

	t.Run("image expose metadata accepted", func(t *testing.T) {
		env := newTestEnv(t, nil)
		publish(env)
		env.fake.imageExposedPorts = map[string]string{"myapp:latest": `{"8080/tcp": {}}`}
		require.NoError(t, env.ex.checkPublishTargets(t.Context(), &stepLog{}, bareCfg()))
		assert.Len(t, inspectRecords(env), 1, "the image metadata fallback inspected the image once")
	})

	t.Run("image lacks the port", func(t *testing.T) {
		env := newTestEnv(t, nil)
		publish(env)
		env.fake.imageExposedPorts = map[string]string{"myapp:latest": `{"9999/tcp": {}}`}
		err := env.ex.checkPublishTargets(t.Context(), &stepLog{}, bareCfg())
		require.Error(t, err)
		assert.Contains(t, err.Error(), "does not expose container port 8080")
	})

	t.Run("image missing entirely", func(t *testing.T) {
		env := newTestEnv(t, nil)
		publish(env)
		cfg := composeConfig{Services: map[string]composeServiceConfig{
			"app": {Image: "ghost:latest"},
		}}
		err := env.ex.checkPublishTargets(t.Context(), &stepLog{}, cfg)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "does not expose container port 8080")
	})
}
