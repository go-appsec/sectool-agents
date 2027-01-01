package bringup

import (
	"context"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/go-appsec/sectool-agents/seclab/pkg/box/boxtest"
	"github.com/go-appsec/sectool-agents/seclab/pkg/evidence"
	"github.com/go-appsec/sectool-agents/seclab/pkg/labdef"
	"github.com/go-appsec/sectool-agents/seclab/pkg/netpolicy"
	"github.com/go-appsec/sectool-agents/seclab/pkg/oast"
	"github.com/go-appsec/sectool-agents/seclab/pkg/runstate"
	"github.com/go-appsec/sectool-agents/seclab/pkg/shellx"
	"github.com/stretchr/testify/require"
)

// testDefinition is a valid definition exercising every bring-up surface.
func testDefinition() *labdef.Definition {
	return &labdef.Definition{
		APIVersion:  labdef.APIVersion,
		Name:        "myapp",
		Description: "test app",
		Source: labdef.Source{
			Kind: labdef.SourceLocalDir,
			Path: ".",
			Copy: []string{"compose.yaml", "scripts"},
		},
		Build: []labdef.Step{{Run: "make deps"}},
		Start: labdef.Start{Compose: "compose.yaml", Project: "myapp", Post: []string{"echo ready"}},
		Health: []labdef.HealthGate{
			{
				Name:        "http-up",
				From:        "vantage:client",
				HTTP:        &labdef.HTTPGate{URL: "http://app:8080/healthz", Status: 200, Timeout: 10 * time.Second},
				Timeout:     5 * time.Second,
				PreAccounts: true,
			},
			{
				Name:    "login-works",
				From:    "vantage:client",
				Script:  "./scripts/check-login.sh",
				Timeout: 5 * time.Second,
			},
		},
		Vantages: map[string]labdef.Vantage{
			"client": {Image: "curlimages/curl", Networks: []string{"edge", "tooling"}},
		},
		Networks: map[string]labdef.Network{
			"edge":     {},
			"internal": {Internal: true},
		},
		Accounts: map[string]labdef.Account{
			"admin": {
				Create: labdef.AccountCreate{Service: "app", Run: "./scripts/make-admin.sh"},
				Tier:   "admin",
			},
		},
		Intentional: []labdef.Intentional{
			{
				ID:          "debug-flag",
				Tier:        labdef.TierBaseline,
				Description: "APP_DEBUG=true",
				Apply:       labdef.Apply{Op: "set_env", Service: "app", Env: map[string]string{"APP_DEBUG": "true"}},
			},
			{
				ID:          "weakened-auth",
				Tier:        labdef.TierWeakening,
				Description: "auth off",
				Apply:       labdef.Apply{Op: "set_env", Service: "app", Env: map[string]string{"AUTH": "off"}},
			},
		},
		Network:   labdef.NetworkConfig{Mode: labdef.NetIsolate},
		OAST:      labdef.OASTConfig{Mode: labdef.OASTInBox},
		Publish:   []string{"app:8080"},
		Artifacts: []string{"/var/log/app/**"},
		Placement: labdef.Placement{Box: "default"},
	}
}

// fakeDocker answers the executor's command families with plausible
// output, so executor tests run end to end against FakeBox.
type fakeDocker struct {
	composeServices map[string]string   // service -> image
	networkNames    []string            // labdef networks rendered external
	servicePorts    map[string][]int    // service -> exposed container ports
	serviceExposes  map[string][]string // service -> expose entries, e.g. "9999/udp"
	vantagesRunning bool                // docker inspect .State.Running
	containers      []string
	healthStatus    string // curl stdout
	healthExit      int
	accountOutput   string
	accountExit     int
	scriptExit      int
	inspectEntry    string // JSON for one container
	oastIPs         string // docker inspect -f output, OAST server IPs
	failCommands    []string
	digestOutput    string // sha256sum of the in-box tool binaries
	// missingImages are image references docker image inspect reports
	// absent, so the pull step exercises its pull path.
	missingImages []string
	// imageExposedPorts maps image -> Config.ExposedPorts JSON for the
	// image-inspect --format probe, e.g. `{"80/tcp": {}}`.
	imageExposedPorts map[string]string
}

func newFakeDocker() *fakeDocker {
	return &fakeDocker{
		composeServices: map[string]string{"app": "myapp:latest"},
		servicePorts:    map[string][]int{"app": {8080}},
		vantagesRunning: true,
		containers:      []string{"myapp-app-1"},
		healthStatus:    "200",
		accountOutput:   "user=admin\npassword=secret\n",
		digestOutput:    "aaa111  /usr/local/bin/sectool\nbbb222  /usr/local/bin/interactsh-srv\n",
		oastIPs:         "tooling 172.20.0.5\ninternal 172.21.0.5\n",
		inspectEntry: `{"Name": "/myapp-app-1", "RepoDigests": ["myapp@sha256:abc123"],` +
			` "Config": {"Image": "sha256:def456", "Env": ["PATH=/usr/bin"]},` +
			` "Mounts": [{"Type": "volume", "Source": "app-data", "Destination": "/data"}],` +
			` "NetworkSettings": {"Networks": {"edge": {"IPAddress": "172.21.0.2"}}}}`,
	}
}

func (f *fakeDocker) fails(cmd string) bool {
	for _, fragment := range f.failCommands {
		if strings.Contains(cmd, fragment) {
			return true
		}
	}
	return false
}

// script dispatches one exec command.
func (f *fakeDocker) script(cmd string) (boxtest.ScriptedExec, bool) {
	fail := func() (boxtest.ScriptedExec, bool) {
		return boxtest.ScriptedExec{Stderr: "injected failure: " + cmd, ExitCode: 1}, true
	}
	if f.fails(cmd) {
		return fail()
	}
	out := func(stdout string) (boxtest.ScriptedExec, bool) {
		return boxtest.ScriptedExec{Stdout: stdout}, true
	}
	switch {
	case strings.Contains(cmd, "docker info --format"):
		return out("26.1.0\n")
	case cmd == "docker info":
		return out("docker info\n")
	case strings.Contains(cmd, ".State.Running"):
		if f.vantagesRunning {
			return out("true\n")
		}
		return out("false\n")
	case strings.Contains(cmd, ".State.Status"):
		return out("exited exit=1\n")
	case strings.HasPrefix(cmd, "sha256sum "):
		return boxtest.ScriptedExec{Stdout: f.digestOutput}, true
	case strings.HasPrefix(cmd, "test -x "):
		return out("")
	case strings.Contains(cmd, "docker exec") && strings.Contains(cmd, "curl"):
		return boxtest.ScriptedExec{Stdout: f.healthStatus, ExitCode: f.healthExit}, true
	case strings.Contains(cmd, "docker exec"):
		return boxtest.ScriptedExec{ExitCode: f.scriptExit}, true
	case strings.Contains(cmd, "docker network create"),
		strings.Contains(cmd, "docker network connect"),
		strings.Contains(cmd, "systemctl restart"),
		strings.Contains(cmd, "docker import"),
		strings.Contains(cmd, "docker cp"):
		return out("")
	case strings.Contains(cmd, "docker network inspect"):
		return out("172.20.0.1\n")
	case strings.Contains(cmd, "docker run -d"):
		return out("container-id\n")
	case strings.Contains(cmd, "docker inspect -f"):
		// OAST per-network IPs.
		return out(f.oastIPs)
	case strings.Contains(cmd, "docker compose") && strings.Contains(cmd, "config --format json"):
		return out(f.composeConfigJSON())
	case strings.Contains(cmd, "timeout 3 bash -c"):
		return out("")
	case strings.Contains(cmd, "docker compose") && strings.Contains(cmd, "ps --format json"):
		return out(`[]`)
	case strings.Contains(cmd, "docker compose"):
		// up, exec, logs all succeed, account output rides on exec
		if strings.Contains(cmd, "exec -T") {
			return boxtest.ScriptedExec{Stdout: f.accountOutput, ExitCode: f.accountExit}, true
		}
		return out("")
	case strings.HasPrefix(cmd, "docker ps "):
		return out(strings.Join(f.containers, "\n") + "\n")
	case strings.HasPrefix(cmd, "docker inspect "):
		return out("[" + f.inspectEntry + "]")
	case strings.Contains(cmd, "docker volume ls"):
		return out("app-data\n")
	case strings.Contains(cmd, "docker logs"):
		return out("log line\n")
	case strings.Contains(cmd, "stat -c %s"):
		// Evidence poller file size probes.
		return out("11\n")
	case strings.Contains(cmd, "tail -c +"):
		return out("started\n")
	case strings.Contains(cmd, "docker image inspect") && strings.Contains(cmd, "--format '{{json .Config.ExposedPorts}}'"):
		for image, portsJSON := range f.imageExposedPorts {
			if strings.Contains(cmd, shellx.Quote(image)) {
				return out(portsJSON)
			}
		}
		return boxtest.ScriptedExec{Stderr: "no such image", ExitCode: 1}, true
	case strings.Contains(cmd, "docker image inspect") && strings.Contains(cmd, "|| docker pull "):
		// inspect-or-pull compound: the pull half runs for images the
		// inspect reports missing, and succeeds unless failCommands
		// injected a failure (checked above).
		return out("")
	case strings.Contains(cmd, "docker image inspect"):
		for _, image := range f.missingImages {
			if strings.Contains(cmd, image) {
				return boxtest.ScriptedExec{Stderr: "no such image: " + image, ExitCode: 1}, true
			}
		}
		return out("")
	case strings.HasPrefix(cmd, "docker pull "):
		return out("")
	case strings.HasPrefix(cmd, "git clone "):
		return out("")
	}
	return boxtest.ScriptedExec{}, false
}

// composeConfigJSON renders the `compose config --format json` subset
// the executor reads: services with images and exposed ports, and the
// controller networks declared external under their own names.
func (f *fakeDocker) composeConfigJSON() string {
	services := make(map[string]map[string]any, len(f.composeServices))
	for service, image := range f.composeServices {
		ports := make([]map[string]any, 0, len(f.servicePorts[service]))
		for _, target := range f.servicePorts[service] {
			ports = append(ports, map[string]any{"target": target, "published": "0"})
		}
		services[service] = map[string]any{"image": image, "ports": ports}
		if exposes := f.serviceExposes[service]; len(exposes) > 0 {
			services[service]["expose"] = exposes
		}
	}
	networks := make(map[string]map[string]any, len(f.networkNames))
	for _, name := range f.networkNames {
		networks[name] = map[string]any{"external": true, "name": name}
	}
	data, _ := json.Marshal(map[string]any{"services": services, "networks": networks})
	return string(data)
}

// serveHTTPHello answers every connection with a minimal HTTP response,
// standing in for the app behind a published port: the publish check
// accepts any response, including 4xx/5xx.
func serveHTTPHello(t *testing.T, listener net.Listener) {
	t.Helper()
	for {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		go func(c net.Conn) {
			defer func() { _ = c.Close() }()
			buf := make([]byte, 4096)
			_, _ = c.Read(buf)
			_, _ = c.Write([]byte("HTTP/1.0 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"))
		}(conn)
	}
}

// testEnv is one executor wired to a FakeBox, a real loopback listener
// for publish verification, and a run directory.
type testEnv struct {
	fb        *boxtest.FakeBox
	ex        *Executor
	def       *labdef.Definition
	fake      *fakeDocker
	runDir    string
	listener  net.Listener
	recreates int
}

func newTestEnv(t *testing.T, mutate func(*labdef.Definition)) *testEnv {
	t.Helper()

	def := testDefinition()
	if mutate != nil {
		mutate(def)
	}
	labdef.ApplyDefaults(def)
	require.NoError(t, def.Validate())

	fake := newFakeDocker()
	for name := range def.Networks {
		fake.networkNames = append(fake.networkNames, name)
	}
	slices.Sort(fake.networkNames)
	fb := boxtest.NewFakeBox()
	fb.ScriptFunc = fake.script
	// Strict in-box model, compose file registered, networks and vantages known
	fb.ComposeModel = boxtest.NewComposeModel()
	fb.ComposeModel.RegisterFile("/lab/src/compose.yaml")
	for name := range def.Networks {
		fb.ComposeModel.Networks[name] = true
	}
	fb.ComposeModel.Networks[labdef.ToolingNetwork] = true
	for key := range def.Vantages {
		fb.ComposeModel.Containers[VantageContainer(key)] = true
	}
	// In-box sectool process visible to pgrep once launched
	fb.ComposeModel.Processes["sectool"] = true

	var listenConfig net.ListenConfig
	listener, err := listenConfig.Listen(t.Context(), "tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = listener.Close() })
	go serveHTTPHello(t, listener)

	runDir := t.TempDir()
	// Host source tree the source step copies from.
	hostRoot := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(hostRoot, "scripts"), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(hostRoot, "compose.yaml"), []byte("services: {}\n"), 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(hostRoot, "scripts", "check-login.sh"), []byte("#!/bin/sh\n"), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(hostRoot, "scripts", "make-admin.sh"), []byte("#!/bin/sh\n"), 0o755))

	state := runstate.NewRun(runDir)
	state.RunID = "run-test"
	require.NoError(t, state.Save())
	ledger := runstate.NewLedger(runDir)
	require.NoError(t, ledger.Save())
	writer, err := evidence.NewWriter(runDir)
	require.NoError(t, err)

	mappings := []runstate.PublishedMapping{{
		Service:       "app",
		ContainerPort: 8080,
		GuestPort:     8080,
		HostPort:      listener.Addr().(*net.TCPAddr).Port,
	}}

	ex := &Executor{
		Box:      fb,
		Def:      def,
		State:    state,
		Ledger:   ledger,
		Evidence: writer,
		Policy:   netpolicy.FromLabdef(def),
		Sectool:  DefaultSectoolConfig(),
		OAST:     oast.DefaultConfig(),
		Publish:  mappings,
		HostRoot: hostRoot,
	}
	env := &testEnv{fb: fb, ex: ex, def: def, fake: fake, runDir: runDir, listener: listener}
	ex.RecreateBox = func(ctx context.Context) error {
		env.recreates++
		return nil
	}
	ex.BuildStepTimeout = 5 * time.Second
	ex.PollInterval = 5 * time.Millisecond
	// Long interval keeps poller execs out of step-sequence comparisons
	ex.EvidenceInterval = time.Hour

	return env
}

// runExec runs the executor, failing the test on error.
func (env *testEnv) runExec(t *testing.T) BringUpResult {
	t.Helper()
	result, err := env.ex.Run(t.Context())
	require.NoError(t, err)
	return result
}

// stagedFile returns the content the executor pushed for a guest path.
func (env *testEnv) stagedFile(t *testing.T, remote string) string {
	t.Helper()
	staging := "/home/seclab/.seclab/stage/" + filepath.Base(remote)
	content, ok := env.fb.PushedFiles[staging]
	require.True(t, ok, "no staged content for %s", remote)
	return string(content)
}

// stepStatuses maps run.json step names to their status.
func stepStatuses(t *testing.T, runDir string) map[string]runstate.StepStatus {
	t.Helper()
	state, err := runstate.LoadRun(runDir)
	require.NoError(t, err)
	out := make(map[string]runstate.StepStatus, len(state.Steps))
	for _, s := range state.Steps {
		out[s.Name] = s.Status
	}
	return out
}

func wantStepStatus(t *testing.T, statuses map[string]runstate.StepStatus, name string) runstate.StepStatus {
	t.Helper()
	status, ok := statuses[name]
	require.True(t, ok, "step %s not recorded", name)
	return status
}
