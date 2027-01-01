package box

// Golden image probe: boot the baked image once, wait for SSH and
// dockerd, and report the serial tail on failure.

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/go-appsec/sectool-agents/secagent/util"
	"golang.org/x/crypto/ssh"
)

// heartbeatEvery matches the run.json heartbeat cadence. Bake and
// probe VMs have no run.json, so they touch <tmp>/<runID>.heartbeat
// instead.
const bakeHeartbeatEvery = 30 * time.Second

// touchBakeProbeHeartbeat records liveness for the unregistered bake
// and probe VMs. The sweep kills one only when its heartbeat is stale.
func touchBakeProbeHeartbeat(tmpDir, runID string) error {
	if err := os.MkdirAll(tmpDir, 0o755); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(tmpDir, runID+".heartbeat"), []byte(time.Now().UTC().Format(time.RFC3339)+"\n"), 0o644)
}

// startBakeProbeHeartbeat touches the heartbeat every 30s until stop
// closes.
func startBakeProbeHeartbeat(tmpDir, runID string, stop <-chan struct{}) {
	go func() {
		ticker := time.NewTicker(bakeHeartbeatEvery)
		defer ticker.Stop()
		for {
			select {
			case <-stop:
				return
			case <-ticker.C:
				_ = touchBakeProbeHeartbeat(tmpDir, runID)
			}
		}
	}()
}

// waitForSSH dials until the box answers with the pinned host key or
// the timeout hits. A QEMU process that dies mid-boot fails fast with
// the serial log tail attached. Host-key and auth rejections are fatal:
// retrying cannot fix them, so the wait aborts with the error. pinned,
// when set, restricts negotiation to that key's algorithm.
func waitForSSH(ctx context.Context, pid, port int, signer ssh.Signer, pinned ssh.PublicKey, hostKeyCb ssh.HostKeyCallback, timeout time.Duration, serialLog string) (*sshClient, error) {
	cfg := sshDialConfig{host: "127.0.0.1", port: port, user: "seclab", signer: signer, hostKeyCb: hostKeyCb, pinned: pinned}
	deadline := time.Now().Add(timeout)
	var lastErr error
	for {
		client, err := dialSSH(cfg)
		if err == nil {
			return client, nil
		}
		if hostKeyMismatch(err) {
			return nil, fmt.Errorf("ssh 127.0.0.1:%d: %w (boot log: %s)", port, err, serialLog)
		}
		lastErr = err
		if _, alive := procStartTime(pid); !alive {
			return nil, fmt.Errorf("qemu exited during boot: %s", serialTail(serialLog))
		}
		if time.Now().After(deadline) {
			return nil, fmt.Errorf("ssh 127.0.0.1:%d: not up within %s: last error: %w (boot log: %s)", port, timeout, lastErr, serialLog)
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(500 * time.Millisecond):
		}
	}
}

// waitDockerInfo polls until dockerd answers or the timeout hits.
func waitDockerInfo(ctx context.Context, client *sshClient, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for {
		res, err := execResult(ctx, client, "sudo -n docker info >/dev/null 2>&1")
		if err == nil && !res.Failed() {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("dockerd did not come up within %s", timeout)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Second):
		}
	}
}

// waitFirstBootRuleset polls until the first-boot ruleset is live in
// the guest. dockerd starts mid-install while cloud-init loads the
// ruleset in runcmd afterwards, so a single check races it.
func waitFirstBootRuleset(ctx context.Context, client *sshClient, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	var detail string
	for {
		res, err := execResult(ctx, client, "sudo -n nft list table inet seclab")
		if err == nil && !res.Failed() && strings.Contains(res.Stdout, SlirpHostAlias) {
			return nil
		}
		detail = util.OrDefault(util.FirstLine(res.Stderr), "no output")
		if err != nil {
			detail = err.Error()
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("first-boot ruleset not live within %s (nft list: %s)", timeout, detail)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Second):
		}
	}
}

// waitDnsmasq polls until dnsmasq runs in the guest or the timeout
// hits. Call after waitFirstBootRuleset so a pass proves the restarted
// dnsmasq behind the rewritten resolver: the resolver step and
// container DNS both depend on it, so a bake without a working
// dnsmasq must fail at bake time.
func waitDnsmasq(ctx context.Context, client *sshClient, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for {
		res, err := execResult(ctx, client, "pgrep -x dnsmasq >/dev/null 2>&1")
		if err == nil && !res.Failed() {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("dnsmasq did not come up within %s", timeout)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Second):
		}
	}
}

// waitDockerCompose polls until the docker compose CLI plugin answers.
// Bring-up's first step runs compose config, so a golden image without
// the plugin must fail at bake time, not at the first run.
func waitDockerCompose(ctx context.Context, client *sshClient, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for {
		res, err := execResult(ctx, client, "sudo -n docker compose version >/dev/null 2>&1")
		if err == nil && !res.Failed() {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("docker compose plugin not available within %s", timeout)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Second):
		}
	}
}

// waitQEMUExit polls until the VM process is gone.
func waitQEMUExit(ctx context.Context, pid int, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for {
		if _, alive := procStartTime(pid); !alive {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("qemu pid %d still running after %s", pid, timeout)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(500 * time.Millisecond):
		}
	}
}

// serialTail returns the last chunk of the serial log for failure
// messages.
func serialTail(path string) string {
	const max = 2 * 1024
	f, err := os.Open(path)
	if err != nil {
		return "no serial log"
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil {
		return "no serial log"
	}
	offset := info.Size() - max
	if offset < 0 {
		offset = 0
	}
	raw := make([]byte, info.Size()-offset)
	if _, err := f.ReadAt(raw, offset); err != nil && err != io.EOF {
		return "no serial log"
	}
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	tail := lines
	if len(tail) > 10 {
		tail = tail[len(tail)-10:]
	}
	return strings.Join(tail, " | ")
}

// ProbeGoldenImage boots the golden image once to prove it reaches SSH
// with docker up, then tears the probe VM down. The pass is recorded
// in a .probed marker next to the image. Failure is fatal and writes
// no marker.
func ProbeGoldenImage(ctx context.Context, cfg BakeConfig, golden GoldenImage) error {
	if err := cfg.fillDefaults(); err != nil {
		return err
	}
	if _, err := os.Stat(golden.ProbedPath()); err == nil {
		return nil
	}
	bootstrapPriv, err := os.ReadFile(filepath.Join(cfg.keysDir(), "bootstrap"))
	if err != nil {
		return fmt.Errorf("probe: load bootstrap key: %w", err)
	}
	signer, err := LoadSigner(bootstrapPriv)
	if err != nil {
		return fmt.Errorf("probe: %w", err)
	}
	hostKey, err := LoadPinnedHostKey(golden.HostKeyPath)
	if err != nil {
		return fmt.Errorf("probe: %w", err)
	}
	if err := os.MkdirAll(cfg.tmpDir(), 0o755); err != nil {
		return fmt.Errorf("probe: %w", err)
	}
	workDir, err := os.MkdirTemp(cfg.tmpDir(), "probe-*")
	if err != nil {
		return fmt.Errorf("probe: %w", err)
	}
	defer func() { _ = os.RemoveAll(workDir) }()

	overlay := filepath.Join(workDir, "probe-overlay.qcow2")
	if err := CreateOverlay(ctx, golden.Path, overlay); err != nil {
		return fmt.Errorf("probe: %w", err)
	}
	dataDisk := filepath.Join(workDir, "probe-data.qcow2")
	if err := CreateDataDisk(ctx, dataDisk, 1); err != nil {
		return fmt.Errorf("probe: %w", err)
	}
	userData, metaData, err := BuildRunSeed(cfg.bootstrapPubKey(), "probe")
	if err != nil {
		return fmt.Errorf("probe: %w", err)
	}
	seedISO := filepath.Join(workDir, "seed.iso")
	if err := writeSeedISOFiles(ctx, userData, metaData, seedISO); err != nil {
		return fmt.Errorf("probe: %w", err)
	}
	alloc := NewPortAllocator()
	defer alloc.ReleaseAll()
	sshPort, err := alloc.Allocate(ctx)
	if err != nil {
		return fmt.Errorf("probe: %w", err)
	}
	// Release the held socket so QEMU's hostfwd bind does not hit EADDRINUSE.
	releasePorts(alloc, sshPort, nil)
	serialLog := filepath.Join(workDir, "serial.log")
	pid, err := LaunchQEMU(ctx, LaunchConfig{
		Arch:      golden.Arch,
		MemoryMB:  cfg.MemoryMB,
		CPUs:      cfg.CPUs,
		BootDisk:  overlay,
		DataDisk:  dataDisk,
		SeedISO:   seedISO,
		SSHPort:   sshPort,
		SerialLog: serialLog,
		PIDFile:   filepath.Join(workDir, "qemu.pid"),
		RunID:     "probe",
		BoxName:   "probe",
	})
	if err != nil {
		return fmt.Errorf("probe: %w", err)
	}
	defer StopQEMU(context.WithoutCancel(ctx), pid)
	stopTouch := make(chan struct{})
	defer close(stopTouch)
	_ = touchBakeProbeHeartbeat(cfg.tmpDir(), "probe")
	startBakeProbeHeartbeat(cfg.tmpDir(), "probe", stopTouch)
	client, err := waitForSSH(ctx, pid, sshPort, signer, hostKey, pinHostKeyCallback(hostKey), cfg.BootTimeout, serialLog)
	if err != nil {
		return fmt.Errorf("probe: %w", err)
	}
	defer client.close()
	if err := waitDockerInfo(ctx, client, dockerInfoPollTimeout); err != nil {
		return fmt.Errorf("probe: %w", err)
	}
	return os.WriteFile(golden.ProbedPath(), []byte(time.Now().UTC().Format(time.RFC3339)+"\n"), 0o644)
}

// execResult runs a command on an established client.
func execResult(ctx context.Context, client *sshClient, cmd string) (ExecResult, error) {
	return client.Exec(ctx, cmd, "", "")
}

// execStdout runs a command and returns trimmed stdout.
func execStdout(ctx context.Context, client *sshClient, cmd string) (string, error) {
	res, err := execResult(ctx, client, cmd)
	if err != nil {
		return "", err
	}
	if res.Failed() {
		return "", fmt.Errorf("%q failed: %s", cmd, util.OrDefault(util.FirstLine(res.Stderr), "no output"))
	}
	return strings.TrimSpace(res.Stdout), nil
}
