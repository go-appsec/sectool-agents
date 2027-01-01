package box

// Box is one running lab VM: its process, disks, SSH client, and the
// BoxAPI surface the controller drives it through. The Manager owns the
// lifecycle; this file holds the per-box operations.

import (
	"context"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"

	"github.com/go-appsec/sectool-agents/secagent/util"
	"golang.org/x/crypto/ssh"
)

// Box is one running lab VM: its process, disks, SSH client, and the
// BoxAPI surface the controller drives it through. The Manager owns the
// lifecycle; this file holds the per-box operations.

// Name is the box name within the run.
func (b *Box) Name() string {
	return b.name
}

// SSHHost is always loopback: every box is reachable only through its
// hostfwd listener on 127.0.0.1.
func (b *Box) SSHHost() string {
	return "127.0.0.1"
}

// SSHPort is the allocated hostfwd port.
func (b *Box) SSHPort() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.sshPort
}

// PublishedPorts returns the hostfwd mappings allocated at boot: host
// loopback port to guest port.
func (b *Box) PublishedPorts() []PublishedPort {
	b.mu.Lock()
	defer b.mu.Unlock()
	return slices.Clone(b.published)
}

// allocatePorts holds the SSH hostfwd port plus every published guest
// port for the lifetime of the run. On failure every port allocated so
// far is released so a later retry does not leak them.
func (b *Box) allocatePorts(ctx context.Context, cfg ManagerConfig, alloc *PortAllocator) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.sshPort != 0 {
		return nil
	}
	sshPort, err := alloc.Allocate(ctx)
	if err != nil {
		return err
	}
	b.sshPort = sshPort
	for _, p := range cfg.Published {
		host, err := alloc.Allocate(ctx)
		if err != nil {
			releasePorts(alloc, sshPort, b.published)
			b.published = nil
			b.sshPort = 0
			return err
		}
		b.published = append(b.published, PublishedPort{Host: host, Guest: p.Guest, Proto: p.Proto})
	}
	return nil
}

// launch starts QEMU immediately after releasing the held port
// sockets, shrinking the bind window to milliseconds. It records the
// daemonized pid and its /proc starttime, so teardown never signals a
// recycled pid.
func (b *Box) launch(ctx context.Context, alloc *PortAllocator) error {
	cfg := b.launchConfig()
	releasePorts(alloc, cfg.SSHPort, cfg.Published)
	pid, err := LaunchQEMU(ctx, cfg)
	if err != nil {
		return err
	}
	start, _ := procStartTime(pid)
	b.mu.Lock()
	b.pid = pid
	b.pidStart = start
	b.mu.Unlock()
	return nil
}

// teardown closes forwards and the SSH connection and stops QEMU. It
// is cleanup and never fails the caller. A canceled context escalates
// to SIGKILL quickly.
func (b *Box) teardown(ctx context.Context) {
	b.mu.Lock()
	client := b.client
	b.client = nil
	pid := b.pid
	pidStart := b.pidStart
	b.mu.Unlock()
	if client != nil {
		client.close()
	}
	stopQEMU(ctx, pid, pidStart)
	b.mu.Lock()
	b.pid = 0
	b.pidStart = 0
	b.mu.Unlock()
}

// entry snapshots the box for run.json.
func (b *Box) entry() BoxEntry {
	b.mu.Lock()
	defer b.mu.Unlock()
	start, _ := procStartTime(b.pid)
	published := make(map[string]int, len(b.published))
	for _, p := range b.published {
		published[strconv.Itoa(p.Guest)] = p.Host
	}
	return BoxEntry{
		Name:      b.name,
		PID:       b.pid,
		StartTime: start,
		SSHPort:   b.sshPort,
		Published: published,
		Disks:     []string{b.disks.Boot, b.disks.Data},
	}
}

// Exec runs a command as seclab over SSH and returns its output. sudo
// is available to the caller inside the command string. Every exec has
// the context deadline and never allocates a PTY. A transport failure
// reconnects once before the error is returned.
func (b *Box) Exec(ctx context.Context, cmd string) (ExecResult, error) {
	client, err := b.currentClient()
	if err != nil {
		return ExecResult{}, err
	}
	res, err := client.Exec(ctx, cmd, "", b.nextEvidencePath())
	// Only a failure before the command started is retried: one that
	// broke mid-run may have taken effect already
	if err != nil && ctx.Err() == nil && !errors.Is(err, errExecStarted) {
		if rerr := client.reconnect(ctx); rerr == nil {
			return client.Exec(ctx, cmd, "", b.nextEvidencePath())
		}
	}
	return res, err
}

// ExecSudo runs a command as root. The command travels over stdin to
// sudo's shell so no quoting is ever needed.
func (b *Box) ExecSudo(ctx context.Context, cmd string) (ExecResult, error) {
	client, err := b.currentClient()
	if err != nil {
		return ExecResult{}, err
	}
	res, err := client.Exec(ctx, "sudo -n sh -s", cmd, b.nextEvidencePath())
	if err != nil && ctx.Err() == nil && !errors.Is(err, errExecStarted) {
		if rerr := client.reconnect(ctx); rerr == nil {
			return client.Exec(ctx, "sudo -n sh -s", cmd, b.nextEvidencePath())
		}
	}
	return res, err
}

// execSudoChecked runs a command as root and turns a non-zero exit into
// an error carrying stderr.
func (b *Box) execSudoChecked(ctx context.Context, cmd string) (ExecResult, error) {
	res, err := b.ExecSudo(ctx, cmd)
	if err != nil {
		return res, err
	}
	if res.Failed() {
		return res, fmt.Errorf("%q failed: %s", cmd, util.OrDefault(util.FirstLine(res.Stderr), "no output"))
	}
	return res, nil
}

// Forward opens a local TCP forward to a guest address and returns the
// allocated local port. Listeners close on Teardown.
func (b *Box) Forward(ctx context.Context, guestAddr string, guestPort int) (int, error) {
	client, err := b.currentClient()
	if err != nil {
		return 0, err
	}
	return client.Forward(ctx, guestAddr, guestPort)
}

// CloseForward closes one forward opened through Forward.
func (b *Box) CloseForward(localPort int) error {
	client, err := b.currentClient()
	if err != nil {
		return err
	}
	return client.CloseForward(localPort)
}

// nextEvidencePath numbers evidence logs under evidence/exec so an
// over-cap exec keeps its full output as <n>.log.
func (b *Box) nextEvidencePath() string {
	return filepath.Join(b.runDir, "evidence", "exec", strconv.FormatInt(b.execSeq.Add(1), 10)+".log")
}
func (b *Box) pidValue() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.pid
}
func (b *Box) launchConfig() LaunchConfig {
	b.mu.Lock()
	defer b.mu.Unlock()
	return LaunchConfig{
		Arch:      b.golden.Arch,
		MemoryMB:  b.memMB,
		CPUs:      b.cpus,
		BootDisk:  b.disks.Boot,
		DataDisk:  b.disks.Data,
		SeedISO:   b.disks.SeedISO,
		SSHPort:   b.sshPort,
		Published: b.published,
		SerialLog: b.disks.SerialLog,
		PIDFile:   b.disks.PIDFile,
		RunID:     filepath.Base(b.runDir),
		BoxName:   b.name,
	}
}
func (b *Box) setClient(client *sshClient) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.client != nil {
		b.client.close()
	}
	b.client = client
}
func (b *Box) currentClient() (*sshClient, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.client == nil {
		return nil, fmt.Errorf("box %s: no ssh client, Ensure has not completed", b.name)
	}
	return b.client, nil
}

// Box is one QEMU VM running dockerd. It is the substrate half of the
// control channel: exec, SFTP, forwards, and the network policy applier.
type Box struct {
	name      string
	runDir    string
	disks     runDisks
	golden    GoldenImage
	runSigner ssh.Signer
	hostKey   ssh.PublicKey
	progress  io.Writer

	memMB int
	cpus  int

	mu        sync.Mutex
	client    *sshClient
	sshPort   int
	published []PublishedPort
	pid       int
	pidStart  int64

	execSeq atomic.Int64

	// jumpWarn announces each family's DOCKER-USER jump failure once per
	// bout across the policy applies of one box.
	jumpWarn warnOnce
}

// releasePorts closes the held sockets for the SSH port and the
// published ports so QEMU's hostfwd bind does not hit EADDRINUSE.
func releasePorts(alloc *PortAllocator, sshPort int, published []PublishedPort) {
	alloc.ClosePort(sshPort)
	for _, pp := range published {
		alloc.ClosePort(pp.Host)
	}
}
