package box

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"
)

// Exec output handling constants. Combined output is capped at 1 MiB.
// Anything beyond that is truncated with a marker and the full output
// is kept under evidence/exec/.
const (
	execOutputCapBytes = 1 << 20
	keepaliveInterval  = 30 * time.Second
	dialTimeout        = 5 * time.Second

	// pumpDrainGrace bounds the pump drain after the command exits: the
	// remaining output is bounded by the SSH window, so a slow drain here
	// is a grandchild holding the pipes.
	pumpDrainGrace = 5 * time.Second
)

// ExecResult is the outcome of one guest command.
type ExecResult struct {
	Stdout      string
	Stderr      string
	ExitCode    int
	Duration    time.Duration
	Truncated   bool
	EvidenceLog string
}

// Failed reports a non-zero exit code.
func (r ExecResult) Failed() bool {
	return r.ExitCode != 0
}

// execOutput enforces the shared output budget across both streams and
// tees the full output into an evidence file.
type execOutput struct {
	mu           sync.Mutex
	left         int64
	truncated    bool
	evidencePath string
	evidenceFile *os.File
}

func newExecOutput(evidencePath string) *execOutput {
	return &execOutput{left: execOutputCapBytes, evidencePath: evidencePath}
}

// writer returns a writer for one output stream. Both streams share
// the budget and the evidence file.
func (o *execOutput) writer() *execStreamWriter {
	return &execStreamWriter{out: o}
}

func (o *execOutput) closeEvidence(keep bool) (string, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.evidenceFile == nil {
		return "", nil
	}
	path := o.evidencePath
	if err := o.evidenceFile.Close(); err != nil {
		return "", err
	}
	o.evidenceFile = nil
	if !keep {
		_ = os.Remove(path)
		return "", nil
	}
	return path, nil
}

type execStreamWriter struct {
	out *execOutput
	buf bytes.Buffer
}

// Write tees into the evidence file, appends up to the remaining budget
// into the result buffer, and always claims the full write so the SSH
// pipe keeps flowing.
func (w *execStreamWriter) Write(p []byte) (int, error) {
	o := w.out
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.evidenceFile == nil && o.evidencePath != "" {
		if err := os.MkdirAll(filepath.Dir(o.evidencePath), 0o755); err == nil {
			f, err := os.OpenFile(o.evidencePath, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
			if err == nil {
				o.evidenceFile = f
			}
		}
	}
	if o.evidenceFile != nil {
		_, _ = o.evidenceFile.Write(p)
	}
	n := len(p)
	if int64(n) > o.left {
		n = int(o.left)
	}
	if n > 0 {
		w.buf.Write(p[:n])
	}
	if n < len(p) {
		o.truncated = true
	}
	o.left -= int64(n)
	return len(p), nil
}

func (c sshDialConfig) addr() string {
	return net.JoinHostPort(c.host, strconv.Itoa(c.port))
}

// clientConfig renders the wire config. With a pinned key, its type is
// the only offered host-key algorithm: x/crypto's default list prefers
// ECDSA and RSA, so a Debian server presenting its ECDSA key would
// otherwise fail the ED25519 pin after a full boot timeout.
func (c sshDialConfig) clientConfig() *ssh.ClientConfig {
	cb := c.hostKeyCb
	if c.onHandshakeKey != nil {
		onKey := c.onHandshakeKey
		cb = func(host string, remote net.Addr, key ssh.PublicKey) error {
			onKey(key.Type())
			if c.hostKeyCb == nil {
				return nil
			}
			return c.hostKeyCb(host, remote, key)
		}
	}
	cfg := &ssh.ClientConfig{
		User:            c.user,
		Auth:            []ssh.AuthMethod{ssh.PublicKeys(c.signer)},
		HostKeyCallback: cb,
		Timeout:         dialTimeout,
	}
	if c.pinned != nil {
		cfg.HostKeyAlgorithms = []string{c.pinned.Type()}
	}
	return cfg
}

// sshClient wraps one ssh.Client with keepalive, exec, SFTP, and local
// forward support. It is safe for concurrent use.
type sshClient struct {
	cfg sshDialConfig

	mu        sync.Mutex
	client    *ssh.Client
	listeners []net.Listener
	forwards  []forwardSpec
	stopped   bool
	stoppedCh chan struct{}
	wg        sync.WaitGroup
	// reconnectMu serializes reconnects so two concurrent transport
	// failures never both redial and rebuild the forwards.
	reconnectMu sync.Mutex
	// generation increments on every successful reconnect so callers can
	// detect that forwards were rebound.
	generation atomic.Uint64
	// keepaliveStarted guards the one long-lived keepalive goroutine,
	// which outlives reconnects.
	keepaliveStarted bool
	// keepaliveInterval defaults to the package const, tests shorten it.
	keepaliveInterval time.Duration
}

// startKeepalive launches the keepalive goroutine once for the life of
// the client. Reconnects reuse it.
func (c *sshClient) startKeepalive() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.keepaliveStarted || c.stopped {
		return
	}
	c.keepaliveStarted = true
	c.wg.Add(1)
	go c.keepalive()
}

// keepalive probes the connection on a ticker for as long as the client
// lives, across reconnects. A probe with no reply inside one interval
// means the connection is dead: close it so the next caller reconnects.
func (c *sshClient) keepalive() {
	defer c.wg.Done()
	ticker := time.NewTicker(c.keepaliveInterval)
	defer ticker.Stop()
	for {
		select {
		case <-c.stoppedChan():
			return
		case <-ticker.C:
		}
		client, err := c.rawClient()
		if err != nil {
			continue
		}
		reply := make(chan error, 1)
		go func() {
			_, _, sendErr := client.SendRequest("keepalive@openssh.com", true, nil)
			reply <- sendErr
		}()
		select {
		case <-c.stoppedChan():
			return
		case sendErr := <-reply:
			if sendErr == nil {
				continue
			}
		case <-time.After(c.keepaliveInterval):
		}
		_ = client.Close()
	}
}

// errExecStarted marks a transport failure after the remote command was
// already started, so callers never re-run a command that may have
// taken effect.
var errExecStarted = errors.New("command started before the transport failed")

// reconnect replaces the underlying client, dropping any previous one.
// Concurrent callers collapse: a caller that arrives after another
// reconnect completed returns nil without dialing again.
func (c *sshClient) reconnect(ctx context.Context) error {
	seen := c.Generation()
	c.reconnectMu.Lock()
	defer c.reconnectMu.Unlock()
	if c.Generation() != seen {
		return nil
	}
	c.mu.Lock()
	stopped := c.stopped
	c.mu.Unlock()
	if stopped {
		return errors.New("ssh: client is closed")
	}
	client, err := ssh.Dial("tcp", c.cfg.addr(), c.cfg.clientConfig())
	if err != nil {
		return fmt.Errorf("ssh %s: %w", c.cfg.addr(), err)
	}
	c.mu.Lock()
	if c.stopped {
		c.mu.Unlock()
		_ = client.Close()
		return errors.New("ssh: client is closed")
	}
	if c.client != nil {
		_ = c.client.Close()
	}
	c.client = client
	// Listeners from the old connection are dead. Close and clear them,
	// and clear the spec list with them, so the re-created forwards are
	// the only ones recorded and never accumulate across reconnects.
	listeners := c.listeners
	c.listeners = nil
	forwards := c.forwards
	c.forwards = nil
	c.mu.Unlock()
	for _, l := range listeners {
		_ = l.Close()
	}

	// Listeners are rebound. Local ports change and callers re-run
	// mcpbox.Establish via the manager's generation hook.
	for _, spec := range forwards {
		if _, fErr := c.Forward(ctx, spec.guestAddr, spec.guestPort); fErr != nil {
			return fmt.Errorf("ssh: re-create forward to %s: %w", net.JoinHostPort(spec.guestAddr, strconv.Itoa(spec.guestPort)), fErr)
		}
	}
	c.mu.Lock()
	c.generation.Add(1)
	c.mu.Unlock()
	c.startKeepalive()
	return nil
}

// Generation counts successful reconnects. Forward local ports change
// across a reconnect, so callers compare it and re-establish.
func (c *sshClient) Generation() uint64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.generation.Load()
}

func (c *sshClient) rawClient() (*ssh.Client, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.client == nil {
		return nil, fmt.Errorf("ssh: no connection to %s", c.cfg.host)
	}
	return c.client, nil
}

func (c *sshClient) stoppedChan() <-chan struct{} {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.stoppedCh
}

// close tears down listeners, keepalive, and the connection.
func (c *sshClient) close() {
	c.mu.Lock()
	if c.stopped {
		c.mu.Unlock()
		return
	}
	c.stopped = true
	close(c.stoppedCh)
	listeners := c.listeners
	c.listeners = nil
	client := c.client
	c.client = nil
	c.mu.Unlock()

	for _, l := range listeners {
		_ = l.Close()
	}
	if client != nil {
		_ = client.Close()
	}
	c.wg.Wait()
}

// Exec runs cmd in the guest and captures output under the shared cap.
// stdin, when non-empty, is fed to the command.
func (c *sshClient) Exec(ctx context.Context, cmd string, stdin string, evidencePath string) (ExecResult, error) {
	start := time.Now()

	// Session setup runs in a goroutine so a stuck NewSession or Start
	// still honors the context deadline.
	type setup struct {
		session *ssh.Session
		stdout  io.Reader
		stderr  io.Reader
		err     error
	}
	setupCh := make(chan setup, 1)
	cancelSetup := make(chan struct{})
	var setupWg sync.WaitGroup
	setupWg.Add(1)
	go func() {
		defer setupWg.Done()
		client, err := c.rawClient()
		if err != nil {
			setupCh <- setup{err: err}
			return
		}
		session, err := client.NewSession()
		if err != nil {
			select {
			case setupCh <- setup{err: fmt.Errorf("ssh: open session: %w", err)}:
			case <-cancelSetup:
			}
			return
		}
		// Close on the error paths only. A delivered session belongs to
		// the caller.
		var delivered bool
		defer func() {
			if !delivered {
				_ = session.Close()
			}
		}()
		if stdin != "" {
			session.Stdin = strings.NewReader(stdin)
		}
		stdout, err := session.StdoutPipe()
		if err != nil {
			select {
			case setupCh <- setup{err: fmt.Errorf("ssh: stdout pipe: %w", err)}:
			case <-cancelSetup:
			}
			return
		}
		stderr, err := session.StderrPipe()
		if err != nil {
			select {
			case setupCh <- setup{err: fmt.Errorf("ssh: stderr pipe: %w", err)}:
			case <-cancelSetup:
			}
			return
		}
		if err := session.Start(cmd); err != nil {
			select {
			case setupCh <- setup{err: fmt.Errorf("ssh: start %q: %w", cmd, err)}:
			case <-cancelSetup:
				_ = session.Signal(ssh.SIGKILL)
			}
			return
		}
		select {
		case setupCh <- setup{session: session, stdout: stdout, stderr: stderr}:
			delivered = true
		case <-cancelSetup:
			_ = session.Signal(ssh.SIGKILL)
		}
	}()

	var s setup
	select {
	case s = <-setupCh:
	case <-ctx.Done():
		close(cancelSetup)
		setupWg.Wait()
		return ExecResult{}, ctx.Err()
	}
	if s.err != nil {
		return ExecResult{}, s.err
	}
	session := s.session
	defer func() { _ = session.Close() }()

	out := newExecOutput(evidencePath)
	stdoutW := out.writer()
	stderrW := out.writer()
	var pump sync.WaitGroup
	pump.Add(2)
	go func() {
		defer pump.Done()
		_, _ = io.Copy(stdoutW, s.stdout)
	}()
	go func() {
		defer pump.Done()
		_, _ = io.Copy(stderrW, s.stderr)
	}()

	waitCh := make(chan error, 1)
	go func() {
		waitCh <- session.Wait()
	}()

	// Pump EOF means the command's stdio ended. The session can still
	// linger when a grandchild keeps the channel open, so every wait on
	// it is bounded and forced closed on timeout.
	drained := make(chan struct{})
	go func() {
		pump.Wait()
		close(drained)
	}()

	var waitErr error
	var ctxErr error
	var done bool
	for !done {
		select {
		case waitErr = <-waitCh:
			done = true
		case <-drained:
			// Stdio ended but the session never closed: the command
			// exited and a grandchild is holding the channel.
			select {
			case waitErr = <-waitCh:
			case <-time.After(pumpDrainGrace):
				_ = session.Close()
				waitErr = <-waitCh
			}
			done = true
		case <-ctx.Done():
			ctxErr = ctx.Err()
			_ = session.Signal(ssh.SIGKILL)
			select {
			case waitErr = <-waitCh:
			case <-time.After(3 * time.Second):
			}
			// Close the channel so the pumps see EOF even when a
			// grandchild inherited the session stdio (daemonized commands).
			_ = session.Close()
			done = true
		}
	}
	// The command has exited, so the remaining output is bounded by the
	// SSH window: a slow drain here is a grandchild holding the pipes.
	select {
	case <-drained:
	case <-time.After(pumpDrainGrace):
		// Close the channel so the pumps see EOF even when a grandchild
		// inherited the session stdio (daemonized commands).
		_ = session.Close()
		<-drained
	}

	result := ExecResult{
		Stdout:   stdoutW.buf.String(),
		Stderr:   stderrW.buf.String(),
		Duration: time.Since(start),
	}
	out.mu.Lock()
	truncated := out.truncated
	out.mu.Unlock()
	if truncated {
		path, closeErr := out.closeEvidence(true)
		if closeErr != nil {
			if ctxErr == nil {
				return result, fmt.Errorf("ssh: keep evidence: %w", closeErr)
			}
		}
		if path != "" {
			result.Truncated = true
			result.EvidenceLog = path
			result.Stderr += "\n[seclab: output truncated at 1MiB, full log: " + path + "]"
		}
	} else {
		_, _ = out.closeEvidence(false)
	}

	exitCode := 0
	if ctxErr != nil {
		result.ExitCode = 255
		return result, ctxErr
	}
	var exitErr *ssh.ExitError
	if errors.As(waitErr, &exitErr) {
		exitCode = exitErr.ExitStatus()
	} else if waitErr != nil {
		var missing *ssh.ExitMissingError
		if errors.As(waitErr, &missing) {
			exitCode = 255
		} else {
			// The command was running when the transport failed
			return result, fmt.Errorf("ssh: run %q: %w: %w", cmd, errExecStarted, waitErr)
		}
	}
	result.ExitCode = exitCode
	return result, nil
}

// sftpClient opens an SFTP subsystem client. The caller closes it.
func (c *sshClient) sftpClient() (*sftp.Client, error) {
	client, err := c.rawClient()
	if err != nil {
		return nil, err
	}
	sftpClient, err := sftp.NewClient(client)
	if err != nil {
		return nil, fmt.Errorf("sftp: %w", err)
	}
	return sftpClient, nil
}
