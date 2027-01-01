package box

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh"
)

// sshTestServer is an in-process SSH server for channel tests. It
// registers ed25519, ecdsa, and rsa host keys like a real Debian image
// does, so a client that does not pin its algorithm negotiates the
// wrong key.
type sshTestServer struct {
	hostKeys  []ssh.Signer
	listener  net.Listener
	mu        sync.Mutex
	handled   []string
	shellFunc func(cmd string) string
	// exitFunc, when set, overrides the per-command exit status.
	exitFunc func(cmd string) uint32
	// holdOpenAfterExit simulates a grandchild holding the session
	// stdio: the channel stays open past exit-status until the client
	// disconnects.
	holdOpenAfterExit bool
	// keepaliveMax, when positive, closes the connection after that
	// many keepalive requests instead of answering them forever.
	keepaliveMax int
}

// makeTestSigner builds an ssh.Signer of the given type for the
// multi-key server.
func makeTestSigner(t *testing.T, algo string) ssh.Signer {
	t.Helper()
	var priv any
	switch algo {
	case ssh.KeyAlgoED25519:
		_, key, err := ed25519.GenerateKey(rand.Reader)
		require.NoError(t, err)
		priv = key
	case ssh.KeyAlgoECDSA256:
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		require.NoError(t, err)
		priv = key
	case ssh.KeyAlgoRSA:
		key, err := rsa.GenerateKey(rand.Reader, 2048)
		require.NoError(t, err)
		priv = key
	default:
		t.Fatalf("unsupported test key algo %s", algo)
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	require.NoError(t, err)
	return parseSigner(t, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
}

func parseSigner(t *testing.T, pemBytes []byte) ssh.Signer {
	t.Helper()
	signer, err := LoadSigner(pemBytes)
	require.NoError(t, err)
	return signer
}

func newSSHTestServer(t *testing.T) *sshTestServer {
	t.Helper()
	s := &sshTestServer{
		hostKeys: []ssh.Signer{
			makeTestSigner(t, ssh.KeyAlgoED25519),
			makeTestSigner(t, ssh.KeyAlgoECDSA256),
			makeTestSigner(t, ssh.KeyAlgoRSA),
		},
	}
	var listenerConfig net.ListenConfig
	listener, err := listenerConfig.Listen(context.Background(), "tcp4", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = listener.Close() })
	s.listener = listener
	return s
}

func (s *sshTestServer) port() int {
	return s.listener.Addr().(*net.TCPAddr).Port
}

// serve accepts one connection and handles sessions until the test ends.
func (s *sshTestServer) serve(t *testing.T) {
	t.Helper()
	go func() {
		for {
			conn, err := s.listener.Accept()
			if err != nil {
				return
			}
			go s.handle(t, conn)
		}
	}()
}

func (s *sshTestServer) handle(t *testing.T, conn net.Conn) {
	t.Helper()
	srv := ssh.ServerConfig{
		NoClientAuth: true,
	}
	for _, key := range s.hostKeys {
		srv.AddHostKey(key)
	}
	sshConn, channels, requests, err := ssh.NewServerConn(conn, &srv)
	if err != nil {
		return
	}
	defer func() { _ = sshConn.Close() }()
	go s.handleRequests(requests, sshConn)
	for newChannel := range channels {
		if newChannel.ChannelType() == "direct-tcpip" {
			// Payload layout: target addr, target port, originator addr,
			// originator port (RFC 4254 section 7.2).
			var direct struct {
				Addr     string
				Port     uint32
				OrigAddr string
				OrigPort uint32
			}
			if err := ssh.Unmarshal(newChannel.ExtraData(), &direct); err != nil {
				_ = newChannel.Reject(ssh.ConnectionFailed, "bad direct-tcpip payload")
				continue
			}
			var dialer net.Dialer
			upstream, err := dialer.DialContext(context.Background(), "tcp", net.JoinHostPort(direct.Addr, strconv.FormatUint(uint64(direct.Port), 10)))
			if err != nil {
				_ = newChannel.Reject(ssh.ConnectionFailed, err.Error())
				continue
			}
			channel, _, err := newChannel.Accept()
			if err != nil {
				_ = upstream.Close()
				continue
			}
			go func() {
				var once sync.Once
				closeBoth := func() {
					once.Do(func() {
						_ = channel.Close()
						_ = upstream.Close()
					})
				}
				go func() {
					_, _ = io.Copy(upstream, channel)
					closeBoth()
				}()
				go func() {
					_, _ = io.Copy(channel, upstream)
					closeBoth()
				}()
			}()
			continue
		}
		if newChannel.ChannelType() != "session" {
			_ = newChannel.Reject(ssh.UnknownChannelType, "unsupported")
			continue
		}
		channel, requests, err := newChannel.Accept()
		if err != nil {
			return
		}
		go s.handleSession(channel, requests)
	}
}

// handleRequests answers global requests. With keepaliveMax set it
// stops answering and kills the connection after the limit, simulating
// a peer that stops responding to probes.
func (s *sshTestServer) handleRequests(requests <-chan *ssh.Request, conn ssh.Conn) {
	count := 0
	for req := range requests {
		if req.WantReply {
			_ = req.Reply(false, nil)
		}
		if req.Type == "keepalive@openssh.com" {
			count++
			if s.keepaliveMax > 0 && count >= s.keepaliveMax {
				_ = conn.Close()
				return
			}
		}
	}
}

func (s *sshTestServer) handleSession(channel ssh.Channel, requests <-chan *ssh.Request) {
	defer func() { _ = channel.Close() }()
	for req := range requests {
		switch req.Type {
		case "exec":
			var payload struct{ Command string }
			_ = ssh.Unmarshal(req.Payload, &payload)
			if req.WantReply {
				_ = req.Reply(true, nil)
			}
			// sudo sessions carry the real command on stdin. The client
			// always closes its write side, even when it sends nothing.
			stdinData, _ := io.ReadAll(channel)
			effective := payload.Command
			if trimmed := strings.TrimSpace(string(stdinData)); trimmed != "" {
				effective = trimmed
			}
			s.mu.Lock()
			handler := s.shellFunc
			s.handled = append(s.handled, effective)
			s.mu.Unlock()
			output := effective
			if handler != nil {
				output = handler(effective)
			}
			_, _ = fmt.Fprint(channel, output)
			code := uint32(0)
			if s.exitFunc != nil {
				code = s.exitFunc(effective)
			}
			_, _ = channel.SendRequest("exit-status", false, ssh.Marshal(struct{ Code uint32 }{code}))
			if s.holdOpenAfterExit {
				// The command exited but the channel never closes: end the
				// data stream and keep the channel open so the client sees
				// the zombie-session shape a grandchild leaves behind.
				_ = channel.CloseWrite()
				continue
			}
			return
		default:
			if req.WantReply {
				_ = req.Reply(false, nil)
			}
		}
	}
}

// dialTestClient connects to the test server with a fresh keypair and
// the pinned host key.
func dialTestClient(t *testing.T, srv *sshTestServer, hostKey ssh.PublicKey) *sshClient {
	t.Helper()
	privatePEM, _, err := GenerateKeyPair()
	require.NoError(t, err)
	signer, err := LoadSigner(privatePEM)
	require.NoError(t, err)
	client, err := dialSSH(sshDialConfig{
		host:      "127.0.0.1",
		port:      srv.port(),
		user:      "seclab",
		signer:    signer,
		hostKeyCb: pinHostKeyCallback(hostKey),
		pinned:    hostKey,
	})
	require.NoError(t, err)
	t.Cleanup(client.close)
	return client
}

func pinnedServerKey(t *testing.T, srv *sshTestServer) ssh.PublicKey {
	t.Helper()
	return srv.hostKeys[0].PublicKey()
}

func TestSSHDial_PinsHostKeyAlgorithm(t *testing.T) {
	t.Parallel()

	// Without HostKeyAlgorithms the default list prefers ECDSA and the
	// ed25519 pin would reject the handshake after a full boot timeout.
	srv := newSSHTestServer(t)
	srv.serve(t)

	privatePEM, _, err := GenerateKeyPair()
	require.NoError(t, err)
	signer, err := LoadSigner(privatePEM)
	require.NoError(t, err)

	pinned := srv.hostKeys[0].PublicKey()
	var seen []string
	client, err := dialSSH(sshDialConfig{
		host:           "127.0.0.1",
		port:           srv.port(),
		user:           "seclab",
		signer:         signer,
		hostKeyCb:      pinHostKeyCallback(pinned),
		pinned:         pinned,
		onHandshakeKey: func(keyType string) { seen = append(seen, keyType) },
	})
	require.NoError(t, err)
	t.Cleanup(client.close)
	require.NotEmpty(t, seen)
	assert.Equal(t, []string{ssh.KeyAlgoED25519}, seen)

	res, err := client.Exec(t.Context(), "echo hi", "", "")
	require.NoError(t, err)
	assert.Equal(t, "echo hi", res.Stdout)
}

func TestSSHDial_UnpinnedNegotiatesWrongKey(t *testing.T) {
	t.Parallel()

	// The pin must carry a HostKeyAlgorithms restriction: an unpinned
	// client negotiates ECDSA and the ed25519 pin rejects it.
	srv := newSSHTestServer(t)
	srv.serve(t)

	privatePEM, _, err := GenerateKeyPair()
	require.NoError(t, err)
	signer, err := LoadSigner(privatePEM)
	require.NoError(t, err)

	_, err = ssh.Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(srv.port())), &ssh.ClientConfig{
		User:            "seclab",
		Auth:            []ssh.AuthMethod{ssh.PublicKeys(signer)},
		HostKeyCallback: pinHostKeyCallback(pinnedServerKey(t, srv)),
		Timeout:         dialTimeout,
	})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "host key mismatch")
}

func TestSSHExec(t *testing.T) {
	t.Parallel()

	srv := newSSHTestServer(t)
	srv.serve(t)
	client := dialTestClient(t, srv, pinnedServerKey(t, srv))

	t.Run("captures stdout", func(t *testing.T) {
		res, err := client.Exec(t.Context(), "echo hi", "", "")
		require.NoError(t, err)
		assert.Equal(t, "echo hi", res.Stdout)
		assert.Zero(t, res.ExitCode)
		assert.False(t, res.Failed())
		assert.Positive(t, res.Duration)
	})

	t.Run("command travels verbatim", func(t *testing.T) {
		_, err := client.Exec(t.Context(), "sudo -n sh -s", "", "")
		require.NoError(t, err)
		srv.mu.Lock()
		defer srv.mu.Unlock()
		assert.Contains(t, srv.handled, "sudo -n sh -s")
	})
}

func TestSSHExecOutputCap(t *testing.T) {
	t.Parallel()

	srv := newSSHTestServer(t)
	srv.shellFunc = func(string) string { return strings.Repeat("x", 2*execOutputCapBytes) }
	srv.serve(t)

	evidenceDir := t.TempDir()
	client := dialTestClient(t, srv, pinnedServerKey(t, srv))
	res, err := client.Exec(t.Context(), "big", "", filepath.Join(evidenceDir, "1.log"))
	require.NoError(t, err)
	assert.True(t, res.Truncated)
	assert.Len(t, res.Stdout, execOutputCapBytes)
	assert.NotEmpty(t, res.EvidenceLog)
	assert.Contains(t, res.Stderr, "[seclab: output truncated")

	full, err := os.ReadFile(res.EvidenceLog)
	require.NoError(t, err)
	assert.Len(t, full, 2*execOutputCapBytes)
}

func TestSSHHostKeyPin(t *testing.T) {
	t.Parallel()

	srv := newSSHTestServer(t)
	srv.serve(t)

	privatePEM, _, err := GenerateKeyPair()
	require.NoError(t, err)
	signer, err := LoadSigner(privatePEM)
	require.NoError(t, err)

	// A different key than the server presents.
	otherPrivate, _, err := GenerateKeyPair()
	require.NoError(t, err)
	otherSigner, err := LoadSigner(otherPrivate)
	require.NoError(t, err)

	_, err = ssh.Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(srv.port())), &ssh.ClientConfig{
		User:            "seclab",
		Auth:            []ssh.AuthMethod{ssh.PublicKeys(signer)},
		HostKeyCallback: pinHostKeyCallback(otherSigner.PublicKey()),
		Timeout:         dialTimeout,
	})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "host key mismatch")
}

func TestLoadPinnedHostKey(t *testing.T) {
	t.Parallel()

	t.Run("parses authorized key line", func(t *testing.T) {
		privatePEM, public, err := GenerateKeyPair()
		require.NoError(t, err)
		_, err = LoadSigner(privatePEM)
		require.NoError(t, err)
		path := filepath.Join(t.TempDir(), "hostkey")
		require.NoError(t, os.WriteFile(path, []byte(public+"\n"), 0o600))
		key, err := LoadPinnedHostKey(path)
		require.NoError(t, err)
		assert.Equal(t, "ssh-ed25519", key.Type())
	})

	t.Run("rejects empty", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "hostkey")
		require.NoError(t, os.WriteFile(path, []byte("  \n"), 0o600))
		_, err := LoadPinnedHostKey(path)
		assert.Error(t, err)
	})

	t.Run("rejects garbage", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "hostkey")
		require.NoError(t, os.WriteFile(path, []byte("not a key"), 0o600))
		_, err := LoadPinnedHostKey(path)
		assert.Error(t, err)
	})

	t.Run("rejects missing file", func(t *testing.T) {
		_, err := LoadPinnedHostKey(filepath.Join(t.TempDir(), "missing"))
		assert.Error(t, err)
	})
}

func TestSSHForwardRoundTrip(t *testing.T) {
	t.Parallel()

	srv := newSSHTestServer(t)
	srv.serve(t)
	client := dialTestClient(t, srv, pinnedServerKey(t, srv))

	// A guest-side echo server reached through the SSH connection.
	var listenerConfig net.ListenConfig
	guestListener, err := listenerConfig.Listen(context.Background(), "tcp4", "127.0.0.1:0")
	require.NoError(t, err)
	defer func() { _ = guestListener.Close() }()
	go func() {
		for {
			conn, err := guestListener.Accept()
			if err != nil {
				return
			}
			go func() {
				_, _ = io.Copy(conn, conn)
				_ = conn.Close()
			}()
		}
	}()
	guestPort := guestListener.Addr().(*net.TCPAddr).Port

	localPort, err := client.Forward(t.Context(), "127.0.0.1", guestPort)
	require.NoError(t, err)
	require.NotZero(t, localPort)

	// The dial happens through the SSH client, so point the forward at
	// the in-process guest listener address.
	var dialer net.Dialer
	conn, err := dialer.DialContext(context.Background(), "tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(localPort)))
	require.NoError(t, err)
	msg := "round-trip"
	_, err = conn.Write([]byte(msg))
	require.NoError(t, err)
	require.NoError(t, conn.SetReadDeadline(time.Now().Add(5*time.Second)))
	buf := make([]byte, len(msg))
	_, err = io.ReadFull(conn, buf)
	require.NoError(t, err)
	assert.Equal(t, msg, string(buf))
	require.NoError(t, conn.Close())
}

func TestSSHClientClose(t *testing.T) {
	t.Parallel()

	srv := newSSHTestServer(t)
	srv.serve(t)
	client := dialTestClient(t, srv, pinnedServerKey(t, srv))
	client.close()
	assert.NotPanics(t, client.close)
}

func TestExecResultFailed(t *testing.T) {
	t.Parallel()

	var zero ExecResult
	assert.False(t, zero.Failed())
	assert.True(t, ExecResult{ExitCode: 1}.Failed())
}

func TestSSHKeepaliveDetectsDeadPeer(t *testing.T) {
	t.Parallel()

	srv := newSSHTestServer(t)
	srv.keepaliveMax = 1
	srv.serve(t)

	privatePEM, _, err := GenerateKeyPair()
	require.NoError(t, err)
	signer, err := LoadSigner(privatePEM)
	require.NoError(t, err)

	pinned := pinnedServerKey(t, srv)
	client, err := dialSSH(sshDialConfig{
		host:              "127.0.0.1",
		port:              srv.port(),
		user:              "seclab",
		signer:            signer,
		hostKeyCb:         pinHostKeyCallback(pinned),
		pinned:            pinned,
		keepaliveInterval: 20 * time.Millisecond,
	})
	require.NoError(t, err)
	t.Cleanup(client.close)

	res, err := client.Exec(t.Context(), "probe", "", "")
	require.NoError(t, err)
	assert.Equal(t, "probe", res.Stdout)

	// The keepalive goroutine closes the dead connection within one to
	// two intervals. The next Exec fails until a reconnect dials fresh.
	require.Eventually(t, func() bool {
		_, err := client.Exec(t.Context(), "probe", "", "")
		return err != nil
	}, 2*time.Second, 10*time.Millisecond, "keepalive must surface the dead connection")

	require.NoError(t, client.reconnect(t.Context()))
	res, err = client.Exec(t.Context(), "after reconnect", "", "")
	require.NoError(t, err)
	assert.Equal(t, "after reconnect", res.Stdout)
}

func TestSSHReconnectRebindsForwards(t *testing.T) {
	t.Parallel()

	srv := newSSHTestServer(t)
	srv.serve(t)
	client := dialTestClient(t, srv, pinnedServerKey(t, srv))

	var listenerConfig net.ListenConfig
	guestListener, err := listenerConfig.Listen(context.Background(), "tcp4", "127.0.0.1:0")
	require.NoError(t, err)
	defer func() { _ = guestListener.Close() }()
	guestPort := guestListener.Addr().(*net.TCPAddr).Port

	_, err = client.Forward(t.Context(), "127.0.0.1", guestPort)
	require.NoError(t, err)
	before := client.Generation()

	// Kill the raw connection so the next exec triggers a reconnect.
	raw, err := client.rawClient()
	require.NoError(t, err)
	require.NoError(t, raw.Close())

	require.NoError(t, client.reconnect(t.Context()))

	client.mu.Lock()
	listeners := len(client.listeners)
	client.mu.Unlock()
	assert.Equal(t, 1, listeners, "forward must be rebound exactly once")
	assert.Equal(t, before+1, client.Generation())

	// A second reconnect must still leave exactly one forward: the spec
	// list is rebuilt from scratch, never appended to.
	raw, err = client.rawClient()
	require.NoError(t, err)
	require.NoError(t, raw.Close())
	require.NoError(t, client.reconnect(t.Context()))

	client.mu.Lock()
	listeners = len(client.listeners)
	forwards := len(client.forwards)
	client.mu.Unlock()
	assert.Equal(t, 1, listeners, "two reconnects still leave one listener")
	assert.Equal(t, 1, forwards, "the forward spec list never accumulates")
	assert.Equal(t, before+2, client.Generation())
}

func TestSSHCloseForward(t *testing.T) {
	t.Parallel()

	srv := newSSHTestServer(t)
	srv.serve(t)
	client := dialTestClient(t, srv, pinnedServerKey(t, srv))

	portA, err := client.Forward(t.Context(), "127.0.0.1", 1)
	require.NoError(t, err)
	portB, err := client.Forward(t.Context(), "127.0.0.1", 2)
	require.NoError(t, err)

	require.NoError(t, client.CloseForward(portA))
	client.mu.Lock()
	listeners := len(client.listeners)
	forwards := len(client.forwards)
	client.mu.Unlock()
	assert.Equal(t, 1, listeners, "only the closed forward's listener is gone")
	assert.Equal(t, 1, forwards, "only the closed forward's spec is gone")

	// The port is released: a fresh listen on it succeeds.
	var lc net.ListenConfig
	l, err := lc.Listen(context.Background(), "tcp4", fmt.Sprintf("127.0.0.1:%d", portA))
	require.NoError(t, err)
	_ = l.Close()

	// Unknown ports are a no-op, and B still works.
	require.NoError(t, client.CloseForward(portA))
	require.NoError(t, client.CloseForward(portB))
	client.mu.Lock()
	listeners = len(client.listeners)
	client.mu.Unlock()
	assert.Zero(t, listeners)
}

func TestSSHReconnectConcurrentCollapse(t *testing.T) {
	t.Parallel()

	srv := newSSHTestServer(t)
	srv.serve(t)
	client := dialTestClient(t, srv, pinnedServerKey(t, srv))

	before := client.Generation()
	const callers = 4
	errs := make(chan error, callers)
	var wg sync.WaitGroup
	for range callers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs <- client.reconnect(t.Context())
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		require.NoError(t, err)
	}
	assert.Equal(t, before+1, client.Generation(), "concurrent reconnects dial once")
}

func TestSSHExecBackgroundChildReturns(t *testing.T) {
	t.Parallel()

	srv := newSSHTestServer(t)
	srv.holdOpenAfterExit = true
	srv.serve(t)
	client := dialTestClient(t, srv, pinnedServerKey(t, srv))

	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	done := make(chan error, 1)
	var res ExecResult
	go func() {
		var err error
		res, err = client.Exec(ctx, "bg-child", "", "")
		done <- err
	}()
	select {
	case err := <-done:
		require.NoError(t, err)
		assert.Equal(t, "bg-child", res.Stdout)
	case <-time.After(pumpDrainGrace + 10*time.Second):
		t.Fatal("Exec did not return within the pump drain grace")
	}
}
