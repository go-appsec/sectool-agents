package box

// Local forwards over the control channel (ssh -L): one loopback
// listener per forward, rebuilt on reconnect, closable by port.

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"strconv"
	"sync"

	"github.com/go-analyze/bulk"
)

// forwardSpec is one local forward to re-create after a reconnect.
type forwardSpec struct {
	guestAddr string
	guestPort int
	// localPort is the host port the listener holds, 0 until bound.
	localPort int
}

// Forward opens a local TCP listener on host loopback and tunnels every
// accepted connection to the guest address over the SSH connection,
// like ssh -L. It returns the allocated local port. Forwards are
// re-created with new local ports when the connection is re-established.
func (c *sshClient) Forward(ctx context.Context, guestAddr string, guestPort int) (int, error) {
	listener, err := c.listenForward(ctx, forwardSpec{guestAddr: guestAddr, guestPort: guestPort})
	if err != nil {
		return 0, err
	}
	return listener.Addr().(*net.TCPAddr).Port, nil
}

// listenForward opens one forward listener, starts the accept loop, and
// records the spec for re-creation after reconnects.
func (c *sshClient) listenForward(ctx context.Context, spec forwardSpec) (net.Listener, error) {
	var listenerConfig net.ListenConfig
	listener, err := listenerConfig.Listen(ctx, "tcp4", "127.0.0.1:0")
	if err != nil {
		return nil, fmt.Errorf("forward: listen: %w", err)
	}
	target := net.JoinHostPort(spec.guestAddr, strconv.Itoa(spec.guestPort))
	spec.localPort = listener.Addr().(*net.TCPAddr).Port
	c.mu.Lock()
	if c.stopped {
		c.mu.Unlock()
		_ = listener.Close()
		return nil, errors.New("forward: client is closed")
	}
	c.listeners = append(c.listeners, listener)
	c.forwards = append(c.forwards, spec)
	c.mu.Unlock()

	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go c.pipeForward(conn, target)
		}
	}()
	return listener, nil
}

// CloseForward closes the forward bound to localPort and forgets its spec,
// so a re-established forward replaces it instead of accumulating. A port
// with no forward is a no-op.
func (c *sshClient) CloseForward(localPort int) error {
	c.mu.Lock()
	var listener net.Listener
	for i, l := range c.listeners {
		if addr, ok := l.Addr().(*net.TCPAddr); ok && addr.Port == localPort {
			listener = l
			c.listeners = slices.Delete(c.listeners, i, i+1)
			break
		}
	}
	c.forwards = bulk.SliceFilterInPlace(func(s forwardSpec) bool { return s.localPort != localPort }, c.forwards)
	c.mu.Unlock()
	if listener == nil {
		return nil
	}
	return listener.Close()
}
func (c *sshClient) pipeForward(conn net.Conn, target string) {
	client, err := c.rawClient()
	if err != nil {
		_ = conn.Close()
		return
	}
	remote, err := client.Dial("tcp", target)
	if err != nil {
		_ = conn.Close()
		return
	}
	var once sync.Once
	closeBoth := func() {
		once.Do(func() {
			_ = conn.Close()
			_ = remote.Close()
		})
	}
	go func() {
		_, _ = io.Copy(remote, conn)
		closeBoth()
	}()
	go func() {
		_, _ = io.Copy(conn, remote)
		closeBoth()
	}()
}
