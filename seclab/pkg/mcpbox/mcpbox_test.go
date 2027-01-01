package mcpbox

import (
	"context"
	"errors"
	"net"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/go-appsec/sectool-agents/secagent/agent"
	"github.com/go-appsec/sectool-agents/seclab/pkg/box"
	"github.com/go-appsec/sectool-agents/seclab/pkg/box/boxtest"
)

// forwardBox records forwards and closes so the Conn's lifecycle is visible.
type forwardBox struct {
	*boxtest.FakeBox
	port    int
	forward int
	closed  []int
}

func (f *forwardBox) Forward(context.Context, string, int) (int, error) {
	f.forward++
	return f.port, nil
}

func (f *forwardBox) CloseForward(localPort int) error {
	f.closed = append(f.closed, localPort)
	return nil
}

var _ box.BoxAPI = (*forwardBox)(nil)

// freePort returns a loopback port nothing listens on.
func freePort(t *testing.T) int {
	t.Helper()
	var lc net.ListenConfig
	l, err := lc.Listen(context.Background(), "tcp4", "127.0.0.1:0")
	require.NoError(t, err)
	port := l.Addr().(*net.TCPAddr).Port
	require.NoError(t, l.Close())
	return port
}

func TestEstablishHandshakeFailureClosesForward(t *testing.T) {
	t.Parallel()

	port := freePort(t)
	fb := &forwardBox{FakeBox: boxtest.NewFakeBox(), port: port}

	conn, err := Establish(t.Context(), fb, 8877, 1<<20)
	require.Error(t, err, "nothing answers on the forwarded port")
	assert.Nil(t, conn)
	assert.Equal(t, 1, fb.forward)
	assert.Equal(t, []int{port}, fb.closed, "the forward is released when the handshake fails")
}

func TestConnCloseNilSafe(t *testing.T) {
	t.Parallel()

	require.NoError(t, (&Conn{}).Close())
}

// TestConnCloseClosesForward pins that a successful Conn's closer reaches
// the box's CloseForward with the forwarded port.
func TestConnCloseClosesForward(t *testing.T) {
	t.Parallel()

	fb := &forwardBox{FakeBox: boxtest.NewFakeBox(), port: freePort(t)}
	conn := &Conn{Defs: []agent.ToolDef{{Name: "mcp__sectool__x"}}, closer: forwardCloser{box: fb, port: fb.port}}
	require.NoError(t, conn.Close())
	assert.Equal(t, []int{fb.port}, fb.closed)
	assert.Equal(t, "mcp__sectool__x", conn.Defs[0].Name)
}

// TestCloseAllFirstError pins the closer's error ordering.
func TestCloseAllFirstError(t *testing.T) {
	t.Parallel()

	first := errors.New("first")
	var calls int
	cs := closeAll{
		closeFunc(func() error { calls++; return first }),
		closeFunc(func() error { calls++; return errors.New("second") }),
	}
	require.ErrorIs(t, cs.Close(), first)
	assert.Equal(t, 2, calls, "every closer runs")
}

type closeFunc func() error

func (f closeFunc) Close() error { return f() }
