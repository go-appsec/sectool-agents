// Package mcpbox connects the controller to the in-box sectool MCP server
// over an SSH local forward.
package mcpbox

import (
	"context"
	"fmt"
	"io"

	"github.com/go-appsec/sectool-agents/secagent/agent"
	"github.com/go-appsec/sectool-agents/secagent/mcp"
	"github.com/go-appsec/sectool-agents/seclab/pkg/box"
)

// Conn is one established in-box sectool connection: the tool defs and
// the closer that releases the MCP client and its SSH forward together.
type Conn struct {
	Defs   []agent.ToolDef
	closer io.Closer
}

// Close releases the MCP client and the forward it rode.
func (c *Conn) Close() error {
	if c.closer == nil {
		return nil
	}
	return c.closer.Close()
}

// Establish forwards a host loopback port to the in-box sectool MCP port
// and completes the MCP handshake. The returned defs carry the
// mcp__sectool__ prefix and maxResultBytes caps each tool result. The
// caller must Close the Conn, or the forward stays bound until the box
// is torn down.
func Establish(ctx context.Context, bx box.BoxAPI, mcpPort int, maxResultBytes int) (*Conn, error) {
	local, err := bx.Forward(ctx, "127.0.0.1", mcpPort)
	if err != nil {
		return nil, fmt.Errorf("mcpbox: forward to in-box sectool on %d: %w", mcpPort, err)
	}
	url := fmt.Sprintf("http://127.0.0.1:%d/mcp", local)
	client, defs, err := mcp.Establish(ctx, url, "mcp__sectool__", maxResultBytes)
	if err != nil {
		_ = bx.CloseForward(local)
		return nil, fmt.Errorf("mcpbox: handshake at %s: %w", url, err)
	}
	return &Conn{
		Defs: defs,
		closer: closeAll{
			client,
			forwardCloser{box: bx, port: local},
		},
	}, nil
}

// forwardCloser closes one forward by its local port.
type forwardCloser struct {
	box  box.BoxAPI
	port int
}

func (f forwardCloser) Close() error { return f.box.CloseForward(f.port) }

// closeAll closes every closer, returning the first error.
type closeAll []io.Closer

func (cs closeAll) Close() error {
	var first error
	for _, c := range cs {
		if err := c.Close(); err != nil && first == nil {
			first = err
		}
	}
	return first
}
