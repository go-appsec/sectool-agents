package author

import (
	"context"
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/go-analyze/bulk"

	"github.com/go-appsec/sectool-agents/secagent/agent"
	"github.com/go-appsec/sectool-agents/secagent/mcp"
)

// attachPrefix matches the in-box sectool tool naming (pkg/mcpbox).
const attachPrefix = "mcp__sectool__"

// attachResultCap caps one attached sectool tool result.
const attachResultCap = 256 << 10

// EstablishFunc dials a sectool MCP server and returns its tool defs
// plus a closer for the connection. mcp.Establish sits behind it.
type EstablishFunc func(ctx context.Context, url string) ([]agent.ToolDef, io.Closer, error)

// mcpEstablish is the production EstablishFunc.
func mcpEstablish(ctx context.Context, url string) ([]agent.ToolDef, io.Closer, error) {
	client, defs, err := mcp.Establish(ctx, url, attachPrefix, attachResultCap)
	if err != nil {
		return nil, nil, err
	}
	return defs, client, nil
}

// readOnlyPrefixes is the allow-list of read-only sectool tool families
// /attach exposes. Anything else is excluded, so the attached
// author can read flows and analysis but never mutate lab state.
var readOnlyPrefixes = []string{
	"flow_", "proxy_poll", "proxy_history", "crawl_", "diff_", "find_",
	"oast_poll", "notes_get", "notes_list", "encode", "hash", "jwt",
}

// ReadOnlyToolDefs filters attached sectool tools to the read-only
// allow-list.
func ReadOnlyToolDefs(defs []agent.ToolDef) []agent.ToolDef {
	return bulk.SliceFilter(isReadOnlyTool, defs)
}

// isReadOnlyTool reports whether one attached tool is on the read-only
// allow-list.
func isReadOnlyTool(def agent.ToolDef) bool {
	name := strings.TrimPrefix(def.Name, attachPrefix)
	return slices.ContainsFunc(readOnlyPrefixes, func(prefix string) bool {
		return strings.HasPrefix(name, prefix)
	})
}

// attach connects to a host-side sectool MCP and installs its read-only
// tool subset. A previous attach connection is closed, so /attach
// twice never leaks one.
func (s *session) attach(ctx context.Context, url string) {
	defs, closer, err := s.cfg.Establish(ctx, url)
	if err != nil {
		_, _ = fmt.Fprintf(s.cfg.Err, "attach: %v\n", err)
		return
	}
	ro := ReadOnlyToolDefs(defs)
	s.mu.Lock()
	previous := s.attachCloser
	s.attachDefs = ro
	s.attachCloser = closer
	s.mu.Unlock()
	if previous != nil {
		_ = previous.Close()
	}
	s.refreshTools()
	_, _ = fmt.Fprintf(s.cfg.Out, "attached %d read-only sectool tools from %s\n", len(ro), url)
}

// detach removes the attached sectool tools and closes the connection.
func (s *session) detach() {
	s.mu.Lock()
	s.attachDefs = nil
	closer := s.attachCloser
	s.attachCloser = nil
	s.mu.Unlock()
	s.refreshTools()
	if closer != nil {
		_ = closer.Close()
	}
	_, _ = fmt.Fprintln(s.cfg.Out, "detached sectool tools")
}

// closeAttached releases the attach connection at session end.
func (s *session) closeAttached() {
	s.mu.Lock()
	closer := s.attachCloser
	s.attachCloser = nil
	s.mu.Unlock()
	if closer != nil {
		_ = closer.Close()
	}
}

// refreshTools reinstalls the tool set with the attached defs.
func (s *session) refreshTools() {
	s.mu.Lock()
	defs := append(slices.Clone(s.baseTools), s.attachDefs...)
	s.mu.Unlock()
	s.cfg.Agent.SetTools(defs)
}
