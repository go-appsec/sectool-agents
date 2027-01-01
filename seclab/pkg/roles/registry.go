package roles

import (
	"fmt"

	"github.com/go-appsec/sectool-agents/secagent/agent"
)

// Registry resolves tool names to handlers and stamps every dispatch with
// the phase gate. It is the single enforcement point: a tool called in the
// wrong phase or by the wrong role returns an is_error result with a one-line
// reason, and never reaches the handler.
type Registry struct {
	handlers     map[string]agent.ToolHandler
	descriptions map[string]string
	schemas      map[string]map[string]any
}

// NewRegistry returns an empty registry.
func NewRegistry() *Registry {
	return &Registry{
		handlers:     map[string]agent.ToolHandler{},
		descriptions: map[string]string{},
		schemas:      map[string]map[string]any{},
	}
}

// Register wires one tool handler under name with the JSON schema the
// model sees for its arguments. Registering twice replaces.
func (r *Registry) Register(name, description string, schema map[string]any, h agent.ToolHandler) {
	r.handlers[name] = h
	r.descriptions[name] = description
	r.schemas[name] = schema
}

// RegisterExternal wires externally sourced defs (the in-box sectool MCP
// surface) under their own names so the gate covers them like in-process
// tools, keeping their schemas.
func (r *Registry) RegisterExternal(defs []agent.ToolDef) {
	for _, d := range defs {
		r.Register(d.Name, d.Description, d.Schema, d.Handler)
	}
}

// ToolDefs resolves names into tool definitions for role during phase.
// Assembly is the enforcement point: a name outside the role's phase
// allowance fails here and never reaches an agent. Each role agent only
// ever receives its own bound set, so no dispatch-time re-check is
// needed.
func (r *Registry) ToolDefs(role string, phase Phase, names []string) ([]agent.ToolDef, error) {
	out := make([]agent.ToolDef, 0, len(names))
	for _, name := range names {
		h, ok := r.handlers[name]
		if !ok {
			return nil, fmt.Errorf("roles: no handler registered for tool %s", name)
		}
		if err := Allow(role, phase, name); err != nil {
			return nil, err
		}
		out = append(out, agent.ToolDef{
			Name:        name,
			Description: r.descriptions[name],
			Schema:      r.schemas[name],
			Handler:     h,
		})
	}
	return out, nil
}
