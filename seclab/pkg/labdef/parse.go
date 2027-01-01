package labdef

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/go-appsec/sectool-agents/seclab/pkg/operator"
	"gopkg.in/yaml.v3"
)

// Parse decodes the lab definition from strict YAML, applies defaults,
// and validates the cross-field rules. Unknown keys are rejected with
// the JSON path and line number in the error.
func Parse(data []byte) (*Definition, error) {
	dec := yaml.NewDecoder(bytes.NewReader(data))
	var root yaml.Node
	if err := dec.Decode(&root); err != nil {
		return nil, fmt.Errorf("labdef: %w", err)
	}
	if root.Kind != yaml.DocumentNode || len(root.Content) == 0 {
		return nil, errors.New("labdef: document is empty")
	}
	// Decode stops at the first document, a second one is a paste error
	var extra yaml.Node
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return nil, errors.New("labdef: expected a single YAML document")
	}
	p := &parser{}
	def := p.definition(root.Content[0])
	if len(p.errs) > 0 {
		return nil, fmt.Errorf("invalid lab definition:\n%w", errors.Join(p.errs...))
	}
	ApplyDefaults(def)
	if err := def.Validate(); err != nil {
		return nil, err
	}
	return def, nil
}

// ParseFile reads and parses the lab definition at path.
func ParseFile(path string) (*Definition, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("labdef: %w", err)
	}
	return Parse(data)
}

// parser accumulates decode errors so one run reports every problem.
type parser struct {
	errs []error
}

func (p *parser) fail(n *yaml.Node, path, format string, args ...any) {
	msg := fmt.Sprintf(format, args...)
	p.errs = append(p.errs, fmt.Errorf("%s: %s (line %d)", path, msg, n.Line))
}

// field is one mapping entry with its resolved JSON path.
type field struct {
	key  *yaml.Node
	val  *yaml.Node
	path string
}

// fields walks a mapping node, rejecting duplicate keys and reporting
// each entry with its JSON path.
func (p *parser) fields(n *yaml.Node, base string, fn func(f field)) {
	if isNull(n) {
		return
	}
	if n.Kind != yaml.MappingNode {
		p.fail(n, base, "expected a mapping")
		return
	}
	seen := make(map[string]struct{}, len(n.Content)/2)
	for i := 0; i+1 < len(n.Content); i += 2 {
		key, val := n.Content[i], n.Content[i+1]
		if key.Kind != yaml.ScalarNode {
			p.fail(key, base, "expected a scalar key")
			continue
		}
		path := childPath(base, key.Value)
		if _, ok := seen[key.Value]; ok {
			p.fail(key, path, "duplicate field")
			continue
		}
		seen[key.Value] = struct{}{}
		fn(field{key: key, val: val, path: path})
	}
}

func (p *parser) definition(n *yaml.Node) *Definition {
	var def Definition
	p.fields(n, "", func(f field) {
		switch f.key.Value {
		case "apiVersion":
			def.APIVersion = p.str(f.val, f.path)
			if def.APIVersion != APIVersion {
				p.fail(f.val, f.path, "must be %q", APIVersion)
			}
		case "name":
			def.Name = p.str(f.val, f.path)
		case "description":
			def.Description = p.str(f.val, f.path)
		case "source":
			def.Source = p.source(f.val, f.path)
		case "build":
			def.Build = p.steps(f.val, f.path)
		case "start":
			def.Start = p.start(f.val, f.path)
		case "health":
			def.Health = p.gates(f.val, f.path)
		case "vantages":
			def.Vantages = p.vantages(f.val, f.path)
		case "networks":
			def.Networks = p.networks(f.val, f.path)
		case "accounts":
			def.Accounts = p.accounts(f.val, f.path)
		case "examples":
			def.Examples = p.strSeq(f.val, f.path)
		case "intentional":
			def.Intentional = p.intentional(f.val, f.path)
		case "network":
			def.Network = p.networkConfig(f.val, f.path)
		case "oast":
			def.OAST = p.oast(f.val, f.path)
			// Only a mode written in the document counts as explicit
			if def.OAST.Mode != "" {
				def.oastExplicit = true
			}
		case "publish":
			def.Publish = p.strSeq(f.val, f.path)
		case "artifacts":
			def.Artifacts = p.strSeq(f.val, f.path)
		case "placement":
			def.Placement = p.placement(f.val, f.path)
		default:
			p.fail(f.key, f.path, "unknown field")
		}
	})
	return &def
}

func (p *parser) source(n *yaml.Node, base string) Source {
	var src Source
	p.fields(n, base, func(f field) {
		switch f.key.Value {
		case "kind":
			src.Kind = SourceKind(p.str(f.val, f.path))
		case "path":
			src.Path = p.str(f.val, f.path)
		case "copy":
			src.Copy = p.strSeq(f.val, f.path)
		default:
			p.fail(f.key, f.path, "unknown field")
		}
	})
	return src
}

func (p *parser) steps(n *yaml.Node, base string) []Step {
	if isNull(n) {
		return nil
	}
	if n.Kind != yaml.SequenceNode {
		p.fail(n, base, "expected a list")
		return nil
	}
	out := make([]Step, 0, len(n.Content))
	for i, item := range n.Content {
		path := fmt.Sprintf("%s[%d]", base, i)
		var step Step
		p.fields(item, path, func(f field) {
			switch f.key.Value {
			case "run":
				step.Run = p.str(f.val, f.path)
			default:
				p.fail(f.key, f.path, "unknown field")
			}
		})
		out = append(out, step)
	}
	return out
}

func (p *parser) start(n *yaml.Node, base string) Start {
	var st Start
	p.fields(n, base, func(f field) {
		switch f.key.Value {
		case "compose":
			st.Compose = p.str(f.val, f.path)
		case "project":
			st.Project = p.str(f.val, f.path)
		case "post":
			st.Post = p.strSeq(f.val, f.path)
		default:
			p.fail(f.key, f.path, "unknown field")
		}
	})
	return st
}

func (p *parser) gates(n *yaml.Node, base string) []HealthGate {
	if isNull(n) {
		return nil
	}
	if n.Kind != yaml.SequenceNode {
		p.fail(n, base, "expected a list")
		return nil
	}
	out := make([]HealthGate, 0, len(n.Content))
	for i, item := range n.Content {
		path := fmt.Sprintf("%s[%d]", base, i)
		out = append(out, p.gate(item, path))
	}
	return out
}

func (p *parser) gate(n *yaml.Node, base string) HealthGate {
	var g HealthGate
	p.fields(n, base, func(f field) {
		switch f.key.Value {
		case "name":
			g.Name = p.str(f.val, f.path)
		case "from":
			g.From = p.str(f.val, f.path)
		case "http":
			g.HTTP = p.httpGate(f.val, f.path)
		case "script":
			g.Script = p.str(f.val, f.path)
		case "timeout":
			g.Timeout = p.duration(f.val, f.path)
		case "pre_accounts":
			g.PreAccounts = p.boolean(f.val, f.path)
		default:
			p.fail(f.key, f.path, "unknown field")
		}
	})
	return g
}

func (p *parser) httpGate(n *yaml.Node, base string) *HTTPGate {
	if isNull(n) {
		return nil
	}
	var h HTTPGate
	p.fields(n, base, func(f field) {
		switch f.key.Value {
		case "url":
			h.URL = p.str(f.val, f.path)
		case "status":
			h.Status = p.intScalar(f.val, f.path)
		case "timeout":
			h.Timeout = p.duration(f.val, f.path)
		default:
			p.fail(f.key, f.path, "unknown field")
		}
	})
	return &h
}

func (p *parser) vantages(n *yaml.Node, base string) map[string]Vantage {
	if isNull(n) {
		return nil
	}
	out := make(map[string]Vantage)
	p.fields(n, base, func(f field) {
		var v Vantage
		p.fields(f.val, f.path, func(g field) {
			switch g.key.Value {
			case "image":
				v.Image = p.str(g.val, g.path)
			case "networks":
				v.Networks = p.strSeq(g.val, g.path)
			case "command":
				v.Command = p.strSeq(g.val, g.path)
			case "box":
				v.Box = p.str(g.val, g.path)
			case "caps":
				v.Caps = p.strSeq(g.val, g.path)
			case "devices":
				v.Devices = p.strSeq(g.val, g.path)
			case "env":
				v.Env = p.strMap(g.val, g.path)
			case "dns":
				v.DNS = p.str(g.val, g.path)
			case "hostname":
				v.Hostname = p.str(g.val, g.path)
			default:
				p.fail(g.key, g.path, "unknown field")
			}
		})
		out[f.key.Value] = v
	})
	return out
}

func (p *parser) networks(n *yaml.Node, base string) map[string]Network {
	if isNull(n) {
		return nil
	}
	out := make(map[string]Network)
	p.fields(n, base, func(f field) {
		var net Network
		p.fields(f.val, f.path, func(g field) {
			switch g.key.Value {
			case "internal":
				net.Internal = p.boolean(g.val, g.path)
			case "box":
				net.Box = p.str(g.val, g.path)
			default:
				p.fail(g.key, g.path, "unknown field")
			}
		})
		out[f.key.Value] = net
	})
	return out
}

func (p *parser) accounts(n *yaml.Node, base string) map[string]Account {
	if isNull(n) {
		return nil
	}
	out := make(map[string]Account)
	p.fields(n, base, func(f field) {
		var acct Account
		p.fields(f.val, f.path, func(g field) {
			switch g.key.Value {
			case "create":
				p.fields(g.val, g.path, func(h field) {
					switch h.key.Value {
					case "service":
						acct.Create.Service = p.str(h.val, h.path)
					case "run":
						acct.Create.Run = p.str(h.val, h.path)
					default:
						p.fail(h.key, h.path, "unknown field")
					}
				})
			case "tier":
				acct.Tier = p.str(g.val, g.path)
			default:
				p.fail(g.key, g.path, "unknown field")
			}
		})
		out[f.key.Value] = acct
	})
	return out
}

func (p *parser) intentional(n *yaml.Node, base string) []Intentional {
	if isNull(n) {
		return nil
	}
	if n.Kind != yaml.SequenceNode {
		p.fail(n, base, "expected a list")
		return nil
	}
	out := make([]Intentional, 0, len(n.Content))
	for i, item := range n.Content {
		path := fmt.Sprintf("%s[%d]", base, i)
		var entry Intentional
		p.fields(item, path, func(f field) {
			switch f.key.Value {
			case "id":
				entry.ID = p.str(f.val, f.path)
			case "tier":
				entry.Tier = Tier(p.str(f.val, f.path))
			case "description":
				entry.Description = p.str(f.val, f.path)
			case "apply":
				entry.Apply = p.apply(f.val, f.path)
			default:
				p.fail(f.key, f.path, "unknown field")
			}
		})
		out = append(out, entry)
	}
	return out
}

func (p *parser) apply(n *yaml.Node, base string) Apply {
	var a Apply
	p.fields(n, base, func(f field) {
		switch f.key.Value {
		case "op":
			a.Op = operator.Op(p.str(f.val, f.path))
		case "service":
			a.Service = p.str(f.val, f.path)
		case "env":
			a.Env = p.strMap(f.val, f.path)
		default:
			p.fail(f.key, f.path, "unknown field")
		}
	})
	return a
}

func (p *parser) networkConfig(n *yaml.Node, base string) NetworkConfig {
	var cfg NetworkConfig
	p.fields(n, base, func(f field) {
		switch f.key.Value {
		case "mode":
			cfg.Mode = NetworkMode(p.str(f.val, f.path))
		case "allow":
			cfg.Allow = p.strSeq(f.val, f.path)
		default:
			p.fail(f.key, f.path, "unknown field")
		}
	})
	return cfg
}

func (p *parser) oast(n *yaml.Node, base string) OASTConfig {
	var cfg OASTConfig
	p.fields(n, base, func(f field) {
		switch f.key.Value {
		case "mode":
			cfg.Mode = OASTMode(p.str(f.val, f.path))
		default:
			p.fail(f.key, f.path, "unknown field")
		}
	})
	return cfg
}

func (p *parser) placement(n *yaml.Node, base string) Placement {
	var pl Placement
	p.fields(n, base, func(f field) {
		switch f.key.Value {
		case "box":
			pl.Box = p.str(f.val, f.path)
		default:
			p.fail(f.key, f.path, "unknown field")
		}
	})
	return pl
}

// str decodes a scalar string. A null node yields "" so required
// checks report the missing value.
func (p *parser) str(n *yaml.Node, path string) string {
	if isNull(n) {
		return ""
	}
	if n.Kind != yaml.ScalarNode || n.Tag != "!!str" {
		p.fail(n, path, "expected a string")
		return ""
	}
	return n.Value
}

func (p *parser) boolean(n *yaml.Node, path string) bool {
	if isNull(n) {
		return false
	}
	if n.Kind != yaml.ScalarNode || n.Tag != "!!bool" {
		p.fail(n, path, "expected a boolean")
		return false
	}
	var out bool
	if err := n.Decode(&out); err != nil {
		p.fail(n, path, "invalid boolean: %v", err)
	}
	return out
}

func (p *parser) intScalar(n *yaml.Node, path string) int {
	if isNull(n) {
		return 0
	}
	if n.Kind != yaml.ScalarNode || n.Tag != "!!int" {
		p.fail(n, path, "expected an integer")
		return 0
	}
	var out int
	if err := n.Decode(&out); err != nil {
		p.fail(n, path, "invalid integer: %v", err)
	}
	return out
}

// duration decodes a Go duration string such as 120s or 2m.
func (p *parser) duration(n *yaml.Node, path string) time.Duration {
	s := p.str(n, path)
	if s == "" {
		return 0
	}
	d, err := time.ParseDuration(s)
	if err != nil || d <= 0 {
		p.fail(n, path, "invalid duration %q", s)
		return 0
	}
	return d
}

func (p *parser) strSeq(n *yaml.Node, path string) []string {
	if isNull(n) {
		return nil
	}
	if n.Kind != yaml.SequenceNode {
		p.fail(n, path, "expected a list")
		return nil
	}
	out := make([]string, 0, len(n.Content))
	for i, item := range n.Content {
		out = append(out, p.str(item, fmt.Sprintf("%s[%d]", path, i)))
	}
	return out
}

func (p *parser) strMap(n *yaml.Node, path string) map[string]string {
	if isNull(n) {
		return nil
	}
	out := make(map[string]string)
	p.fields(n, path, func(f field) {
		out[f.key.Value] = p.str(f.val, f.path)
	})
	return out
}

func childPath(base, key string) string {
	if base == "" {
		return key
	}
	return base + "." + key
}

func isNull(n *yaml.Node) bool {
	return n == nil || (n.Kind == yaml.ScalarNode && n.Tag == "!!null")
}
