// Package boxtest provides FakeBox, the BoxAPI test double for
// controller tests, plus a scripted-call harness matching FakeAgent's
// role in secagent tests.
package boxtest

import (
	"context"
	"fmt"
	"os"
	"path"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/go-appsec/sectool-agents/seclab/pkg/box"
)

// Call is one recorded BoxAPI call.
type Call struct {
	Kind string // exec, exec_sudo, push, pull, forward, net_policy
	Cmd  string // exec command, push/pull paths, or forward target
}

// String renders the call for assertions.
func (c Call) String() string {
	return c.Kind + "(" + c.Cmd + ")"
}

// ScriptedExec is the queued response for one exec call.
type ScriptedExec struct {
	Stdout   string
	Stderr   string
	ExitCode int
	Err      error
}

// dockerDeniedResult mirrors what a real box returns when an
// unprivileged command touches the docker daemon socket. The seclab
// user is not in the docker group, so docker commands
// must go through ExecSudo.
func dockerDeniedResult() (box.ExecResult, error) {
	return box.ExecResult{
		Stderr:   "permission denied while trying to connect to the Docker daemon socket",
		ExitCode: 1,
	}, nil
}

// mentionsDocker reports whether a shell command line names docker as a
// standalone word. The controller never embeds the literal word docker
// as data, so a token scan is sufficient.
func mentionsDocker(cmd string) bool {
	return slices.Contains(strings.Fields(cmd), "docker")
}

// FakeBox implements box.BoxAPI with scripted exec results, in-memory
// pushed files, and a recorded call list.
type FakeBox struct {
	mu sync.Mutex

	// EnforceDockerSudo makes unprivileged Exec reject docker commands
	// like the real box does. NewFakeBox sets it true.
	EnforceDockerSudo bool

	// ExecScripts are consumed in order and the last one repeats. A
	// ScriptFunc overrides the queue when set.
	ExecScripts []ScriptedExec
	ScriptFunc  func(cmd string) (ScriptedExec, bool)

	PushedFiles  map[string][]byte
	PullErr      error
	ForwardPort  int
	ForwardErr   error
	NetPolicyErr error

	// ComposeModel, when set, gates exec commands against a minimal
	// model of the in-box environment.
	ComposeModel *ComposeModel

	Calls       []Call
	NetPolicies []box.NetPolicy
}

var _ box.BoxAPI = (*FakeBox)(nil)

// NewFakeBox returns an empty FakeBox whose execs succeed with no
// output and whose privilege boundary matches the real box.
func NewFakeBox() *FakeBox {
	return &FakeBox{PushedFiles: make(map[string][]byte), EnforceDockerSudo: true}
}

func (f *FakeBox) record(kind, cmd string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.Calls = append(f.Calls, Call{Kind: kind, Cmd: cmd})
}

// ExecRecords returns every exec command issued, in order.
func (f *FakeBox) ExecRecords() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	for _, c := range f.Calls {
		if c.Kind == "exec" || c.Kind == "exec_sudo" {
			out = append(out, c.Kind+":"+c.Cmd)
		}
	}
	return out
}

func (f *FakeBox) Exec(_ context.Context, cmd string) (box.ExecResult, error) {
	f.record("exec", cmd)
	if f.enforced(cmd) {
		return dockerDeniedResult()
	}
	return f.scripted(cmd)
}

func (f *FakeBox) ExecSudo(_ context.Context, cmd string) (box.ExecResult, error) {
	f.record("exec_sudo", cmd)
	return f.scripted(cmd)
}

// enforced reports whether the privilege boundary rejects this
// unprivileged command.
func (f *FakeBox) enforced(cmd string) bool {
	f.mu.Lock()
	enforce := f.EnforceDockerSudo
	f.mu.Unlock()
	return enforce && mentionsDocker(cmd)
}

func (f *FakeBox) scripted(cmd string) (box.ExecResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.ScriptFunc != nil {
		if scripted, ok := f.ScriptFunc(cmd); ok {
			return box.ExecResult{Stdout: scripted.Stdout, Stderr: scripted.Stderr, ExitCode: scripted.ExitCode}, scripted.Err
		}
	}
	if len(f.ExecScripts) > 0 {
		script := f.ExecScripts[0]
		if len(f.ExecScripts) > 1 {
			f.ExecScripts = f.ExecScripts[1:]
		}
		if script.Err != nil {
			return box.ExecResult{}, script.Err
		}
		return box.ExecResult{Stdout: script.Stdout, Stderr: script.Stderr, ExitCode: script.ExitCode}, nil
	}
	// Explicit scripting wins, the model gates whatever is left.
	if res, handled := f.composeModelResult(cmd); handled {
		return res, nil
	}
	return box.ExecResult{}, nil
}

func (f *FakeBox) PushFile(_ context.Context, local, remote string, mode uint32) error {
	f.record("push", local+"->"+remote)
	content, err := os.ReadFile(local)
	if err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.PushedFiles[remote] = content
	return nil
}

func (f *FakeBox) PullFile(_ context.Context, remote, local string) error {
	f.record("pull", remote+"->"+local)
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.PullErr != nil {
		return f.PullErr
	}
	content, ok := f.PushedFiles[remote]
	if !ok {
		return fmt.Errorf("fake: no pushed file at %s", remote)
	}
	return os.WriteFile(local, content, 0o600)
}

func (f *FakeBox) Forward(_ context.Context, guestAddr string, guestPort int) (int, error) {
	f.record("forward", fmt.Sprintf("%s:%d", guestAddr, guestPort))
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.ForwardErr != nil {
		return 0, f.ForwardErr
	}
	return f.ForwardPort, nil
}

// CloseForward records the close; the fake holds no listener.
func (f *FakeBox) CloseForward(localPort int) error {
	f.record("close_forward", strconv.Itoa(localPort))
	return nil
}

func (f *FakeBox) ApplyNetPolicy(_ context.Context, p box.NetPolicy) error {
	f.record("net_policy", string(p.Mode)+"/"+string(p.Phase))
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.NetPolicyErr != nil {
		return f.NetPolicyErr
	}
	f.NetPolicies = append(f.NetPolicies, p)
	return nil
}

// AppliedPolicies returns every policy applied so far.
func (f *FakeBox) AppliedPolicies() []box.NetPolicy {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.NetPolicies)
}

// ComposeModel is an opt-in minimal model of the in-box environment so
// command-shape bugs fail in unit tests: compose files must have been
// pushed, services and containers must exist, networks must be created
// before use, names must not collide, and pgrep/pkill are answered from a
// process table. A nil ComposeModel keeps the old always-succeed
// behavior.
type ComposeModel struct {
	// Services are the compose service names the labdef defines.
	Services map[string]bool
	// Containers are the known container names, such as the vantage
	// containers bring-up starts by name.
	Containers map[string]bool
	// Networks tracks created docker networks.
	Networks map[string]bool
	// Processes are the in-box process names pgrep finds. The box image
	// always runs dnsmasq. Sectool is visible only once registered.
	Processes map[string]bool

	mu         sync.Mutex
	extraFiles map[string]bool
}

// NewComposeModel returns a model with the box image's baseline: no
// services, containers, or networks yet, and dnsmasq running.
func NewComposeModel() *ComposeModel {
	return &ComposeModel{
		Services:   map[string]bool{},
		Containers: map[string]bool{},
		Networks:   map[string]bool{},
		Processes:  map[string]bool{"dnsmasq": true},
	}
}

// RegisterFile records an in-box file the box image already ships, so a
// compose -f reference to it succeeds without a push.
func (m *ComposeModel) RegisterFile(path string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.extraFiles == nil {
		m.extraFiles = map[string]bool{}
	}
	m.extraFiles[path] = true
}

// composeModelResult applies the model to one command line. The bool
// reports whether the model handled the command. Unmodeled commands fall
// through to the normal scripting path. The caller holds f.mu.
func (f *FakeBox) composeModelResult(cmd string) (box.ExecResult, bool) {
	m := f.ComposeModel
	if m == nil {
		return box.ExecResult{}, false
	}
	m.mu.Lock()
	defer m.mu.Unlock()

	segs := splitSegments(cmd)
	recognized := false
	for _, seg := range segs {
		if modeledShape(seg.cmd) {
			recognized = true
			break
		}
	}
	if !recognized {
		return box.ExecResult{}, false
	}

	// Evaluate the chain left to right: || runs the right side on
	// failure, && on success, and unmodeled segments succeed vacuously.
	var res box.ExecResult
	prevOK := true
	for _, seg := range segs {
		if seg.joiner == "&&" && !prevOK {
			continue
		}
		if seg.joiner == "||" && prevOK {
			continue
		}
		segRes, segOK, modeled := m.eval(f, seg.cmd)
		if !modeled {
			segRes, segOK = box.ExecResult{}, true
		}
		res = segRes
		prevOK = segOK
	}
	return res, true
}

// modeledShape reports whether a statement is a docker or pgrep shape
// the model gates, without evaluating it.
func modeledShape(stmt string) bool {
	stmt = strings.TrimPrefix(stmt, "cd /lab/src && ")
	return strings.HasPrefix(stmt, "docker ") || strings.HasPrefix(stmt, "pgrep ") ||
		strings.HasPrefix(stmt, "pkill ") || strings.HasPrefix(stmt, "nohup ")
}

// segment is one piece of a command line with its joiner: "", "&&", or
// "||", meaning how it attaches to the previous segment.
type segment struct {
	cmd    string
	joiner string
}

// splitSegments splits a command line on ;, &&, and ||, single-quote
// aware, preserving each joiner.
func splitSegments(cmd string) []segment {
	var out []segment
	var current strings.Builder
	joiner := ""
	quote := false
	appendSeg := func(next string) {
		out = append(out, segment{cmd: strings.TrimSpace(current.String()), joiner: joiner})
		current.Reset()
		joiner = next
	}
	for i := 0; i < len(cmd); i++ {
		c := cmd[i]
		if c == '\'' {
			quote = !quote
			current.WriteByte(c)
			continue
		}
		if quote {
			current.WriteByte(c)
			continue
		}
		switch {
		case c == ';':
			appendSeg("")
		case c == '&' && i+1 < len(cmd) && cmd[i+1] == '&':
			appendSeg("&&")
			i++
		case c == '|' && i+1 < len(cmd) && cmd[i+1] == '|':
			appendSeg("||")
			i++
		default:
			current.WriteByte(c)
		}
	}
	appendSeg("")
	return out
}

// eval applies the model to one statement. pgrep and pkill share the
// process table: pkill removes the named process. The bool reports
// whether the statement succeeded. Modeled reports whether the
// statement was a shape the model understands.
func (m *ComposeModel) eval(f *FakeBox, stmt string) (res box.ExecResult, ok bool, modeled bool) {
	stmt = strings.TrimPrefix(stmt, "cd /lab/src && ")
	stmt = stripRedirection(stmt)
	switch {
	case strings.HasPrefix(stmt, "pgrep "), strings.HasPrefix(stmt, "pkill "):
		fields := strings.Fields(stmt)
		var pattern string
		for i, field := range fields {
			if (field == "-x" || field == "-f") && i+1 < len(fields) {
				pattern = strings.Trim(fields[i+1], "'")
				break
			}
		}
		if pattern == "" || !m.Processes[pattern] {
			return box.ExecResult{ExitCode: 1}, false, true
		}
		if strings.HasPrefix(stmt, "pkill ") {
			delete(m.Processes, pattern)
			return box.ExecResult{}, true, true
		}
		return box.ExecResult{Stdout: "1234\n"}, true, true
	case strings.HasPrefix(stmt, "docker compose "):
		return m.evalCompose(f, stmt)
	case strings.HasPrefix(stmt, "docker "):
		return m.evalDocker(f, stmt)
	case strings.HasPrefix(stmt, "nohup "):
		// A backgrounded daemon joins the process table under its
		// binary's base name, so a later pgrep -x finds it.
		fields := strings.Fields(stmt)
		if len(fields) > 1 {
			if base := path.Base(fields[1]); base != "." && base != "/" {
				m.Processes[base] = true
			}
		}
		return box.ExecResult{}, true, true
	}
	return box.ExecResult{}, true, false
}

// evalCompose validates one docker compose invocation: the -f files must
// exist in-box and any named service must be defined.
func (m *ComposeModel) evalCompose(f *FakeBox, stmt string) (box.ExecResult, bool, bool) {
	fields := splitFields(stmt)
	var sub string
	var services []string
	for i := 2; i < len(fields); i++ {
		switch {
		case fields[i] == "-f" && i+1 < len(fields):
			file := strings.Trim(fields[i+1], "'")
			if _, pushed := f.PushedFiles["/lab/src/"+file]; !pushed {
				// The caller holds m.mu.
				if _, known := m.extraFiles["/lab/src/"+file]; !known {
					return box.ExecResult{Stderr: "no such file: " + file, ExitCode: 1}, false, true
				}
			}
			i++
		case fields[i] == "-p" && i+1 < len(fields):
			i++
		case sub == "":
			sub = fields[i]
		case !strings.HasPrefix(fields[i], "-"):
			services = append(services, fields[i])
		}
		if sub == "exec" && len(services) == 1 {
			// Everything after the service is the command, not more services.
			break
		}
	}
	switch sub {
	case "exec", "logs", "restart", "up":
		if len(services) > 0 && !m.Services[services[len(services)-1]] {
			return box.ExecResult{
				Stderr:   "no such service: " + services[len(services)-1],
				ExitCode: 1,
			}, false, true
		}
	}
	return box.ExecResult{}, true, true
}

// evalDocker validates the modeled docker shapes: exec/logs/cp name an
// existing container, run collides on an existing name, networks must be
// created before inspect or connect, and pgrep-like visibility.
func (m *ComposeModel) evalDocker(f *FakeBox, stmt string) (box.ExecResult, bool, bool) {
	fields := splitFields(stmt)
	switch {
	case len(fields) >= 3 && (fields[1] == "exec" || fields[1] == "logs" || fields[1] == "cp"):
		name := strings.Trim(containerRef(fields), "'")
		if !m.Containers[name] {
			return box.ExecResult{Stderr: "no such container: " + name, ExitCode: 1}, false, true
		}
	case len(fields) >= 2 && fields[1] == "ps":
		// The reset sweep's piped xargs tail is one docker ps segment.
		return box.ExecResult{}, true, true
	case len(fields) >= 3 && fields[1] == "rm":
		for _, field := range fields[2:] {
			if strings.HasPrefix(field, "-") {
				continue
			}
			delete(m.Containers, strings.Trim(field, "'"))
		}
	case len(fields) >= 2 && fields[1] == "run":
		name := dockerRunName(fields)
		if name != "" && m.Containers[name] {
			return box.ExecResult{Stderr: "container name already in use: " + name, ExitCode: 1}, false, true
		}
		if name != "" {
			m.Containers[name] = true
		}
	case len(fields) >= 3 && fields[1] == "network" && fields[2] == "create":
		name := strings.Trim(fields[len(fields)-1], "'")
		if m.Networks[name] {
			return box.ExecResult{Stderr: "network already exists: " + name, ExitCode: 1}, false, true
		}
		m.Networks[name] = true
	case len(fields) >= 3 && fields[1] == "network" && (fields[2] == "inspect" || fields[2] == "connect"):
		name := strings.Trim(fields[3], "'")
		if !m.Networks[name] {
			return box.ExecResult{Stderr: "no such network: " + name, ExitCode: 1}, false, true
		}
	}
	return box.ExecResult{}, true, true
}

// containerRef picks the container operand of docker exec/logs/cp.
func containerRef(fields []string) string {
	// exec: first non-flag token after "exec". logs/cp: the last token.
	switch fields[1] {
	case "exec":
		for _, field := range fields[2:] {
			if !strings.HasPrefix(field, "-") {
				return field
			}
		}
	case "cp":
		if len(fields) >= 3 {
			ref := fields[len(fields)-1]
			if i := strings.IndexByte(ref, ':'); i >= 0 {
				return ref[:i]
			}
			return ref
		}
	}
	return fields[len(fields)-1]
}

// dockerRunName extracts the --name value of a docker run.
func dockerRunName(fields []string) string {
	for i, field := range fields {
		if field == "--name" && i+1 < len(fields) {
			return strings.Trim(fields[i+1], "'")
		}
	}
	return ""
}

// stripRedirection drops >/dev/null style redirections so they do not
// confuse the field scan.
func stripRedirection(stmt string) string {
	out := stmt
	for _, marker := range []string{">/dev/null 2>&1", "2>/dev/null", ">/dev/null", "2>&1"} {
		out = strings.ReplaceAll(out, marker, "")
	}
	return strings.TrimSpace(out)
}

// splitFields splits a command into fields, keeping single-quoted runs
// intact so shell-quoted values survive as single tokens.
func splitFields(stmt string) []string {
	var fields []string
	var current strings.Builder
	quote := false
	for i := 0; i < len(stmt); i++ {
		c := stmt[i]
		if c == '\'' {
			quote = !quote
			continue
		}
		if c == ' ' && !quote {
			if current.Len() > 0 {
				fields = append(fields, current.String())
				current.Reset()
			}
			continue
		}
		current.WriteByte(c)
	}
	if current.Len() > 0 {
		fields = append(fields, current.String())
	}
	return fields
}
