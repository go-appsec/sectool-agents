package labtools

// The observability surface: scoped lab_exec, container logs, lab state,
// source reads, and the exec records findings cite.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path"
	"regexp"
	"strings"
	"sync/atomic"
	"time"

	"github.com/go-appsec/sectool-agents/secagent/findings"
	"github.com/go-appsec/sectool-agents/seclab/pkg/bringup"
	"github.com/go-appsec/sectool-agents/seclab/pkg/roles"
	"github.com/go-appsec/sectool-agents/seclab/pkg/shellx"
)

// execSeq numbers evidence exec records.
var execSeq atomic.Int64

// exec implements lab_exec. Commands run unrestricted inside the box:
// the VM is the boundary, every call lands in evidence, and the
// verifier's calls are cited on the findings it files.
func (d *Deps) exec(ctx context.Context, act activation, args json.RawMessage) (string, error) {
	var a struct {
		Scope      string `json:"scope"`
		Cmd        string `json:"cmd"`
		TimeoutSec int    `json:"timeout_sec"`
	}
	if err := json.Unmarshal(args, &a); err != nil {
		return "", fmt.Errorf("lab_exec args: %w", err)
	}
	if strings.TrimSpace(a.Cmd) == "" {
		return "", errors.New("lab_exec needs cmd")
	}
	timeout := clampExecTimeout(a.TimeoutSec)
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	container, boxShell, err := d.resolveScope(act, a.Scope)
	if err != nil {
		return "", err
	}

	var cmd string
	switch {
	case boxShell:
		cmd = a.Cmd
	case strings.HasPrefix(a.Scope, "service:"):
		cmd = d.composeExec(container, a.Cmd)
	default:
		cmd = fmt.Sprintf("docker exec %s sh -c %s", shellx.Quote(container), shellx.Quote(a.Cmd))
	}

	// Every LLM-facing exec runs as root via the sudo channel, box-scope
	// commands and docker-touching container commands alike.
	res, err := d.Box.ExecSudo(ctx, cmd)
	exit := res.ExitCode
	if err != nil {
		exit = -1
	}
	d.recordExec(act, a.Scope, a.Cmd, exit)
	if err != nil {
		return "", fmt.Errorf("lab_exec: %w", err)
	}
	out := res.Stdout + res.Stderr
	if res.Failed() {
		return out, fmt.Errorf("exit %d", res.ExitCode)
	}
	return out, nil
}

// clampExecTimeout bounds the model-controlled timeout_sec to
// [default, 600s].
func clampExecTimeout(seconds int) time.Duration {
	timeout := time.Duration(seconds) * time.Second
	if timeout <= 0 {
		return execTimeoutDefault
	}
	if timeout > execTimeoutMax {
		return execTimeoutMax
	}
	return timeout
}

// resolveScope validates a scope string against the caller's role and
// returns the guest container name plus whether the command runs on the box
// shell instead of inside a container. Workers reach only their assigned
// vantage. Service access goes through a mutation request.
func (d *Deps) resolveScope(act activation, scope string) (container string, boxShell bool, err error) {
	switch {
	case scope == "box":
		// Only recon holds box scope: its white-box pass reads the lab
		// before testing starts, and the boundary is re-verified after it.
		if act.role == roles.ReconRole {
			return "", true, nil
		}
		return "", false, errors.New("scope box is recon-only")
	case strings.HasPrefix(scope, "vantage:"):
		name := strings.TrimPrefix(scope, "vantage:")
		if act.role == roles.WorkerRole {
			if act.vantage == "" {
				return "", false, errors.New("worker exec needs a vantage assignment")
			}
			if name != act.vantage {
				return "", false, fmt.Errorf("worker exec is scoped to vantage %q, got %q", act.vantage, name)
			}
		}
		return bringup.VantageContainer(name), false, nil
	case strings.HasPrefix(scope, "service:"):
		if act.role == roles.WorkerRole {
			return "", false, errors.New("workers exec from their vantage; request a mutation for service access")
		}
		svc := strings.TrimPrefix(scope, "service:")
		if !servicePattern.MatchString(svc) {
			return "", false, fmt.Errorf("lab_exec: service %q is not a compose service name", svc)
		}
		return svc, false, nil
	}
	return "", false, errors.New("scope must be box, vantage:<name>, or service:<name>")
}

// composePrefix renders the shared cd/compose/file list prefix both
// composeExec and lab_logs service scopes use.
func (d *Deps) composePrefix() string {
	return fmt.Sprintf("cd /lab/src && docker compose %s -p %s",
		d.composeFileArgs(), shellx.Quote(d.Project))
}

// composeExec renders a compose exec command for a service scope. Every
// compose file is passed as -f: a lab with override files breaks when
// only the first is loaded.
func (d *Deps) composeExec(service, cmd string) string {
	return d.composePrefix() + fmt.Sprintf(" exec -T %s sh -c %s",
		shellx.Quote(service), shellx.Quote(cmd))
}

// composeFileArgs renders the -f list for every compose file.
func (d *Deps) composeFileArgs() string {
	var args []string
	if d.ComposeFiles != nil {
		for _, f := range d.ComposeFiles() {
			args = append(args, "-f", shellx.Quote(f))
		}
	}
	if len(args) == 0 {
		args = []string{"-f", shellx.Quote("compose.yaml")}
	}
	return strings.Join(args, " ")
}

// recordExec appends one exec record to the evidence log and, for a
// divergence role, to the in-memory refs the next file_finding cites.
func (d *Deps) recordExec(act activation, scope, cmd string, exit int) {
	rec := findings.ExecRecord{Scope: scope, Command: cmd, Exit: exit}
	if d.Evidence != nil {
		line := fmt.Sprintf("role=%s scope=%s exit=%d cmd=%s\n", act.role, scope, exit, cmd)
		name := fmt.Sprintf("exec-%s-%04d", act.role, execSeq.Add(1))
		if rel, err := d.Evidence.ExecLog(name, []byte(line)); err == nil {
			rec.Path = rel
		}
	}
	if _, divergent := divergenceRoles[act.role]; divergent {
		d.execLog.add(act.role, rec)
	}
}

// logs implements lab_logs.
func (d *Deps) logs(ctx context.Context, act activation, args json.RawMessage) (string, error) {
	var a struct {
		Scope string `json:"scope"`
		Since string `json:"since"`
		Tail  int    `json:"tail"`
	}
	if err := json.Unmarshal(args, &a); err != nil {
		return "", fmt.Errorf("lab_logs args: %w", err)
	}
	if a.Tail <= 0 {
		a.Tail = 200
	}
	// Workers may read service logs: read-only, and the compose prefix
	// keeps the -f list identical to the exec path.
	if strings.HasPrefix(a.Scope, "service:") {
		service := strings.TrimPrefix(a.Scope, "service:")
		if !servicePattern.MatchString(service) {
			return "", fmt.Errorf("lab_logs: service %q is not a compose service name", service)
		}
		return d.composeLogs(ctx, d.composePrefix()+fmt.Sprintf(" logs --tail %d", a.Tail)+sinceSuffix(a.Since)+" "+shellx.Quote(service))
	}
	container, boxShell, err := d.resolveScope(act, a.Scope)
	if err != nil {
		return "", err
	}
	if boxShell {
		return "", errors.New("lab_logs needs a container scope")
	}
	cmd := fmt.Sprintf("docker logs --tail %d", a.Tail) + sinceSuffix(a.Since)
	return d.composeLogs(ctx, cmd+" "+shellx.Quote(container))
}

// composeLogs runs one log command as root.
func (d *Deps) composeLogs(ctx context.Context, cmd string) (string, error) {
	res, err := d.Box.ExecSudo(ctx, cmd)
	if err != nil {
		return "", fmt.Errorf("lab_logs: %w", err)
	}
	return res.Stdout + res.Stderr, nil
}

// sinceSuffix renders the --since flag for a log command.
func sinceSuffix(since string) string {
	if since == "" {
		return ""
	}
	return " --since " + shellx.Quote(since)
}

// state implements lab_state. Nil hooks render as unknown rather than
// disappearing, and compose ps errors surface instead of being swallowed.
func (d *Deps) state(ctx context.Context, _ activation, _ json.RawMessage) (string, error) {
	var b strings.Builder
	res, err := d.Box.ExecSudo(ctx, d.composePrefix()+" ps --format json")
	b.WriteString("## compose ps\n\n")
	switch {
	case err != nil:
		fmt.Fprintf(&b, "compose ps error: %v\n", err)
	case res.Failed():
		fmt.Fprintf(&b, "compose ps failed: %s\n", strings.TrimSpace(res.Stderr))
	default:
		b.WriteString(strings.TrimSpace(res.Stdout))
		b.WriteString("\n")
	}

	active := d.Ledger.Active()
	variant := d.Ledger.VariantHash()
	fmt.Fprintf(&b, "\n## ledger\n\nvariant %.12s, %d active entries\n", variant, len(active))
	for _, e := range active {
		fmt.Fprintf(&b, "- %s (%s): %s\n", e.ID, e.Tier, e.Description)
	}
	if d.BaselineVariant != nil {
		base := d.BaselineVariant()
		fmt.Fprintf(&b, "\nbaseline divergence: %v\n", base != "" && base != variant)
	} else {
		b.WriteString("\nbaseline divergence: unknown\n")
	}
	fmt.Fprintf(&b, "network mode: %s\n", d.Run.NetworkMode)
	if d.OASTMode != nil {
		fmt.Fprintf(&b, "oast mode: %s\n", d.OASTMode())
	} else {
		b.WriteString("oast mode: unknown\n")
	}
	if d.Recreates != nil {
		fmt.Fprintf(&b, "recreates: %d\n", d.Recreates())
	} else {
		b.WriteString("recreates: unknown\n")
	}
	return b.String(), nil
}

// readSource implements lab_read_source. offset is the 1-based start
// line and limit the max line count, so the model's window matches the
// documented schema.
func (d *Deps) readSource(ctx context.Context, _ activation, args json.RawMessage) (string, error) {
	var a struct {
		Path   string `json:"path"`
		Offset int    `json:"offset"`
		Limit  int    `json:"limit"`
	}
	if err := json.Unmarshal(args, &a); err != nil {
		return "", fmt.Errorf("lab_read_source args: %w", err)
	}
	clean := path.Clean("/" + strings.TrimPrefix(a.Path, "/"))
	// Exact prefix match: /lab/srcX is not under /lab/src.
	underSrc := clean == "/lab/src" || strings.HasPrefix(clean, "/lab/src/")
	underExamples := clean == "/lab/examples" || strings.HasPrefix(clean, "/lab/examples/")
	if !underSrc && !underExamples {
		return "", errors.New("lab_read_source: path must stay under /lab/src or /lab/examples")
	}
	start := max(a.Offset, 1)
	limit := 400
	if a.Limit > 0 {
		limit = min(a.Limit, 2000)
	}
	end := start + limit - 1
	// test -r first so a missing file is an error. A bare sed masks it
	// with a zero exit. The line numbers are validated integers.
	inner := fmt.Sprintf("test -r %s && sed -n '%d,%dp' %s",
		shellx.Quote(clean), start, end, shellx.Quote(clean))
	res, err := d.Box.ExecSudo(ctx, "sh -c "+shellx.Quote(inner))
	if err != nil {
		return "", fmt.Errorf("lab_read_source: %w", err)
	}
	if res.Failed() {
		return "", fmt.Errorf("lab_read_source: cannot read %s", clean)
	}
	return res.Stdout, nil
}

// readLabdef implements read_labdef: it returns the in-box copy the
// replay applied.
func (d *Deps) readLabdef(ctx context.Context, _ activation, _ json.RawMessage) (string, error) {
	res, err := d.Box.Exec(ctx, "sudo cat /lab/labdef.yaml 2>/dev/null")
	if err != nil {
		return "", fmt.Errorf("read_labdef: %w", err)
	}
	if res.Failed() || strings.TrimSpace(res.Stdout) == "" {
		return "(no in-box labdef yet)", nil
	}
	return res.Stdout, nil
}

// servicePattern matches compose service names for scope validation.
var servicePattern = regexp.MustCompile(`^[a-zA-Z0-9._-]+$`)
