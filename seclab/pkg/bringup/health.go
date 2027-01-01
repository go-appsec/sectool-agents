package bringup

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/go-analyze/bulk"
	"github.com/go-appsec/sectool-agents/seclab/pkg/labdef"
	"github.com/go-appsec/sectool-agents/seclab/pkg/shellx"
)

// GateResult is the outcome of one health gate evaluation.
type GateResult struct {
	Name    string
	OK      bool
	Detail  string
	Elapsed time.Duration
}

// stepHealthPre runs the gates tagged pre_accounts, before the
// accounts step. With no accounts there is nothing before the accounts
// step, so the pass is skipped and the final pass decides green.
func (e *Executor) stepHealthPre(ctx context.Context, log *stepLog) (string, error) {
	if len(e.Def.Accounts) == 0 {
		log.printf("no accounts: single health pass\n")
		return "", errSkipped
	}
	pre := bulk.SliceFilter(func(g labdef.HealthGate) bool { return g.PreAccounts }, e.Def.Health)
	if len(pre) == 0 {
		log.printf("no pre-accounts gates\n")
		return "", errSkipped
	}
	if err := e.runGates(ctx, log, pre); err != nil {
		return "", err
	}
	return fmt.Sprintf("%d pre-accounts gates green", len(pre)), nil
}

// stepHealth is the deciding pass: every gate, in declaration order.
func (e *Executor) stepHealth(ctx context.Context, log *stepLog) (string, error) {
	if err := e.runGates(ctx, log, e.Def.Health); err != nil {
		return "", err
	}
	return fmt.Sprintf("%d gates green", len(e.Def.Health)), nil
}

// runGates evaluates gates sequentially, the first red fails bring-up
// with the failing vantage's logs and the compose project's logs.
func (e *Executor) runGates(ctx context.Context, log *stepLog, gates []labdef.HealthGate) error {
	for _, gate := range gates {
		result := e.runGate(ctx, log, gate)
		log.printf("gate %s: ok=%v detail=%q elapsed=%s\n",
			result.Name, result.OK, result.Detail, result.Elapsed)
		if !result.OK {
			e.dumpGateDiagnostics(ctx, log, gate)
			return fmt.Errorf("health gate %q: %s", gate.Name, result.Detail)
		}
	}
	return nil
}

// runGate polls one gate until green or its timeout expires. Each
// probe runs under its own bounded context so a hung docker exec or a
// sub-second curl cannot outlive the gate budget.
func (e *Executor) runGate(ctx context.Context, log *stepLog, gate labdef.HealthGate) GateResult {
	timeout := gate.Timeout
	if timeout <= 0 {
		timeout = DefaultGateTimeout
	}
	start := time.Now()
	deadline := start.Add(timeout)
	var detail string
	for {
		remaining := time.Until(deadline)
		if remaining <= 0 {
			break
		}
		probeCtx, cancel := context.WithTimeout(ctx, min(remaining, 2*time.Minute))
		ok, d := e.probeGate(probeCtx, log, gate)
		cancel()
		if ok {
			return GateResult{Name: gate.Name, OK: true, Detail: d, Elapsed: time.Since(start)}
		}
		detail = d
		if ctx.Err() != nil {
			return GateResult{Name: gate.Name, Detail: ctx.Err().Error(), Elapsed: time.Since(start)}
		}
		if !time.Now().Before(deadline) {
			break
		}
		select {
		case <-ctx.Done():
			return GateResult{Name: gate.Name, Detail: ctx.Err().Error(), Elapsed: time.Since(start)}
		case <-time.After(e.PollInterval):
		}
	}
	return GateResult{Name: gate.Name, Detail: detail + " (timeout)", Elapsed: time.Since(start)}
}

// probeGate evaluates the gate once through the vantage container so
// the network position is real.
func (e *Executor) probeGate(ctx context.Context, log *stepLog, gate labdef.HealthGate) (bool, string) {
	container := VantageContainer(vantageKey(gate.From))
	switch {
	case gate.HTTP != nil:
		maxTime := max(1, int(gate.HTTP.Timeout.Seconds()))
		cmd := fmt.Sprintf("docker exec %s curl -s -o /dev/null -w '%%{http_code}' --max-time %d %s",
			shellx.Quote(container), maxTime, shellx.Quote(gate.HTTP.URL))
		res, err := e.runSudo(ctx, log, cmd)
		if err != nil {
			return false, err.Error()
		}
		got := strings.TrimSpace(res.Stdout)
		want := strconv.Itoa(gate.HTTP.Status)
		if got == want {
			return true, "status " + want
		}
		return false, "status " + got + ", want " + want
	default:
		script := guestSourceDir + "/" + strings.TrimPrefix(gate.Script, "./")
		cmd := fmt.Sprintf("docker cp %s %s:/tmp/seclab-gate.sh && docker exec %s sh /tmp/seclab-gate.sh",
			shellx.Quote(script), shellx.Quote(container), shellx.Quote(container))
		_, err := e.runSudo(ctx, log, cmd)
		if err != nil {
			return false, err.Error()
		}
		return true, "exit 0"
	}
}

// dumpGateDiagnostics appends the failing vantage's logs and the
// compose project's logs to the step transcript.
func (e *Executor) dumpGateDiagnostics(ctx context.Context, log *stepLog, gate labdef.HealthGate) {
	log.printf("--- diagnostics for gate %s\n", gate.Name)
	_ = e.runTolerant(ctx, log, "docker logs --tail 100 "+shellx.Quote(VantageContainer(vantageKey(gate.From))))
	_ = e.runTolerant(ctx, log, e.composeCmd("logs --tail 100"))
}

// vantageKey extracts the vantage name from a health gate's from field.
func vantageKey(from string) string {
	_, key, _ := strings.Cut(from, ":")
	return key
}
