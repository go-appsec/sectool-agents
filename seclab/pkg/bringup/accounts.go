package bringup

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/go-analyze/bulk"

	"github.com/go-appsec/sectool-agents/secagent/util"
	"github.com/go-appsec/sectool-agents/seclab/pkg/box"
	"github.com/go-appsec/sectool-agents/seclab/pkg/shellx"
)

// withheldStdoutNote replaces a credential command's stdout in the step
// transcript so generated passwords never land in evidence.
const withheldStdoutNote = "[stdout withheld: credential step]"

// runSudoQuiet executes a credential-bearing command, recording the
// command and its outcome in the transcript but never the stdout. On
// failure the last stderr line is kept for diagnosis.
func (e *Executor) runSudoQuiet(ctx context.Context, log *stepLog, cmd string) (box.ExecResult, error) {
	res, err := e.Box.ExecSudo(ctx, cmd)
	log.printf("$ %s\n", cmd)
	switch {
	case err != nil:
		log.printf("! error: %v\n", err)
	case res.Failed():
		log.printf("! exit %d\n%s\nstderr tail: %s\n", res.ExitCode, withheldStdoutNote, util.OrDefault(util.LastLine(res.Stderr), "no output"))
		return res, fmt.Errorf("%q failed (exit %d): %s", cmd, res.ExitCode, util.OrDefault(util.LastLine(res.Stderr), "no output"))
	default:
		log.printf("! ok\n%s\n", withheldStdoutNote)
	}
	return res, err
}

// stepAccounts provisions accounts through compose exec between the
// health passes. Credentials land in run.json, stored 0600. The
// transcript records the command and outcome but never the generated
// credentials: stdout is withheld from evidence.
func (e *Executor) stepAccounts(ctx context.Context, log *stepLog) (string, error) {
	if len(e.Def.Accounts) == 0 {
		log.printf("no accounts\n")
		return "", errSkipped
	}
	var created int
	var secretVals []string
	for _, name := range slices.Sorted(maps.Keys(e.Def.Accounts)) {
		acct := e.Def.Accounts[name]
		log.printf("--- account %s via %s\n", name, acct.Create.Service)
		cmd := e.composeCmd(fmt.Sprintf("exec -T %s sh -c %s",
			shellx.Quote(acct.Create.Service), shellx.Quote(acct.Create.Run)))
		acctCtx, cancel := context.WithTimeout(ctx, e.BuildStepTimeout)
		res, err := e.runSudoQuiet(acctCtx, log, cmd)
		cancel()
		if err != nil {
			return "", fmt.Errorf("account %s: %w", name, err)
		}
		creds, err := parseCredentialOutput(res.Stdout)
		if err != nil {
			return "", fmt.Errorf("account %s: %w", name, err)
		}
		e.State.SetCredentials(name, creds)
		created++
		// Register as each account lands: a failure on a later account
		// must not leave the earlier credentials unscrubbed in streamed
		// evidence.
		secretVals = append(secretVals, bulk.MapValuesSlice(creds)...)
		if e.Evidence != nil {
			e.Evidence.SetSecrets(secretVals)
		}
		// Persist per account so run.json never claims an account whose
		// credentials were lost to a later failure.
		if err := e.State.Save(); err != nil {
			return "", fmt.Errorf("save credentials: %w", err)
		}
	}
	return fmt.Sprintf("%d accounts", created), nil
}

// parseCredentialOutput treats all non-empty lines as key=value
// credentials when every line parses, otherwise the last
// non-empty line is the password.
func parseCredentialOutput(out string) (map[string]string, error) {
	var lines []string
	for _, line := range strings.Split(out, "\n") {
		if line = strings.TrimSpace(line); line != "" {
			lines = append(lines, line)
		}
	}
	if len(lines) == 0 {
		return nil, errors.New("no credential output")
	}

	creds := make(map[string]string, len(lines))
	allPairs := true
	for _, line := range lines {
		key, value, found := strings.Cut(line, "=")
		if !found || !validCredentialKey(key) {
			allPairs = false
			break
		}
		creds[key] = value
	}
	if allPairs {
		return creds, nil
	}
	return map[string]string{"password": lines[len(lines)-1]}, nil
}

// validCredentialKey accepts identifier-shaped keys so a stray
// sentence containing an equals sign is not mistaken for a pair.
func validCredentialKey(key string) bool {
	if key == "" {
		return false
	}
	for i, c := range key {
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c == '_':
		case c >= '0' && c <= '9':
			if i == 0 {
				return false
			}
		default:
			return false
		}
	}
	return true
}
