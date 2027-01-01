// Package author implements `seclab init`: a
// dedicated REPL whose author role turns user instructions, recorded
// examples, and a locally running instance into a validated seclab.yaml.
// The author is the only LLM role with a host-side tool, and run_command
// is approval-gated per command.
package author

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"golang.org/x/term"
)

// Host tool caps and timeouts.
const (
	// ReadFileCap bounds one read_file result.
	ReadFileCap = 64 << 10
	// WriteFileCap bounds one write_file payload.
	WriteFileCap = 1 << 20
	// CommandOutputCap truncates captured `!` and run_command output.
	CommandOutputCap = 32 << 10
	// BangTimeout bounds one `!` command.
	BangTimeout = 2 * time.Minute
	// RunCommandTimeout bounds one run_command tool call.
	RunCommandTimeout = 10 * time.Minute
	// MaxAskItems caps one ask_user call.
	MaxAskItems = 5
	// DefaultTurnBudget bounds the drains one pump runs: each drain is
	// one model turn capped at the same number of tool-dispatch rounds.
	DefaultTurnBudget = 30
	// MaxAgentTurns is the agent-level round cap, with headroom for a
	// caller that raises TurnBudget.
	MaxAgentTurns = 4 * DefaultTurnBudget
)

// AssumptionPrefix marks an assumption comment in a labdef (Stage A).
const AssumptionPrefix = "# assumed:"

// topicValidator is the Stage A open-set topic for validator errors. The
// labdef.ReviewNotes topics make up the rest of the gap list.
const topicValidator = "validator"

// Assumptions extracts the "# assumed: <why>" comments from a labdef
// YAML, in file order.
func Assumptions(labdefYAML string) []string {
	var out []string
	for _, line := range strings.Split(labdefYAML, "\n") {
		_, comment, ok := strings.Cut(line, AssumptionPrefix)
		if ok {
			out = append(out, strings.TrimSpace(comment))
		}
	}
	return out
}

// confinedPath resolves target under a symlink-resolved root, rejecting
// traversal and symlink escapes.
func confinedPath(root, target string) (string, error) {
	if strings.TrimSpace(target) == "" {
		return "", errors.New("path is empty")
	}
	abs := target
	if !filepath.IsAbs(abs) {
		abs = filepath.Join(root, target)
	}
	abs = filepath.Clean(abs)
	if !confines(root, abs) {
		return "", fmt.Errorf("path escapes the working directory: %s", target)
	}
	resolved, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return "", err
	}
	if !confines(root, resolved) {
		return "", fmt.Errorf("path escapes the working directory through a symlink: %s", target)
	}
	return resolved, nil
}

// confines reports whether path is root itself or below it.
func confines(root, path string) bool {
	rel, err := filepath.Rel(root, path)
	if err != nil {
		return false
	}
	return rel == "." || (rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)))
}

// isTerminal reports whether r is an interactive terminal. ModeCharDevice
// alone would treat /dev/null as a terminal, so the check goes through
// x/term's ioctl.
func isTerminal(r io.Reader) bool {
	f, ok := r.(*os.File)
	if !ok {
		return false
	}
	return term.IsTerminal(int(f.Fd()))
}

// displayCommand renders cmd for a prompt, quoting it when it carries
// control characters, bidi overrides, or separator runes that could
// disguise what actually runs.
func displayCommand(cmd string) string {
	for _, r := range cmd {
		switch {
		case r < 0x20, r == 0x7f:
			return strconv.Quote(cmd)
		case r >= 0x2028 && r <= 0x2029: // line/paragraph separator
			return strconv.Quote(cmd)
		case r >= 0x202a && r <= 0x202e: // bidi overrides
			return strconv.Quote(cmd)
		case r >= 0x2066 && r <= 0x2069: // bidi isolates
			return strconv.Quote(cmd)
		}
	}
	return cmd
}
