package author

import (
	"fmt"
	"io"
	"strings"
	"sync"
)

// Approver gates the author's run_command calls. The gate is on by
// default. Turning it off is refused without the
// --i-trust-author-commands override, with the reason printed.
type Approver struct {
	out         io.Writer
	src         lineSource
	interactive bool
	trustAll    bool
	root        string
	// promptMu serializes the print+read loop with the asks renderer; non-nil.
	promptMu *sync.Mutex

	mu      sync.Mutex
	enabled bool
}

// NewApprover builds the gate. trustAll is the
// --i-trust-author-commands override. Interactive must be false when src
// is not a terminal, since a prompt cannot be answered there. root is
// the working directory shown in the approval prompt, and promptMu is
// the session's prompt lock.
func NewApprover(out io.Writer, src lineSource, interactive, trustAll bool, root string, promptMu *sync.Mutex) *Approver {
	return &Approver{
		out:         out,
		src:         src,
		interactive: interactive,
		trustAll:    trustAll,
		root:        root,
		promptMu:    promptMu,
		enabled:     true,
	}
}

// SetEnabled toggles the per-command y/n gate. Disabling is refused
// without the trust override and prints why.
func (a *Approver) SetEnabled(on bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if !on && !a.trustAll {
		_, _ = fmt.Fprintln(a.out, "approvals stay on: run_command executes arbitrary host commands; "+
			"pass --i-trust-author-commands to allow disabling")
		return
	}
	a.enabled = on
	state := "off"
	if on {
		state = "on"
	}
	_, _ = fmt.Fprintf(a.out, "approvals %s\n", state)
}

// Enabled reports whether the per-command gate is on.
func (a *Approver) Enabled() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.enabled
}

// Interactive reports whether approvals can prompt.
func (a *Approver) Interactive() bool {
	return a.interactive
}

// Approve runs the y/n prompt for one command. A disabled gate allows.
// An enabled gate denies on non-TTY input (nobody can answer) and
// otherwise prompts until y or n. The prompt and the read hold the
// session's prompt lock so a concurrent ask cannot interleave.
func (a *Approver) Approve(cmd string) bool {
	a.promptMu.Lock()
	defer a.promptMu.Unlock()
	a.mu.Lock()
	defer a.mu.Unlock()
	if !a.enabled {
		return true
	}
	if !a.interactive {
		_, _ = fmt.Fprintln(a.out, "approval denied: no terminal to confirm on")
		return false
	}
	for {
		_, _ = fmt.Fprintf(a.out, "run (sh -c in %s): %s\napprove? [y/n]: ", a.root, displayCommand(cmd))
		line, ok := a.src.Line()
		if !ok {
			return false
		}
		switch strings.ToLower(strings.TrimSpace(line)) {
		case "y", "yes":
			return true
		case "n", "no":
			return false
		}
	}
}
