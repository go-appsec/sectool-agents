package findings

import (
	"fmt"
	"path/filepath"
	"strings"

	"github.com/go-appsec/sectool-agents/secagent/util"
)

// FindingDigest is a compact summary of a filed finding for LLM dedup classification.
type FindingDigest struct {
	Filename   string
	Title      string
	Severity   string
	Endpoint   string
	FirstLines string // first lines of the description
}

// findingDigestDescriptionLines caps the description excerpt per digest.
const findingDigestDescriptionLines = 6

// Digests returns one FindingDigest per filed finding.
func (w *FindingWriter) Digests() []FindingDigest {
	w.mu.Lock()
	defer w.mu.Unlock()
	out := make([]FindingDigest, 0, len(w.index))
	for _, e := range w.index {
		lines := strings.SplitN(e.filed.Description, "\n", findingDigestDescriptionLines+1)
		if len(lines) > findingDigestDescriptionLines {
			lines = lines[:findingDigestDescriptionLines]
		}
		out = append(out, FindingDigest{
			Filename:   filepath.Base(e.path),
			Title:      e.filed.Title,
			Severity:   e.filed.Severity,
			Endpoint:   util.OrDefault(e.filed.Endpoint, "N/A"),
			FirstLines: strings.Join(lines, "\n"),
		})
	}
	return out
}

// SummaryForOrchestrator renders a short listing of all filed findings.
func (w *FindingWriter) SummaryForOrchestrator() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	if len(w.index) == 0 {
		return "No findings filed yet."
	}
	var sb strings.Builder
	sb.WriteString("**Findings filed so far:**\n")
	for i, e := range w.index {
		_, _ = fmt.Fprintf(&sb, "%d. [%s] %s — %s\n",
			i+1, util.OrDefault(e.filed.Severity, "unknown"), e.filed.Title, util.OrDefault(e.endpoint, "N/A"))
	}
	return strings.TrimRight(sb.String(), "\n")
}

// SummaryForWorker renders a compact title + endpoint listing for the worker
// prompt. Returns "" when no findings are filed.
func (w *FindingWriter) SummaryForWorker() string {
	w.mu.Lock()
	defer w.mu.Unlock()

	if len(w.index) == 0 {
		return ""
	}
	var sb strings.Builder
	sb.WriteString("**Findings filed so far — do not re-file:**\n")
	for _, e := range w.index {
		_, _ = fmt.Fprintf(&sb, "- %s — %s\n", e.filed.Title, util.OrDefault(e.filed.Endpoint, "N/A"))
	}
	return strings.TrimRight(sb.String(), "\n")
}
