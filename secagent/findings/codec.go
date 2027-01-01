package findings

import (
	"fmt"
	"strings"

	"github.com/go-appsec/sectool-agents/secagent/util"
)

func parseFindingMarkdown(raw string) (FindingFiled, bool) {
	raw = strings.ReplaceAll(raw, "\r\n", "\n")
	lines := strings.Split(raw, "\n")
	if len(lines) == 0 || !strings.HasPrefix(lines[0], "# ") {
		return FindingFiled{}, false
	}
	ep := findMarkdownField(lines, "- **Affected Endpoint**: ")
	if ep == "N/A" {
		ep = ""
	}
	filed := FindingFiled{
		Title:    strings.TrimSpace(strings.TrimPrefix(lines[0], "# ")),
		Severity: findMarkdownField(lines, "- **Severity**: "),
		Endpoint: ep,
	}
	filed.Description = findingSection(raw, "Description", "Reproduction Steps")
	filed.ReproductionSteps = findingSection(raw, "Reproduction Steps", "Evidence")
	filed.Evidence = findingSection(raw, "Evidence", "Impact")
	// Harness Context and Flow IDs are optional and sit between Impact and
	// Verification, so Impact runs up to Verification when they are absent
	hasHarness := strings.Contains(raw, "\n## Harness Context\n")
	hasFlows := strings.Contains(raw, "\n## Flow IDs\n")
	impactNext := "Verification"
	harnessNext := "Verification"
	if hasFlows {
		harnessNext = "Flow IDs"
		impactNext = "Harness Context"
	} else if hasHarness {
		impactNext = "Harness Context"
	}
	filed.Impact = findingSection(raw, "Impact", impactNext)
	filed.Harness = parseHarnessSection(findingSection(raw, "Harness Context", harnessNext))
	filed.FlowIDs = parseFlowIDs(findingSection(raw, "Flow IDs", "Verification"))
	filed.VerificationNotes = findingSection(raw, "Verification", "")
	if filed.Title == "" {
		return FindingFiled{}, false
	}
	return filed, true
}

func findMarkdownField(lines []string, prefix string) string {
	for _, line := range lines {
		if strings.HasPrefix(line, prefix) {
			return strings.TrimSpace(strings.TrimPrefix(line, prefix))
		}
	}
	return ""
}

func findingSection(raw, heading, next string) string {
	marker := "## " + heading + "\n\n"
	start := strings.Index(raw, marker)
	if start < 0 {
		return ""
	}
	start += len(marker)
	end := len(raw)
	if next != "" {
		nextMarker := "\n\n## " + next + "\n\n"
		if idx := strings.Index(raw[start:], nextMarker); idx >= 0 {
			end = start + idx
		}
	}
	return strings.TrimSpace(raw[start:end])
}

// parseFlowIDs reads the rendered Flow IDs bullet list back.
func parseFlowIDs(body string) []string {
	var out []string
	for _, line := range strings.Split(body, "\n") {
		id, ok := strings.CutPrefix(strings.TrimSpace(line), "- ")
		if ok && id != "" {
			out = append(out, id)
		}
	}
	return out
}

// parseHarnessSection reads the rendered harness bullet list back.
func parseHarnessSection(body string) HarnessContext {
	var h HarnessContext
	for _, line := range strings.Split(body, "\n") {
		value, ok := strings.CutPrefix(strings.TrimSpace(line), "- **")
		if !ok {
			continue
		}
		key, rest, ok := strings.Cut(value, "**: ")
		if !ok {
			continue
		}
		switch strings.TrimSpace(key) {
		case "Variant":
			h.Variant = rest
		case "Vantage":
			h.Vantage = rest
		case "Network Mode":
			h.NetworkMode = rest
		case "Clean Reproduce":
			h.CleanRepro = rest
		case "Active Ledger Entries":
			entries := strings.TrimPrefix(rest, noneSentinel)
			if entries != "" {
				h.LedgerIDs = strings.Split(entries, ", ")
			}
		}
	}
	return h
}

func renderFinding(filed FindingFiled) string {
	endpoint := filed.Endpoint
	if endpoint == "" {
		endpoint = "N/A"
	}
	out := fmt.Sprintf(
		`# %s

- **Severity**: %s
- **Affected Endpoint**: %s

## Description

%s

## Reproduction Steps

%s

## Evidence

%s

## Impact

%s
`,
		filed.Title,
		filed.Severity,
		endpoint,
		util.OrDefault(filed.Description, noneSentinel),
		util.OrDefault(filed.ReproductionSteps, noneSentinel),
		util.OrDefault(filed.Evidence, noneSentinel),
		util.OrDefault(filed.Impact, noneSentinel),
	)
	if filed.HardeningReason != "" {
		out += fmt.Sprintf(
			"\n> **Hardening note**: this reproduction only succeeds under a deliberately\n"+
				"> weakened lab configuration and is not reachable in the app's baseline state.\n"+
				"> Reason: %s\n", filed.HardeningReason)
	}
	if !filed.Harness.Empty() {
		out += "\n## Harness Context\n\n" + renderHarness(filed.Harness) + "\n"
	}
	if len(filed.FlowIDs) > 0 {
		var flows strings.Builder
		flows.WriteString("\n## Flow IDs\n\n")
		for _, id := range filed.FlowIDs {
			flows.WriteString("- " + id + "\n")
		}
		out += flows.String()
	}
	out += fmt.Sprintf("\n## Verification\n\n%s\n", util.OrDefault(filed.VerificationNotes, noneSentinel))
	out += renderExecRecords(filed.ExecRecords)
	return out
}

// renderExecRecords lists the verifier's exec under the Verification
// section, nothing when none ran.
func renderExecRecords(records []ExecRecord) string {
	if len(records) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("\n### Verifier exec records\n\n")
	for _, r := range records {
		fmt.Fprintf(&b, "- %s (%s, exit %d, %s)\n", r.Command, util.OrDefault(r.Scope, "no scope"), r.Exit, util.OrDefault(r.Path, "not recorded"))
	}
	return b.String()
}

// renderHarness renders the attribution bullet list.
func renderHarness(h HarnessContext) string {
	ledger := noneSentinel
	if len(h.LedgerIDs) > 0 {
		ledger = strings.Join(h.LedgerIDs, ", ")
	}
	clean := h.CleanRepro
	if clean == "" {
		clean = "not requested"
	}
	return fmt.Sprintf("- **Variant**: %s\n- **Vantage**: %s\n- **Network Mode**: %s\n"+
		"- **Active Ledger Entries**: %s\n- **Clean Reproduce**: %s\n",
		util.OrDefault(h.Variant, "unknown"), util.OrDefault(h.Vantage, "unknown"),
		util.OrDefault(h.NetworkMode, "unknown"), ledger, clean)
}

// unvalidatedTemplate renders an unvalidated candidate dumped at shutdown.
const unvalidatedTemplate = `# UNVALIDATED — %s

> ⚠ **THIS FINDING IS UNVALIDATED.** A worker reported it during the run, but
> the verifier never independently reproduced it because the operator
> interrupted the run before validation completed. The reported issue may be
> a false positive, already-known behavior, or unreachable in practice.
> **Do not rely on this as a confirmed finding.**

- **Severity (claimed)**: %s
- **Affected Endpoint (claimed)**: %s
- **Originating Worker**: %d
- **Candidate ID**: %s

## Worker Summary

%s

## Evidence Notes (worker-reported)

%s

## Reproduction Hint (worker-reported)

%s

## Flow IDs Touched

%s
`
