// Package findings holds the finding writer, candidate pool, dedup
// pipeline, async merger, and flow-ID extraction shared by the secagent
// orchestrator and seclab. Findings carry optional lab attribution
// (harness context, exec records, flow IDs) and a hardening-note tier.
// Harnesses without a lab leave those zero and the on-disk format is
// unchanged.
package findings

// noneSentinel is the placeholder rendered where a field has no content.
const noneSentinel = "(none)"

// maxPendingMerges caps the async merger's queued-or-running merges. Excess
// submissions fail fast into the candidate pool. Must stay above the merger
// concurrency capacity so saturation can never stall submissions outright.
const maxPendingMerges = 16

// Logger receives structured diagnostics.
type Logger interface {
	Log(tag, msg string, fields map[string]any)
}

// emit logs one entry when log is non-nil.
func emit(log Logger, tag, msg string, fields map[string]any) {
	if log != nil {
		log.Log(tag, msg, fields)
	}
}

// HarnessContext is the lab attribution recorded with every finding: the
// exact configuration that produced the reproduction.
type HarnessContext struct {
	Variant     string   `json:"variant,omitempty"`
	Vantage     string   `json:"vantage,omitempty"`
	NetworkMode string   `json:"network_mode,omitempty"`
	LedgerIDs   []string `json:"ledger_ids,omitempty"`
	CleanRepro  string   `json:"clean_repro,omitempty"`
}

// Empty reports whether no harness context was stamped.
func (h HarnessContext) Empty() bool {
	return h.Variant == "" && h.Vantage == "" && h.NetworkMode == "" &&
		len(h.LedgerIDs) == 0 && h.CleanRepro == ""
}

// ExecRecord cites one lab_exec the verifier ran while reproducing a
// finding.
type ExecRecord struct {
	Scope   string
	Command string
	Exit    int
	// Path is the evidence file relative to the run directory.
	Path string
}

// FindingFiled is a verifier-filed finding.
type FindingFiled struct {
	Title                  string
	Severity               string
	Endpoint               string
	Description            string
	ReproductionSteps      string
	Evidence               string
	Impact                 string
	VerificationNotes      string
	SupersedesCandidateIDs []string
	FollowUpHint           string
	// FlowIDs are the sectool proof flows the reproduction used.
	FlowIDs []string
	// ExecRecords are the verifier's lab_exec calls since its previous
	// filing, so a reader sees what the repro ran.
	ExecRecords []ExecRecord
	// Harness stamps the lab configuration the repro was confirmed under.
	Harness HarnessContext
	// HardeningReason is set when the repro only succeeds under a weakening
	// or demo ledger entry, so the writer files it as a hardening note.
	HardeningReason string
}
