package labtools

// The worker and verifier surfaces: mutation requests, candidate
// reports with harness stamping, and verification decisions.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/go-appsec/sectool-agents/secagent/findings"
	"github.com/go-appsec/sectool-agents/seclab/pkg/operator"
	"github.com/go-appsec/sectool-agents/seclab/pkg/roles"
)

// requestMutation implements request_mutation and queue_mutation; the
// messages name whichever the model called.
func (d *Deps) requestMutation(_ context.Context, act activation, args json.RawMessage) (string, error) {
	tool := act.tool
	var a struct {
		Op     string          `json:"op"`
		Args   json.RawMessage `json:"args"`
		Reason string          `json:"reason"`
		Tier   string          `json:"tier"`
	}
	if err := json.Unmarshal(args, &a); err != nil {
		return "", fmt.Errorf("%s args: %w", tool, err)
	}
	if strings.TrimSpace(a.Reason) == "" {
		return "", fmt.Errorf("%s needs a reason; it is ledgered", tool)
	}
	if _, ok := operator.Spec(operator.Op(a.Op)); !ok {
		return "", fmt.Errorf("%s: unknown op %q. Ops:\n%s", tool, a.Op, operator.Describe())
	}
	tier := operator.TierWeakening
	switch a.Tier {
	case "", operator.TierWeakening, operator.TierDemo:
		if a.Tier != "" {
			tier = a.Tier
		}
	default:
		return "", fmt.Errorf("%s: tier %q must be %s or %s; baseline is reserved for the labdef", tool, a.Tier, operator.TierWeakening, operator.TierDemo)
	}
	ticket, err := d.Queue.Enqueue(operator.Request{
		Kind:      operator.Op(a.Op),
		Args:      a.Args,
		Reason:    a.Reason,
		Tier:      tier,
		Requester: requesterAttribution(act),
	})
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("queued as %s; the operator executes it at the next drain", ticket), nil
}

// requesterAttribution renders the ledger Requester as role:worker-N.
func requesterAttribution(act activation) string {
	if act.role == roles.WorkerRole && act.worker > 0 {
		return act.role + ":" + strconv.Itoa(act.worker)
	}
	return act.role
}

// reportCandidate implements report_finding_candidate with harness
// stamping and candidate-time dedup.
func (d *Deps) reportCandidate(ctx context.Context, act activation, args json.RawMessage) (string, error) {
	var a findings.AddInput
	if err := json.Unmarshal(args, &a); err != nil {
		return "", fmt.Errorf("report_finding_candidate args: %w", err)
	}
	if a.Title == "" || a.Summary == "" {
		return "", errors.New("report_finding_candidate needs title and summary")
	}
	if len(a.FlowIDs) == 0 {
		return "", errors.New("report_finding_candidate needs flow_ids: open the proof flows in sectool and cite them")
	}
	a.WorkerID = act.worker
	a.Meta = d.candidateMeta(act)

	// Candidate-time dedup: duplicates still join the pool so the
	// verifier can link it, merges go to the async merger.
	if d.CandidateReviewer != nil && d.Writer != nil {
		if digests := d.Writer.Digests(); len(digests) > 0 {
			verdict, verr := d.CandidateReviewer.ClassifyCandidate(ctx, a, digests)
			if verr == nil && verdict.Action == findings.VerdictDuplicate {
				a.Meta.DuplicateOf = verdict.MatchedFilename
				cid := d.Candidates.Add(a)
				return fmt.Sprintf("recorded candidate %s; likely duplicate of %s (%s); the verifier takes it from here",
					cid, verdict.MatchedFilename, verdict.Reason), nil
			}
			if verr == nil && verdict.Action == findings.VerdictMerge && d.Merger != nil {
				d.Merger.Submit(verdict.MatchedFilename, a)
				return fmt.Sprintf("queued for merge into %s (%s)", verdict.MatchedFilename, verdict.Reason), nil
			}
		}
	}
	cid := d.Candidates.Add(a)
	return fmt.Sprintf("recorded candidate %s under variant %.12s; the verifier takes it from here",
		cid, a.Meta.Variant), nil
}

// candidateMeta stamps the harness attribution from run state: the variant,
// the reporting vantage, and the active ledger entries with tiers.
func (d *Deps) candidateMeta(act activation) findings.CandidateMeta {
	meta := findings.CandidateMeta{
		Variant:      d.Ledger.VariantHash(),
		Vantage:      act.vantage,
		LedgerActive: d.Ledger.ActiveIDs(),
	}
	for _, e := range d.Ledger.Active() {
		meta.LedgerEntries = append(meta.LedgerEntries, findings.LedgerRef{ID: e.ID, Tier: e.Tier})
	}
	return meta
}

// requestCleanReproduce implements request_clean_reproduce.
func (d *Deps) requestCleanReproduce(_ context.Context, _ activation, args json.RawMessage) (string, error) {
	if d.Verifier == nil {
		return "", errors.New("request_clean_reproduce is not wired")
	}
	var a struct {
		CandidateID string `json:"candidate_id"`
	}
	if err := json.Unmarshal(args, &a); err != nil {
		return "", fmt.Errorf("request_clean_reproduce args: %w", err)
	}
	if a.CandidateID == "" {
		return "", errors.New("request_clean_reproduce needs candidate_id")
	}
	if err := d.Verifier.SetCleanReproduce(a.CandidateID); err != nil {
		return "", err
	}
	return "the lab restores to baseline before your next verification substep", nil
}

// fileFinding implements file_finding with harness stamping left to the
// loop's sink: the handler validates shape, attaches the verifier's exec
// since the previous filing, and forwards.
func (d *Deps) fileFinding(_ context.Context, act activation, args json.RawMessage) (string, error) {
	if d.Verifier == nil {
		return "", errors.New("file_finding is not wired")
	}
	var a struct {
		Title             string   `json:"title"`
		Severity          string   `json:"severity"`
		Endpoint          string   `json:"endpoint"`
		Description       string   `json:"description"`
		ReproductionSteps string   `json:"reproduction_steps"`
		Evidence          string   `json:"evidence"`
		Impact            string   `json:"impact"`
		VerificationNotes string   `json:"verification_notes"`
		Supersedes        []string `json:"supersedes_candidate_ids"`
		FollowUpHint      string   `json:"follow_up_hint"`
		HardeningReason   string   `json:"hardening_reason"`
		FlowIDs           []string `json:"flow_ids"`
	}
	if err := json.Unmarshal(args, &a); err != nil {
		return "", fmt.Errorf("file_finding args: %w", err)
	}
	if a.Title == "" || a.Severity == "" {
		return "", errors.New("file_finding needs title and severity")
	}
	d.Verifier.AddFinding(findings.FindingFiled{
		Title:                  a.Title,
		Severity:               a.Severity,
		Endpoint:               a.Endpoint,
		Description:            a.Description,
		ReproductionSteps:      a.ReproductionSteps,
		Evidence:               a.Evidence,
		Impact:                 a.Impact,
		VerificationNotes:      a.VerificationNotes,
		SupersedesCandidateIDs: a.Supersedes,
		FollowUpHint:           a.FollowUpHint,
		HardeningReason:        a.HardeningReason,
		FlowIDs:                a.FlowIDs,
		ExecRecords:            d.execLog.take(act.role),
	})
	return "finding recorded; dedup and write happen at substep end", nil
}

// dismissCandidate implements dismiss_candidate.
func (d *Deps) dismissCandidate(_ context.Context, _ activation, args json.RawMessage) (string, error) {
	if d.Verifier == nil {
		return "", errors.New("dismiss_candidate is not wired")
	}
	var a struct {
		CandidateID  string `json:"candidate_id"`
		Reason       string `json:"reason"`
		FollowUpHint string `json:"follow_up_hint"`
	}
	if err := json.Unmarshal(args, &a); err != nil {
		return "", fmt.Errorf("dismiss_candidate args: %w", err)
	}
	if a.CandidateID == "" || a.Reason == "" {
		return "", errors.New("dismiss_candidate needs candidate_id and reason")
	}
	d.Verifier.AddDismissal(a.CandidateID, a.Reason, a.FollowUpHint)
	return "dismissal recorded", nil
}

// verificationDone implements verification_done.
func (d *Deps) verificationDone(_ context.Context, _ activation, args json.RawMessage) (string, error) {
	if d.Verifier == nil {
		return "", errors.New("verification_done is not wired")
	}
	var a struct {
		Summary string `json:"summary"`
	}
	if err := json.Unmarshal(args, &a); err != nil {
		return "", fmt.Errorf("verification_done args: %w", err)
	}
	d.Verifier.SetVerificationDone(a.Summary)
	return "verification phase closed", nil
}
