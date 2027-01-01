package findings

import (
	"fmt"
	"slices"
	"sync"
)

// Candidate lifecycle statuses.
const (
	CandidateStatusPending   = "pending"
	CandidateStatusVerified  = "verified"
	CandidateStatusDismissed = "dismissed"
)

// LedgerRef is one ledger entry's id and tier, captured at candidate
// report time so the verifier can reason about the harness state the
// candidate reproduced under.
type LedgerRef struct {
	ID   string `json:"id"`
	Tier string `json:"tier"`
}

// CandidateMeta is harness attribution stamped by the reporting handler
// from run state, never trusted from the model.
type CandidateMeta struct {
	Variant      string   `json:"variant,omitempty"`
	Vantage      string   `json:"vantage,omitempty"`
	LedgerActive []string `json:"ledger_active,omitempty"`
	// LedgerEntries mirrors LedgerActive with tiers, so a weakening-only
	// repro is recognizable at verification time.
	LedgerEntries []LedgerRef `json:"ledger_entries,omitempty"`
	// DuplicateOf records the filed finding a candidate-time dedup
	// verdict matched.
	DuplicateOf string `json:"duplicate_of,omitempty"`
}

// FindingCandidate is a worker-reported, unverified issue.
type FindingCandidate struct {
	CandidateID      string
	WorkerID         int
	Title            string
	Severity         string
	Endpoint         string
	FlowIDs          []string
	Summary          string
	EvidenceNotes    string
	ReproductionHint string
	Status           string
	Meta             CandidateMeta
}

// CandidatePool holds pending candidates awaiting a verifier verdict.
type CandidatePool struct {
	mu      sync.Mutex
	byID    map[string]*FindingCandidate
	order   []string
	counter int
}

// NewCandidatePool returns an empty pool.
func NewCandidatePool() *CandidatePool {
	return &CandidatePool{byID: map[string]*FindingCandidate{}}
}

// AddInput is the set of fields for Add, decoded from the reporting
// tool's JSON payload.
type AddInput struct {
	WorkerID         int           `json:"-"`
	Title            string        `json:"title"`
	Severity         string        `json:"severity"`
	Endpoint         string        `json:"endpoint"`
	FlowIDs          []string      `json:"flow_ids"`
	Summary          string        `json:"summary"`
	EvidenceNotes    string        `json:"evidence_notes"`
	ReproductionHint string        `json:"reproduction_hint"`
	Meta             CandidateMeta `json:"-"`
}

// Add records a new candidate attributed to workerID and returns its ID.
func (p *CandidatePool) Add(in AddInput) string {
	p.mu.Lock()
	defer p.mu.Unlock()

	p.counter++
	cid := fmt.Sprintf("c%03d", p.counter)
	p.byID[cid] = &FindingCandidate{
		CandidateID:      cid,
		WorkerID:         in.WorkerID,
		Title:            in.Title,
		Severity:         in.Severity,
		Endpoint:         in.Endpoint,
		FlowIDs:          slices.Clone(in.FlowIDs),
		Summary:          in.Summary,
		EvidenceNotes:    in.EvidenceNotes,
		ReproductionHint: in.ReproductionHint,
		Status:           CandidateStatusPending,
		Meta:             in.Meta,
	}
	p.order = append(p.order, cid)
	return cid
}

// Mark sets the status of a candidate if present. Only pending -> verified and
// pending -> dismissed transitions are accepted. Verified and dismissed are
// terminal and cannot be overwritten.
func (p *CandidatePool) Mark(id, status string) {
	p.mu.Lock()
	defer p.mu.Unlock()

	c := p.byID[id]
	if c == nil {
		return
	} else if c.Status != CandidateStatusPending {
		return
	} else if status != CandidateStatusVerified && status != CandidateStatusDismissed {
		return
	}
	c.Status = status
}

// Markable reports whether id refers to a candidate still awaiting a verdict.
func (p *CandidatePool) Markable(id string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()

	c := p.byID[id]
	return c != nil && c.Status == CandidateStatusPending
}

// ByID returns a copy of the candidate with the given id, or nil if not found.
func (p *CandidatePool) ByID(id string) *FindingCandidate {
	p.mu.Lock()
	defer p.mu.Unlock()

	c := p.byID[id]
	if c == nil {
		return nil
	}
	cp := cloneCandidate(c)
	return &cp
}

// cloneCandidate returns a copy of c with slices detached from pool state.
func cloneCandidate(c *FindingCandidate) FindingCandidate {
	cp := *c
	cp.FlowIDs = slices.Clone(c.FlowIDs)
	cp.Meta.LedgerActive = slices.Clone(c.Meta.LedgerActive)
	cp.Meta.LedgerEntries = slices.Clone(c.Meta.LedgerEntries)
	return cp
}

// Pending returns a snapshot of pending candidates in insertion order.
func (p *CandidatePool) Pending() []FindingCandidate {
	p.mu.Lock()
	defer p.mu.Unlock()

	var out []FindingCandidate
	for _, id := range p.order {
		if c := p.byID[id]; c != nil && c.Status == CandidateStatusPending {
			out = append(out, cloneCandidate(c))
		}
	}
	return out
}

// Counter returns the current total of minted candidates.
func (p *CandidatePool) Counter() int {
	p.mu.Lock()
	defer p.mu.Unlock()

	return p.counter
}

// IDsSinceForWorker returns candidate IDs minted after counterBefore attributed to workerID.
func (p *CandidatePool) IDsSinceForWorker(counterBefore, workerID int) []string {
	p.mu.Lock()
	defer p.mu.Unlock()

	var out []string
	for i := counterBefore + 1; i <= p.counter; i++ {
		cid := fmt.Sprintf("c%03d", i)
		if c := p.byID[cid]; c != nil && c.WorkerID == workerID {
			out = append(out, cid)
		}
	}
	return out
}
