package operator

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"sync"
	"time"
)

// Tier names the attribution tier of a mutation.
const (
	TierBaseline  = "baseline"
	TierWeakening = "weakening"
	TierDemo      = "demo"
)

// tiers is the set of valid Tier values.
var tiers = map[string]bool{
	TierBaseline: true, TierWeakening: true, TierDemo: true,
}

// Request is one queued operator request. Kind names a vocabulary op,
// Args carries the JSON payload, Reason is the requester's ledgered
// rationale, and Ticket is minted by the queue at enqueue time.
type Request struct {
	Kind      Op
	Args      json.RawMessage
	Reason    string
	Tier      string
	Requester string
	Ticket    string
}

// OpResult is the outcome of one applied op. Output is capped and the full
// transcript lands in the evidence log. Rejected marks an op the drain
// never attempted because the budget was spent; it carries no Elapsed.
type OpResult struct {
	Request  Request
	OK       bool
	Rejected bool
	Output   string
	Err      string
	Elapsed  time.Duration
}

// budgetExhausted is the Err text of a rejected op.
const budgetExhausted = "mutation budget exhausted"

// Queue holds mutation requests in submission order until a drain applies
// them. Safe for concurrent enqueuers.
type Queue struct {
	mu      sync.Mutex
	next    int
	pending []Request
}

// Enqueue validates the op's kind, tier, and args, mints a ticket,
// records it, and returns the ticket id. The baseline tier is
// labdef-only: queue requests always carry weakening or demo.
func (q *Queue) Enqueue(op Request) (string, error) {
	if !Valid(op.Kind) {
		return "", &InvalidOpError{Kind: op.Kind}
	}
	if op.Tier == TierBaseline {
		return "", &InvalidOpError{Kind: op.Kind, Reason: "baseline tier is labdef-only"}
	}
	if op.Tier != "" && !tiers[op.Tier] {
		return "", &InvalidOpError{Kind: op.Kind, Reason: "unknown tier " + op.Tier}
	}
	if err := ValidateRequest(op); err != nil {
		return "", &InvalidOpError{Kind: op.Kind, Reason: err.Error()}
	}
	q.mu.Lock()
	defer q.mu.Unlock()

	q.next++
	op.Ticket = fmt.Sprintf("m%03d", q.next)
	q.pending = append(q.pending, op)
	return op.Ticket, nil
}

// Pending returns a snapshot of the not-yet-applied ops in order.
func (q *Queue) Pending() []Request {
	q.mu.Lock()
	defer q.mu.Unlock()

	return slices.Clone(q.pending)
}

// Len reports how many ops await a drain.
func (q *Queue) Len() int {
	q.mu.Lock()
	defer q.mu.Unlock()
	return len(q.pending)
}

// Drain applies pending ops in order through ex and clears the queue.
// limit caps attempted ops, attempts included when they fail: 0 rejects
// every op and a negative limit means unlimited. Rejected ops come back
// with Rejected set and drop from the queue, so later iterations are
// never blocked by a full budget. A context cancellation stops the
// drain after the op in flight (which is reported as failed) and
// requeues every op not yet attempted.
func (q *Queue) Drain(ctx context.Context, ex *Executor, limit int) []OpResult {
	q.mu.Lock()
	pending := q.pending
	q.pending = nil
	q.mu.Unlock()

	results := make([]OpResult, 0, len(pending))
	var applied int
	for _, op := range pending {
		if err := ctx.Err(); err != nil {
			q.requeue(pending[len(results):])
			return results
		}
		if limit >= 0 && applied >= limit {
			results = append(results, OpResult{
				Request:  op,
				Rejected: true,
				Err:      budgetExhausted,
			})
			continue
		}
		results = append(results, ex.Apply(ctx, op))
		applied++
	}
	return results
}

// requeue puts unapplied ops back at the head of the queue.
func (q *Queue) requeue(ops []Request) {
	if len(ops) == 0 {
		return
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	q.pending = append(slices.Clone(ops), q.pending...)
}

// InvalidOpError reports an enqueue rejection.
type InvalidOpError struct {
	Kind   Op
	Reason string
}

// Error returns the rejection reason.
func (e *InvalidOpError) Error() string {
	msg := "operator: unknown op " + string(e.Kind)
	if e.Reason != "" {
		msg += ": " + e.Reason
	}
	return msg
}
