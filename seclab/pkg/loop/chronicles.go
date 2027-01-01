package loop

import (
	"sync"

	"github.com/go-appsec/sectool-agents/secagent/findings"
	"github.com/go-appsec/sectool-agents/secagent/util"
	"github.com/go-appsec/sectool-agents/seclab/pkg/chronicle"
	"github.com/go-appsec/sectool-agents/seclab/pkg/logx"
)

// chronicles owns the per-worker host-side chronicles, which survive
// recreates because they live on the run directory.
type chronicles struct {
	dir  string
	log  logx.Logger
	mu   sync.Mutex
	open map[int]*chronicle.Chronicle
}

// newChronicles returns the chronicle set for a run directory.
func newChronicles(runDir string, log logx.Logger) *chronicles {
	return &chronicles{dir: runDir, log: log, open: map[int]*chronicle.Chronicle{}}
}

// forWorker returns (and lazily creates) the chronicle for a worker.
func (cs *chronicles) forWorker(workerID int) *chronicle.Chronicle {
	cs.mu.Lock()
	defer cs.mu.Unlock()
	c, ok := cs.open[workerID]
	if !ok {
		c = chronicle.New(cs.dir, workerID)
		cs.open[workerID] = c
	}
	return c
}

// extract records one worker's iteration outcome block: the assignment,
// escalation reason, call and flow counts, and the candidates it filed.
// The file is the operator-facing record, nothing is queried back into
// the worker.
func (cs *chronicles) extract(w *workerState, iteration int, escalation string, filed []chronicle.Candidate) {
	entry := chronicle.Entry{
		Iteration:  iteration,
		Assignment: util.Truncate(w.Assignment, 200),
		Escalation: escalation,
		ToolCalls:  turnToolCalls(w.Turns),
		Flows:      turnFlows(w.Turns),
		Candidates: filed,
	}
	if err := cs.forWorker(w.ID).Append(entry); err != nil {
		logx.Emit(cs.log, "chronicle", "append failed", map[string]any{
			"worker_id": w.ID, "err": err.Error(),
		})
	}
}

// candidateRefs resolves the worker's candidate ids to id and title
// pairs for the chronicle.
func candidateRefs(pool *findings.CandidatePool, ids []string) []chronicle.Candidate {
	out := make([]chronicle.Candidate, 0, len(ids))
	for _, id := range ids {
		title := ""
		if c := pool.ByID(id); c != nil {
			title = c.Title
		}
		out = append(out, chronicle.Candidate{ID: id, Title: title})
	}
	return out
}
