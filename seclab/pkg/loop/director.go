package loop

import (
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/go-appsec/sectool-agents/secagent/findings"
	"github.com/go-appsec/sectool-agents/secagent/util"
	"github.com/go-appsec/sectool-agents/seclab/pkg/verify"
)

// peerAngles renders one line per alive worker except the one being
// decided, so the director can steer without overlapping angles.
func peerAngles(alive []*workerState, exceptID int) string {
	lines := make([]string, 0, len(alive))
	for _, w := range alive {
		if w.ID == exceptID {
			continue
		}
		angle := w.Assignment
		if strings.TrimSpace(angle) == "" {
			angle = "(no instruction)"
		}
		lines = append(lines, fmt.Sprintf("- worker %d (vantage %s): %s",
			w.ID, w.Vantage, util.Truncate(angle, 200)))
	}
	return strings.Join(lines, "\n")
}

// workerRows renders one row per worker that ran this iteration for the
// synthesis prompt: id, alive or stopped, vantage, assignment, and the
// derived outcome.
func workerRows(angles map[int]string, outcomes map[int]IterationOutcome, set *workerSet) string {
	ids := slices.Sorted(maps.Keys(angles))
	lines := make([]string, 0, len(ids))
	for _, id := range ids {
		w := set.Get(id)
		if w == nil {
			continue
		}
		state := "alive"
		if !w.Alive {
			state = "stopped"
		}
		lines = append(lines, fmt.Sprintf("- worker %d (%s) vantage=%s assignment=%q outcome=%s",
			id, state, w.Vantage, util.Truncate(angles[id], 200), outcomes[id]))
	}
	return strings.Join(lines, "\n")
}

// followUpHints renders the verifier's follow-up hints for the synthesis
// prompt, or "" when none are present.
func followUpHints(filed []findings.FindingFiled, dismissed []verify.CandidateDismissal) string {
	var lines []string
	for _, f := range filed {
		h := strings.TrimSpace(f.FollowUpHint)
		if h == "" {
			continue
		}
		lines = append(lines, fmt.Sprintf("- (filed: %s) %s", util.Truncate(f.Title, 80), h))
	}
	for _, d := range dismissed {
		h := strings.TrimSpace(d.FollowUpHint)
		if h == "" {
			continue
		}
		lines = append(lines, fmt.Sprintf("- (dismissed: %s) %s", d.CandidateID, h))
	}
	if len(lines) == 0 {
		return ""
	}
	return "**Verifier follow-up hints (advisory, you decide whether to act):**\n" + strings.Join(lines, "\n")
}
