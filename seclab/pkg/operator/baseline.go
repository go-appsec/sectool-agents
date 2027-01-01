package operator

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/go-analyze/bulk"

	"github.com/go-appsec/sectool-agents/seclab/pkg/runstate"
	"github.com/go-appsec/sectool-agents/seclab/pkg/shellx"
)

// RestoreResult reports one baseline restore.
type RestoreResult struct {
	Variant    string
	Containers int
	Duration   time.Duration
}

// Restore returns the lab to its captured baseline: reset the ledger to the
// baseline entries, soft-recreate and replay bring-up, then verify the
// container image digests recorded at capture time. Mutation entries
// do not survive a restore: the baseline is what was green at first health.
func (ex *Executor) Restore(ctx context.Context) (RestoreResult, error) {
	var result RestoreResult
	if ex.BringUp == nil {
		return result, errors.New("operator: restore needs a bring-up replay hook")
	}
	if ex.Baseline == nil {
		return result, errors.New("operator: restore needs a baseline loader")
	}
	baseline, err := ex.Baseline()
	if err != nil {
		return result, fmt.Errorf("operator: load baseline: %w", err)
	}

	// Snapshot entries so a failed restore can put the ledger back exactly
	prev := ex.Ledger.Snapshot()
	restore := func() {
		ex.Ledger.Restore(prev)
		_ = ex.Ledger.Save()
	}

	// Reset to the baseline set so the replay re-applies exactly the baseline entries
	baselineIDs := bulk.SliceToSetBy(func(e runstate.Entry) string { return e.ID }, baseline.LedgerEntries)
	for _, entry := range ex.Ledger.Active() {
		if _, ok := baselineIDs[entry.ID]; !ok {
			ex.Ledger.Deactivate(entry.ID)
		}
	}
	if err := ex.Ledger.Save(); err != nil {
		restore()
		return result, fmt.Errorf("operator: reset ledger to baseline: %w", err)
	}

	started := time.Now()
	if err := ex.BringUp.Recreate(ctx); err != nil {
		restore()
		return result, fmt.Errorf("operator: baseline replay: %w", err)
	}
	if err := ex.verifyDigests(ctx, baseline); err != nil {
		restore()
		return result, err
	}
	// Record as an inactive event so RecreateEventsSince reports it and
	// the context block warns workers
	ex.restoreSeq++
	_ = ex.appendEntry(runstate.Entry{
		ID:               fmt.Sprintf("res-%03d", ex.restoreSeq),
		Tier:             TierWeakening,
		Op:               string(OpRecreate),
		AppliedIteration: ex.Iteration,
		Active:           false,
		Description:      "verifier baseline restore",
	})
	result.Variant = baseline.Variant
	result.Containers = len(baseline.Containers)
	result.Duration = time.Since(started)
	ex.logf("restored to baseline variant %.12s in %s",
		baseline.Variant, result.Duration.Round(time.Millisecond))
	return result, nil
}

// inspectEntry is the subset of docker inspect the digest check reads.
type inspectEntry struct {
	RepoDigests []string `json:"RepoDigests"`
	// Image is the container's content-addressed image id (sha256:...).
	Image string `json:"Image"`
}

// verifyDigests re-verifies every baseline container's image digest so a
// tampered image store inside one boot cannot survive into a clean
// reproduction.
func (ex *Executor) verifyDigests(ctx context.Context, baseline BaselineSnapshot) error {
	for _, snapshot := range baseline.Containers {
		if snapshot.ImageDigest == "" {
			continue
		}
		res, err := ex.execSudo(ctx, "docker inspect "+shellx.Quote(snapshot.Name))
		if err != nil {
			return fmt.Errorf("operator: digest check %s: %w", snapshot.Name, err)
		}
		if res.Failed() {
			return fmt.Errorf("operator: baseline container %s is missing after restore", snapshot.Name)
		}
		var entries []inspectEntry
		if err := json.Unmarshal([]byte(res.Stdout), &entries); err != nil {
			return fmt.Errorf("operator: parse inspect %s: %w", snapshot.Name, err)
		}
		if len(entries) == 0 {
			return fmt.Errorf("operator: inspect %s: empty output", snapshot.Name)
		}
		if len(entries[0].RepoDigests) > 0 {
			digest := entries[0].RepoDigests[0]
			if !strings.EqualFold(digest, snapshot.ImageDigest) {
				return fmt.Errorf("operator: image digest for %s drifted from baseline: %s != %s",
					snapshot.Name, digest, snapshot.ImageDigest)
			}
			continue
		}
		// No repo digest: locally built image, its content-addressed id
		// changes on rebuild, which is drift
		drift := !strings.EqualFold(entries[0].Image, snapshot.ImageID)
		if drift {
			if snapshot.ImageID != "" {
				ex.logf("warning: locally built image for %s drifted from baseline (image id %s != %s)",
					snapshot.Name, entries[0].Image, snapshot.ImageID)
				continue
			}
			// A pulled image that lost its repo digests is tampering.
			return fmt.Errorf("operator: image for %s has no repo digests and no baseline image id", snapshot.Name)
		}
	}
	return nil
}
