package operator

import (
	"context"
	"maps"
	"slices"
	"strings"

	"github.com/go-analyze/bulk"
	"github.com/go-appsec/sectool-agents/seclab/pkg/runstate"
	"gopkg.in/yaml.v3"
)

// The mutation override: the compose fragment rendered from the
// ledger's active service-scoped entries and pushed before every
// compose op, plus the env summaries the ledger and prompts show.

// describeMutation renders the result line for an applied ledger entry.
func describeMutation(entry runstate.Entry) string {
	switch Op(entry.Op) {
	case OpSetEnv:
		return "set " + envSummary(entry.Env) + " on " + entry.Scope
	case OpComposeOverride:
		return "override " + strings.Join(slices.Sorted(maps.Keys(entry.Override)), ",") + " on " + entry.Scope
	}
	return entry.Op
}

// renderMutations writes the mutation override file from the active
// mutation entries and runs cmd through compose when non-empty.
func (ex *Executor) renderMutations(ctx context.Context, cmd string) error {
	active := ex.mutationEntries()
	content, err := renderMutationOverride(active)
	if err != nil {
		return err
	}
	if err := ex.writeGuestFile(ctx, guestSourceDir+"/"+mutationOverrideFile, content); err != nil {
		return err
	}
	if cmd == "" {
		return nil
	}
	_, err = ex.compose(ctx, cmd)
	return err
}

// renderMutationOverride merges every active mutation entry into one
// compose override document, deterministically ordered by service.
// Entries without a compose shape (patches, recreates, restarts) are
// skipped: a patch re-applies through its post-image, never here.
func renderMutationOverride(entries []runstate.Entry) ([]byte, error) {
	services := map[string]map[string]any{}
	for _, e := range entries {
		switch Op(e.Op) {
		case OpSetEnv:
			frag := fragmentFor(services, e.Scope)
			mergeEnvFragment(frag, e.Env)
		case OpComposeOverride:
			frag := fragmentFor(services, e.Scope)
			mergeOverrideFragment(frag, e.Override)
		case OpScaleService:
			frag := fragmentFor(services, e.Scope)
			frag["scale"] = e.Replicas
		}
	}
	doc := map[string]any{"services": services}
	// yaml.v3 renders map keys in sorted order, so the file is deterministic.
	return yaml.Marshal(doc)
}

// mergeEnvFragment merges env key-value pairs into the service fragment.
func mergeEnvFragment(frag map[string]any, env map[string]string) {
	if len(env) == 0 {
		return
	}
	existing, _ := frag["environment"].(map[string]any)
	if existing == nil {
		existing = map[string]any{}
	}
	for k, v := range env {
		existing[k] = v
	}
	frag["environment"] = existing
}

// mergeOverrideFragment merges a compose service fragment into frag,
// deep-merging one level into existing maps.
func mergeOverrideFragment(frag map[string]any, override map[string]any) {
	for k, v := range override {
		if existing, ok := frag[k].(map[string]any); ok {
			if patch, ok := v.(map[string]any); ok {
				maps.Copy(existing, patch)
				frag[k] = existing
				continue
			}
		}
		frag[k] = v
	}
}

// envFragment converts an env map to a compose service fragment.
func envFragment(env map[string]string) map[string]any {
	frag := map[string]any{}
	for k, v := range env {
		frag[k] = v
	}
	return map[string]any{"environment": frag}
}

// envSummary renders a deterministic env summary for result lines.
func envSummary(env map[string]string) string {
	keys := bulk.MapKeysSlice(env)
	slices.Sort(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, k+"=")
	}
	return "{" + strings.Join(parts, ", ") + "}"
}

// mutationServices maps the service-scoped active mutation entries to
// their service names. Ops without a service scope never reach compose.
func mutationServices(entries []runstate.Entry) map[string]struct{} {
	return bulk.SliceToSetBy(func(e runstate.Entry) string { return e.Scope },
		bulk.SliceFilter(func(e runstate.Entry) bool {
			switch Op(e.Op) {
			case OpSetEnv, OpComposeOverride, OpScaleService:
				return true
			default:
				return false
			}
		}, entries))
}

// fragmentFor returns the compose fragment for a service, creating it.
func fragmentFor(services map[string]map[string]any, scope string) map[string]any {
	frag, ok := services[scope]
	if !ok {
		frag = map[string]any{}
		services[scope] = frag
	}
	return frag
}
