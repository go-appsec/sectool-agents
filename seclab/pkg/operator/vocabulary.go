// Package operator defines the mutation vocabulary and the executor that
// applies queued ops to the lab.
package operator

import (
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/go-analyze/bulk"
)

// Op is one operator vocabulary operation name.
type Op string

// The vocabulary.
const (
	OpSetEnv            Op = "set_env"
	OpRestartService    Op = "restart_service"
	OpScaleService      Op = "scale_service"
	OpPatchFile         Op = "patch_file"
	OpComposeOverride   Op = "compose_override"
	OpRunInService      Op = "run_in_service"
	OpRecreate          Op = "recreate"
	OpCutEgress         Op = "cut_egress"
	OpOpenEgress        Op = "open_egress"
	OpApplyIntentional  Op = "apply_intentional"
	OpRevertIntentional Op = "revert_intentional"
)

// ops is the vocabulary in canonical order and opSet derives from it.
var ops = []Op{
	OpSetEnv,
	OpRestartService,
	OpScaleService,
	OpPatchFile,
	OpComposeOverride,
	OpRunInService,
	OpRecreate,
	OpCutEgress,
	OpOpenEgress,
	OpApplyIntentional,
	OpRevertIntentional,
}

var opSet = bulk.SliceToSet(ops)

// Valid reports whether op is in the vocabulary.
func Valid(op Op) bool {
	_, ok := opSet[op]
	return ok
}

// Ops returns every operation in canonical order.
func Ops() []Op {
	return slices.Clone(ops)
}

// OpSpec describes one op for the model: its argument schema and a
// one-line summary of what it does to the lab.
type OpSpec struct {
	Op      Op
	Summary string
	// Args is the JSON schema for the op's args object.
	Args map[string]any
}

// Schema helpers for the op arg shapes.
func prop(kind, desc string) map[string]any {
	return map[string]any{"type": kind, "description": desc}
}

func obj(props map[string]any, required ...string) map[string]any {
	m := map[string]any{"type": "object", "properties": props}
	if len(required) > 0 {
		m["required"] = required
	}
	return m
}

// specs is the per-op model-facing description, keyed in vocabulary
// order. The executor decodes the same shapes; keep them in step.
var specs = map[Op]OpSpec{
	OpSetEnv: {"set_env", "Set environment variables on one compose service and recreate it.",
		obj(map[string]any{
			"service": prop("string", "compose service name"),
			"env":     map[string]any{"type": "object", "additionalProperties": map[string]any{"type": "string"}, "description": "env var name to value"},
		}, "service", "env")},
	OpRestartService: {"restart_service", "Restart one compose service. An event, not a variant.",
		obj(map[string]any{"service": prop("string", "compose service name")}, "service")},
	OpScaleService: {"scale_service", "Scale one compose service to N replicas.",
		obj(map[string]any{
			"service":  prop("string", "compose service name"),
			"replicas": prop("integer", "replica count, 0 stops the service"),
		}, "service", "replicas")},
	OpPatchFile: {"patch_file", "Replace a file under /lab/src with content; the pre-image is backed up for revert.",
		obj(map[string]any{
			"path":    prop("string", "path relative to /lab/src, no .."),
			"content": prop("string", "full file content"),
		}, "path", "content")},
	OpComposeOverride: {"compose_override", "Merge a compose service fragment (environment, command, ports, ...) into one service and recreate it.",
		obj(map[string]any{
			"service":  prop("string", "compose service name"),
			"override": map[string]any{"type": "object", "description": "compose service fragment keyed by service-level field"},
		}, "service", "override")},
	OpRunInService: {"run_in_service", "Run a shell command inside a running compose service container.",
		obj(map[string]any{
			"service": prop("string", "compose service name"),
			"cmd":     prop("string", "shell command line"),
		}, "service", "cmd")},
	OpRecreate:   {"recreate", "Discard the box's disks and replay bring-up from a clean state. Every mutation and everything left inside the lab is lost; active ledger mutations are re-applied by the replay.", nil},
	OpCutEgress:  {"cut_egress", "Apply the egress cutoff (isolate ruleset). No effect under network.mode open.", nil},
	OpOpenEgress: {"open_egress", "Lift the cutoff so the lab can reach the internet. Never under network.mode pre-run.", nil},
	OpApplyIntentional: {"apply_intentional", "Activate one deliberate weakening declared in the labdef by id.",
		obj(map[string]any{"id": prop("string", "intentional entry id")}, "id")},
	OpRevertIntentional: {"revert_intentional", "Deactivate one active ledger entry by id and undo its effect on the box.",
		obj(map[string]any{"id": prop("string", "ledger entry id")}, "id")},
}

// Spec returns the model-facing spec for op.
func Spec(op Op) (OpSpec, bool) {
	spec, ok := specs[op]
	return spec, ok
}

// Specs returns every op spec in vocabulary order.
func Specs() []OpSpec {
	out := make([]OpSpec, 0, len(ops))
	for _, op := range ops {
		if spec, ok := specs[op]; ok {
			out = append(out, spec)
		}
	}
	return out
}

// Describe renders the vocabulary for a tool description or an error:
// one line per op with its summary and argument names.
func Describe() string {
	var b strings.Builder
	for _, spec := range Specs() {
		fmt.Fprintf(&b, "- %s", spec.Op)
		if names := argNames(spec.Args); len(names) > 0 {
			fmt.Fprintf(&b, " (%s)", strings.Join(names, ", "))
		}
		fmt.Fprintf(&b, ": %s\n", spec.Summary)
	}
	return b.String()
}

// argNames lists an args schema's property names: required names in
// their declared order, then the optional ones alphabetically.
func argNames(schema map[string]any) []string {
	if schema == nil {
		return nil
	}
	props, _ := schema["properties"].(map[string]any)
	required, _ := schema["required"].([]string)
	names := slices.Clone(required)
	names = bulk.SliceFilterInto(names,
		func(name string) bool { return !slices.Contains(required, name) },
		slices.Sorted(maps.Keys(props)))
	return names
}
