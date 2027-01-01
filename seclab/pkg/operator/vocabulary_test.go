package operator

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestValid(t *testing.T) {
	t.Parallel()

	t.Run("every vocabulary op is valid", func(t *testing.T) {
		for _, op := range Ops() {
			assert.True(t, Valid(op), "op %q should be valid", op)
		}
	})

	t.Run("unknown ops are invalid", func(t *testing.T) {
		assert.False(t, Valid(""))
		assert.False(t, Valid("rm_rf"))
		assert.False(t, Valid("set-env"))
	})
}

func TestOps(t *testing.T) {
	t.Parallel()

	ops := Ops()
	assert.NotEmpty(t, ops)
	assert.Equal(t, OpSetEnv, ops[0])
}

func TestSpecs(t *testing.T) {
	t.Parallel()

	specs := Specs()
	require.Len(t, specs, len(Ops()), "every vocabulary op has a model-facing spec")
	seen := map[Op]bool{}
	for _, spec := range specs {
		seen[spec.Op] = true
		assert.NotEmpty(t, spec.Summary, spec.Op)
		if spec.Args != nil {
			assert.Equal(t, "object", spec.Args["type"], spec.Op)
			for _, name := range spec.Args["required"].([]string) {
				assert.Contains(t, spec.Args["properties"], name, "%s requires an undeclared %s", spec.Op, name)
			}
		}
	}
	for _, op := range Ops() {
		assert.True(t, seen[op], "op %q has no spec", op)
	}
}

func TestSpec(t *testing.T) {
	t.Parallel()

	spec, ok := Spec(OpPatchFile)
	require.True(t, ok)
	assert.Equal(t, OpPatchFile, spec.Op)
	_, ok = Spec("nuke")
	assert.False(t, ok)
}

func TestDescribe(t *testing.T) {
	t.Parallel()

	out := Describe()
	for _, op := range Ops() {
		assert.Contains(t, out, "- "+string(op), "op %q is listed", op)
	}
	// Required args lead, in declared order; optional follow.
	assert.Contains(t, out, "- set_env (service, env): ")
	assert.Contains(t, out, "- recreate: ", "arg-less ops carry no parentheses")
}
