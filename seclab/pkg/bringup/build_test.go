package bringup

import (
	"strings"
	"testing"

	"github.com/go-appsec/sectool-agents/seclab/pkg/labdef"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestBuildRunsStepsInSrc(t *testing.T) {
	t.Parallel()

	env := newTestEnv(t, nil)
	detail, err := env.ex.stepBuild(t.Context(), &stepLog{})
	require.NoError(t, err)
	assert.Contains(t, detail, "1 build steps")

	var build string
	for _, rec := range env.fb.ExecRecords() {
		if strings.Contains(rec, "make deps") {
			build = rec
		}
	}
	require.NotEmpty(t, build)
	assert.Contains(t, build, "cd /lab/src && make deps")
}

func TestBuildSkipsWhenEmpty(t *testing.T) {
	t.Parallel()

	env := newTestEnv(t, func(def *labdef.Definition) {
		def.Build = nil
	})
	_, err := env.ex.stepBuild(t.Context(), &stepLog{})
	require.ErrorIs(t, err, errSkipped)
}

func TestBuildFailureCarriesStepNumber(t *testing.T) {
	t.Parallel()

	env := newTestEnv(t, func(def *labdef.Definition) {
		def.Build = []labdef.Step{{Run: "make deps"}, {Run: "make test"}}
	})
	env.fake.failCommands = []string{"make test"}

	_, err := env.ex.stepBuild(t.Context(), &stepLog{})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "build step 2 (make test)")
}
