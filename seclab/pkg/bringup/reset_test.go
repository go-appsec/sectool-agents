package bringup

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestStepResetTearsDownPreviousReplay(t *testing.T) {
	t.Parallel()

	env := newTestEnv(t, nil)
	env.fb.PushedFiles["/lab/src/compose.yaml"] = []byte("services: {}\n")

	detail, err := env.ex.stepReset(t.Context(), &stepLog{})
	require.NoError(t, err)
	assert.Contains(t, detail, "previous replay torn down")

	records := strings.Join(env.fb.ExecRecords(), "\n")
	assert.Contains(t, records, "docker ps -aq --filter label=seclab.role=vantage | xargs -r docker rm -f")
	assert.Contains(t, records, "docker compose -p 'myapp' down -v --remove-orphans || true")
	assert.Contains(t, records, "rm -rf /lab/src /lab/examples")
}

func TestStepResetToleratesFreshBox(t *testing.T) {
	t.Parallel()

	env := newTestEnv(t, nil)
	_, err := env.ex.stepReset(t.Context(), &stepLog{})
	require.NoError(t, err)
}
