package labdef_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/go-appsec/sectool-agents/seclab/pkg/labdef"
)

func TestSampleVulnerableAppLabdefParses(t *testing.T) {
	t.Parallel()

	raw, err := os.ReadFile(filepath.Join("..", "..", "examples", "sample-vulnerable-app", "labdef.yaml"))
	require.NoError(t, err)

	def, err := labdef.Parse(raw)
	require.NoError(t, err)
	assertFields(t, def)
}

func assertFields(t *testing.T, def *labdef.Definition) {
	t.Helper()
	assert := require.New(t)
	assert.Equal("sample-vulnerable-app", def.Name)
	assert.Len(def.Vantages, 2, "client and insider")
	assert.Len(def.Health, 1)
	assert.Len(def.Intentional, 1, "the weakening-only debug flag")
	assert.Equal("weakening", string(def.Intentional[0].Tier))
	assert.Equal("debug-flag", def.Intentional[0].ID)
	assert.Len(def.Networks, 2, "edge and internal")
}
