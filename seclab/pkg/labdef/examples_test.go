package labdef_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/go-appsec/sectool-agents/seclab/pkg/labdef"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestExamplesParse(t *testing.T) {
	t.Parallel()

	root := filepath.Join("..", "..", "examples")
	entries, err := os.ReadDir(root)
	require.NoError(t, err)
	require.NotEmpty(t, entries, "examples directory must not be empty")

	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		t.Run(entry.Name(), func(t *testing.T) {
			data, err := os.ReadFile(filepath.Join(root, entry.Name(), "labdef.yaml"))
			require.NoError(t, err)
			def, err := labdef.Parse(data)
			require.NoError(t, err)
			assert.NotEmpty(t, def.Name)
			assert.NotEmpty(t, def.Start.Compose)
		})
	}
}
