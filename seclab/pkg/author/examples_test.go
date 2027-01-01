package author

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/go-appsec/sectool-agents/seclab/pkg/labdef"
)

func TestAddExample(t *testing.T) {
	t.Parallel()

	t.Run("copies and records", func(t *testing.T) {
		ts := newTestSession(t)
		har := ts.writeFile(t, "flows.har", `{"log":{}}`)
		rel, err := ts.s.addExample(har)
		require.NoError(t, err)
		assert.Equal(t, ExamplesDir+"/flows.har", rel)

		copied, err := os.ReadFile(filepath.Join(ts.s.labdefDir, ExamplesDir, "flows.har"))
		require.NoError(t, err)
		assert.JSONEq(t, `{"log":{}}`, string(copied))
		assert.Equal(t, []string{rel}, ts.s.recordedExamples())
	})

	t.Run("records each entry once", func(t *testing.T) {
		ts := newTestSession(t)
		har := ts.writeFile(t, "flows.har", "{}")
		_, err := ts.s.addExample(har)
		require.NoError(t, err)
		_, err = ts.s.addExample(har)
		require.NoError(t, err)
		assert.Len(t, ts.s.recordedExamples(), 1)
	})

	t.Run("destination name sanitized", func(t *testing.T) {
		ts := newTestSession(t)
		for _, name := range []string{"..", ".", "/"} {
			_, err := ts.s.addExample(name)
			require.Error(t, err, name)
		}
	})

	t.Run("directory rejected", func(t *testing.T) {
		ts := newTestSession(t)
		dir := filepath.Join(ts.s.root, "somedir")
		require.NoError(t, os.MkdirAll(dir, 0o755))
		_, err := ts.s.addExample(dir)
		require.Error(t, err)
	})

	t.Run("over the size cap rejected", func(t *testing.T) {
		ts := newTestSession(t)
		big := ts.writeFile(t, "huge.har", strings.Repeat("a", MaxExampleBytes+1))
		_, err := ts.s.addExample(big)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "example cap")
		_, statErr := os.Stat(filepath.Join(ts.s.labdefDir, ExamplesDir, "huge.har"))
		assert.True(t, os.IsNotExist(statErr))
	})

	t.Run("missing file rejected", func(t *testing.T) {
		ts := newTestSession(t)
		_, err := ts.s.addExample(filepath.Join(ts.s.root, "nope.har"))
		require.Error(t, err)
	})

	t.Run("recorded entry resolves from the labdef dir", func(t *testing.T) {
		ts := newTestSession(t)
		har := ts.writeFile(t, "flows.har", `{"log":{}}`)
		rel, err := ts.s.addExample(har)
		require.NoError(t, err)
		// The recorded entry must pass the same host-ref check `seclab run`
		// applies against the labdef file's directory.
		require.NoError(t, os.WriteFile(filepath.Join(ts.s.labdefDir, "compose.yaml"), []byte("services: {}\n"), 0o644))
		def, err := labdef.Parse([]byte(strings.Replace(minimalLabdef,
			"apiVersion: seclab/v1\n", "apiVersion: seclab/v1\nexamples:\n  - "+rel+"\n", 1)))
		require.NoError(t, err)
		assert.NoError(t, labdef.CheckHostRefs(def, ts.s.labdefDir))
	})
}

func TestCopyFileLimited(t *testing.T) {
	t.Parallel()

	t.Run("refuses files over cap", func(t *testing.T) {
		dir := t.TempDir()
		src := filepath.Join(dir, "src.har")
		dst := filepath.Join(dir, "dst.har")
		require.NoError(t, os.WriteFile(src, []byte(strings.Repeat("a", 100)), 0o644))
		err := copyFileLimited(src, dst, 50)
		require.Error(t, err)
		_, statErr := os.Stat(dst)
		assert.True(t, os.IsNotExist(statErr))
	})

	t.Run("copies files under cap", func(t *testing.T) {
		dir := t.TempDir()
		src := filepath.Join(dir, "src.har")
		dst := filepath.Join(dir, "dst.har")
		require.NoError(t, os.WriteFile(src, []byte("data"), 0o644))
		require.NoError(t, copyFileLimited(src, dst, 50))
		data, err := os.ReadFile(dst)
		require.NoError(t, err)
		assert.Equal(t, "data", string(data))
	})
}

func TestExamplesCmd(t *testing.T) {
	t.Parallel()

	t.Run("usage on bad arguments", func(t *testing.T) {
		ts := newTestSession(t)
		ts.s.examplesCmd(t.Context(), "remove x")
		assert.Contains(t, ts.out.String(), "usage: /examples add")
		ts.s.examplesCmd(t.Context(), "add")
		assert.Contains(t, ts.out.String(), "usage: /examples add")
	})

	t.Run("records and stages a user message", func(t *testing.T) {
		ts := newTestSession(t)
		ts.agent.Turns = scriptedTurns(1)
		har := ts.writeFile(t, "flows.har", `{"log":{}}`)
		ts.s.examplesCmd(t.Context(), "add "+har)
		assert.Contains(t, ts.out.String(), "recorded example "+ExamplesDir+"/flows.har")
		// the staged message reaches the agent via pump
		require.Len(t, ts.agent.QueriedInputs, 1)
		assert.Contains(t, ts.agent.QueriedInputs[0], ExamplesDir+"/flows.har")
	})
}
