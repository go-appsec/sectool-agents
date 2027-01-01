package runstate

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRunSaveLoad(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	run := NewRun(dir)
	run.RunID = "run-1"
	run.NetworkMode = "isolate"
	run.Phase = "bring-up"
	run.Versions = map[string]string{"sectool": "abc"}
	run.RecordStep(StepRecord{Name: "build", Status: StepOK, Elapsed: 2 * time.Second})
	run.SetCredentials("admin", map[string]string{"user": "root", "password": "hunter2"})
	require.NoError(t, run.Save())

	loaded, err := LoadRun(dir)
	require.NoError(t, err)
	assert.Equal(t, run.RunID, loaded.RunID)
	assert.Equal(t, run.NetworkMode, loaded.NetworkMode)
	assert.Equal(t, run.Versions, loaded.Versions)
	require.Len(t, loaded.Steps, 1)
	assert.Equal(t, "build", loaded.Steps[0].Name)
	assert.Equal(t, map[string]string{"user": "root", "password": "hunter2"}, loaded.Credentials["admin"])
}

func TestRunSavePermissions(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	run := NewRun(dir)
	run.RunID = "run-1"
	require.NoError(t, run.Save())

	info, err := os.Stat(filepath.Join(dir, FileName))
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o600), info.Mode().Perm())
}

func TestRunRecordStep(t *testing.T) {
	t.Parallel()

	run := NewRun(t.TempDir())
	run.RecordStep(StepRecord{Name: "source", Status: StepOK})
	run.RecordStep(StepRecord{Name: "build", Status: StepFailed, Error: "boom"})

	require.Len(t, run.Steps, 2)
	assert.Equal(t, "source", run.Steps[0].Name)
	assert.False(t, run.Steps[0].At.IsZero(), "step time is stamped on record")
	assert.Equal(t, StepFailed, run.Steps[1].Status)
}

func TestRunLoadMissing(t *testing.T) {
	t.Parallel()

	_, err := LoadRun(t.TempDir())
	require.Error(t, err)
}
