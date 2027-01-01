package bringup

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/go-analyze/bulk"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/go-appsec/sectool-agents/seclab/pkg/labdef"
)

// pullRecords returns the executor's pull-step command lines.
func pullRecords(env *testEnv) []string {
	return bulk.SliceFilter(func(rec string) bool {
		return strings.Contains(rec, "docker pull ")
	}, env.fb.ExecRecords())
}

func TestPullImagesStep(t *testing.T) {
	t.Parallel()

	t.Run("compose and vantage images pulled once each", func(t *testing.T) {
		env := newTestEnv(t, nil)
		env.fake.missingImages = []string{"myapp:latest", "curlimages/curl"}

		detail, err := env.ex.stepPullImages(t.Context(), &stepLog{})
		require.NoError(t, err)
		assert.Contains(t, detail, "2 images")

		pulls := pullRecords(env)
		require.Len(t, pulls, 2, "one pull per distinct image")
		assert.Contains(t, pulls[0], "docker pull 'curlimages/curl'")
		assert.Contains(t, pulls[1], "docker pull 'myapp:latest'")
	})

	t.Run("duplicates collapse", func(t *testing.T) {
		env := newTestEnv(t, func(def *labdef.Definition) {
			def.Vantages["client"] = labdef.Vantage{Image: "myapp:latest", Networks: []string{"edge"}}
		})
		env.fake.missingImages = []string{"myapp:latest"}

		_, err := env.ex.stepPullImages(t.Context(), &stepLog{})
		require.NoError(t, err)
		assert.Len(t, pullRecords(env), 1, "an image shared by compose and a vantage pulls once")
	})

	t.Run("pull failure fails the step", func(t *testing.T) {
		env := newTestEnv(t, nil)
		env.fake.missingImages = []string{"myapp:latest"}
		env.fake.failCommands = []string{"docker pull 'myapp:latest'"}

		_, err := env.ex.stepPullImages(t.Context(), &stepLog{})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "docker pull")
		assert.Contains(t, err.Error(), "host seed fallback", "the host seed attempt is reported alongside the pull failure")
	})

	t.Run("pull failure seeds from host", func(t *testing.T) {
		// A locally built image (seclab/toolkit:latest) is in no registry:
		// the failed pull falls back to the host daemon like pre-run.
		env := newTestEnv(t, nil)
		env.fake.missingImages = []string{"myapp:latest"}
		env.fake.failCommands = []string{"docker pull 'myapp:latest'"}
		env.ex.DockerSave = func(_ context.Context, _, dest string) error {
			return os.WriteFile(dest, []byte("tar-bytes"), 0o644)
		}

		detail, err := env.ex.stepPullImages(t.Context(), &stepLog{})
		require.NoError(t, err)
		assert.Contains(t, detail, "1 seeded from host")
		staged := env.fb.PushedFiles["/home/seclab/.seclab/stage/myapp_latest.tar.gz"]
		require.NotNil(t, staged, "the image was seeded through the host stage dir")
		loads := bulk.SliceFilter(func(rec string) bool {
			return strings.Contains(rec, "docker load -i")
		}, env.fb.ExecRecords())
		require.Len(t, loads, 1)
		assert.Contains(t, loads[0], "myapp_latest.tar.gz")
	})

	t.Run("pre-run seeds from the host daemon", func(t *testing.T) {
		env := newTestEnv(t, func(def *labdef.Definition) {
			def.Network.Mode = labdef.NetPreRun
		})
		env.ex.Policy.Mode = labdef.NetPreRun
		env.fake.missingImages = []string{"myapp:latest"}
		saved := map[string]string{
			"myapp:latest": "tar-bytes",
			// A second image the box already has must not be saved.
			"curlimages/curl": "unused",
		}
		env.ex.DockerSave = func(_ context.Context, image, dest string) error {
			return os.WriteFile(dest, []byte(saved[image]), 0o644)
		}

		detail, err := env.ex.stepPullImages(t.Context(), &stepLog{})
		require.NoError(t, err)
		assert.Contains(t, detail, "seeded 1 images")

		// The saved tar was pushed to the staging path and loaded.
		staged := env.fb.PushedFiles["/home/seclab/.seclab/stage/myapp_latest.tar.gz"]
		require.NotNil(t, staged)
		assert.Equal(t, "tar-bytes", string(staged))
		loads := bulk.SliceFilter(func(rec string) bool {
			return strings.Contains(rec, "docker load -i")
		}, env.fb.ExecRecords())
		require.Len(t, loads, 1)
		assert.Contains(t, loads[0], "myapp_latest.tar.gz")
		// The host temp file did not survive the step.
		leftovers, err := filepath.Glob(filepath.Join(env.runDir, "seed-*.tar"))
		require.NoError(t, err)
		assert.Empty(t, leftovers, "the host seed tar is removed after the step")
	})

	t.Run("pre-run missing on the host fails the step", func(t *testing.T) {
		env := newTestEnv(t, func(def *labdef.Definition) {
			def.Network.Mode = labdef.NetPreRun
		})
		env.ex.Policy.Mode = labdef.NetPreRun
		env.fake.missingImages = []string{"myapp:latest"}
		env.ex.DockerSave = func(context.Context, string, string) error {
			return errors.New("exit status 1")
		}

		_, err := env.ex.stepPullImages(t.Context(), &stepLog{})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "host docker daemon")
	})

	t.Run("pre-run without the host seam errors", func(t *testing.T) {
		env := newTestEnv(t, func(def *labdef.Definition) {
			def.Network.Mode = labdef.NetPreRun
		})
		env.ex.Policy.Mode = labdef.NetPreRun
		env.fake.missingImages = []string{"myapp:latest"}

		_, err := env.ex.stepPullImages(t.Context(), &stepLog{})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "host docker save is not wired")
	})
}
