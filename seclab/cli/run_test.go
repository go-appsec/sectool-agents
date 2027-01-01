package cli

import (
	"bytes"
	"compress/gzip"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/go-appsec/sectool-agents/seclab/pkg/bringup"
	"github.com/go-appsec/sectool-agents/seclab/pkg/evidence"
	"github.com/go-appsec/sectool-agents/seclab/pkg/labdef"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const validLabdef = `
apiVersion: seclab/v1
name: sample
source:
  kind: images
start:
  compose: compose.yaml
health:
  - name: http-up
    from: vantage:client
    http: { url: "http://app:80/" }
vantages:
  client: { image: curlimages/curl, networks: [edge] }
networks:
  edge: {}
`

func writeTempLabdef(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "labdef.yaml")
	require.NoError(t, os.WriteFile(path, []byte(content), 0o644))
	return path
}

func TestMainRunFlagValidation(t *testing.T) {
	t.Parallel()

	t.Run("missing labdef exits two", func(t *testing.T) {
		assert.Equal(t, 2, Main([]string{"run"}))
	})

	t.Run("positional argument exits two", func(t *testing.T) {
		assert.Equal(t, 2, Main([]string{"run", "stray"}))
	})

	t.Run("unknown network mode exits two", func(t *testing.T) {
		code := Main([]string{"run", "--labdef", "nope.yaml", "--network", "airgap"})
		assert.Equal(t, 2, code)
	})

	t.Run("missing labdef file exits two", func(t *testing.T) {
		code := Main([]string{"run", "--labdef", filepath.Join(t.TempDir(), "missing.yaml")})
		assert.Equal(t, 2, code)
	})

	t.Run("invalid labdef exits two", func(t *testing.T) {
		assert.Equal(t, 2, Main([]string{"run", "--labdef", writeTempLabdef(t, "apiVersion: seclab/v1\n")}))
	})

	t.Run("valid labdef fails in substrate", func(t *testing.T) {
		path := writeTempLabdef(t, validLabdef)
		// CheckHostRefs needs the referenced compose file on disk.
		require.NoError(t, os.WriteFile(filepath.Join(filepath.Dir(path), "compose.yaml"), []byte("services: {}\n"), 0o644))
		// Proceeds past validation into Manager.Ensure, which fails fast when
		// the cache dir is blocked by a regular file. Exit 1, not a usage error.
		blocker := filepath.Join(t.TempDir(), "blocker")
		require.NoError(t, os.WriteFile(blocker, []byte("x"), 0o644))
		cache := filepath.Join(blocker, "cache")
		assert.Equal(t, 1, Main([]string{"run", "--labdef", path, "--out", t.TempDir(), "--cache-dir", cache}))
	})

	t.Run("missing host refs exit two", func(t *testing.T) {
		path := writeTempLabdef(t, validLabdef)
		assert.Equal(t, 2, Main([]string{"run", "--labdef", path}))
	})
}

func TestPrintReviewNotes(t *testing.T) {
	t.Parallel()

	def, err := labdef.Parse([]byte(validLabdef))
	require.NoError(t, err)

	var buf bytes.Buffer
	printReviewNotes(&buf, def)
	lines := bytes.Split(bytes.TrimSpace(buf.Bytes()), []byte("\n"))
	assert.Len(t, lines, 6)
	for _, line := range lines {
		assert.True(t, bytes.HasPrefix(line, []byte("note: labdef review: ")), string(line))
	}
	assert.Contains(t, buf.String(), "no intentional entries")
}

func TestPrintStepTranscript(t *testing.T) {
	t.Parallel()

	runDir := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(runDir, evidence.BringupDir), 0o755))
	transcript := "$ first line\n" + strings.Repeat("$ probe\nok\n", 8) + "$ docker compose config\nexit 125\n"
	require.NoError(t, os.WriteFile(filepath.Join(runDir, evidence.BringupDir, "pull-images.log"), []byte(transcript), 0o644))

	var buf bytes.Buffer

	printStepTranscript(&buf, runDir, &bringup.StepError{Step: "pull-images", Err: errors.New("exit 125")})
	out := buf.String()
	assert.Contains(t, out, "step transcript: "+filepath.Join(runDir, evidence.BringupDir, "pull-images.log"))
	assert.Contains(t, out, "last 10 lines:\n")
	assert.Contains(t, out, "exit 125\n")
	assert.NotContains(t, out, "first line", "only the tail is shown")

	buf.Reset()
	printStepTranscript(&buf, runDir, errors.New("save run state: disk full"))
	assert.Empty(t, buf.String(), "a failure without a step has no transcript to point at")
}

// fakeDockerDir puts a docker shim first on PATH. It records its args and,
// for save, either streams marker bytes or fails with stderr.
func fakeDockerDir(t *testing.T, failStderr string) (dir, seenPath string) {
	t.Helper()
	dir = t.TempDir()
	seenPath = filepath.Join(dir, "args")
	body := "printf 'layer-tar-bytes'\n"
	if failStderr != "" {
		body = "printf '" + failStderr + "' >&2\nexit 1\n"
	}
	script := "#!/bin/sh\nprintf '%s' \"$*\" > " + seenPath + "\n" +
		"[ \"$1\" = save ] || exit 2\n" + body
	require.NoError(t, os.WriteFile(filepath.Join(dir, "docker"), []byte(script), 0o755))
	t.Setenv("PATH", dir)
	return dir, seenPath
}

func TestDockerSaveGzip(t *testing.T) {
	t.Run("writes a gzip archive", func(t *testing.T) {
		_, seenPath := fakeDockerDir(t, "")
		dest := filepath.Join(t.TempDir(), "seed.tar.gz")
		require.NoError(t, dockerSaveGzip(t.Context(), "seclab/toolkit:latest", dest))

		raw, err := os.ReadFile(seenPath)
		require.NoError(t, err)
		assert.Equal(t, "save seclab/toolkit:latest", string(raw))

		f, err := os.Open(dest)
		require.NoError(t, err)
		t.Cleanup(func() { _ = f.Close() })
		gz, err := gzip.NewReader(f)
		require.NoError(t, err, "docker load needs a gzip stream")
		body, err := io.ReadAll(gz)
		require.NoError(t, err)
		assert.Equal(t, "layer-tar-bytes", string(body))
	})

	t.Run("docker failure surfaces", func(t *testing.T) {
		fakeDockerDir(t, "no such image: ghost:latest")
		dest := filepath.Join(t.TempDir(), "seed.tar.gz")
		err := dockerSaveGzip(t.Context(), "ghost:latest", dest)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "no such image: ghost:latest")
	})
}
