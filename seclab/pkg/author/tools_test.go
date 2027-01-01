package author

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestHandleReadFile(t *testing.T) {
	t.Parallel()

	t.Run("reads under the working directory", func(t *testing.T) {
		ts := newTestSession(t)
		ts.writeFile(t, "docs/readme.md", "hello author")
		res := ts.call("read_file", `{"path":"docs/readme.md"}`)
		assert.False(t, res.IsError)
		assert.Equal(t, "hello author", res.Text)
	})

	t.Run("traversal rejected", func(t *testing.T) {
		ts := newTestSession(t)
		res := ts.call("read_file", `{"path":"../secrets.txt"}`)
		assert.True(t, res.IsError)
		assert.Contains(t, res.Text, "escapes the working directory")
	})

	t.Run("symlink escape rejected", func(t *testing.T) {
		ts := newTestSession(t)
		outside := filepath.Join(t.TempDir(), "secret.txt")
		require.NoError(t, os.WriteFile(outside, []byte("x"), 0o644))
		link := filepath.Join(ts.s.root, "link.txt")
		require.NoError(t, os.Symlink(outside, link))
		res := ts.call("read_file", `{"path":"link.txt"}`)
		assert.True(t, res.IsError)
		assert.Contains(t, res.Text, "escapes the working directory")
	})

	t.Run("over the size cap rejected", func(t *testing.T) {
		ts := newTestSession(t)
		big := strings.Repeat("a", ReadFileCap+1)
		ts.writeFile(t, "big.txt", big)
		res := ts.call("read_file", `{"path":"big.txt"}`)
		assert.True(t, res.IsError)
		assert.Contains(t, res.Text, "over the")
	})

	t.Run("missing file rejected", func(t *testing.T) {
		ts := newTestSession(t)
		res := ts.call("read_file", `{"path":"nope.txt"}`)
		assert.True(t, res.IsError)
	})

	t.Run("directory rejected", func(t *testing.T) {
		ts := newTestSession(t)
		ts.writeFile(t, "sub/keep.txt", "x")
		res := ts.call("read_file", `{"path":"sub"}`)
		assert.True(t, res.IsError)
		assert.Contains(t, res.Text, "not a regular file")
	})
}

func TestHandleRunCommand(t *testing.T) {
	t.Parallel()

	t.Run("deny returns is_error", func(t *testing.T) {
		ts := newTestSession(t) // non-interactive: the default denies
		res := ts.call("run_command", `{"cmd":"echo hi"}`)
		assert.True(t, res.IsError)
		assert.Contains(t, res.Text, "denied")
		assert.Empty(t, ts.s.takeStaged())
	})

	t.Run("approval off stages output", func(t *testing.T) {
		ts := newTestSessionWithConfig(t, Config{TrustCommands: true})
		ts.s.approver.SetEnabled(false)
		res := ts.call("run_command", `{"cmd":"echo author-marker"}`)
		assert.False(t, res.IsError)
		staged := ts.s.takeStaged()
		require.Len(t, staged, 1)
		assert.Contains(t, staged[0], "! echo author-marker output")
		assert.Contains(t, staged[0], "author-marker")
	})

	t.Run("empty cmd rejected", func(t *testing.T) {
		ts := newTestSessionWithConfig(t, Config{TrustCommands: true})
		ts.s.approver.SetEnabled(false)
		res := ts.call("run_command", `{"cmd":"  "}`)
		assert.True(t, res.IsError)
		assert.Contains(t, res.Text, "needs cmd")
	})
}

func TestRunHostCommand(t *testing.T) {
	t.Parallel()

	t.Run("captures stdout and status", func(t *testing.T) {
		out := runHostCommand(t.Context(), t.TempDir(), "echo marker", BangTimeout, "")
		assert.Contains(t, out, "! echo marker output (exit 0 in ")
		assert.Contains(t, out, "marker")
	})

	t.Run("captures stderr and failure", func(t *testing.T) {
		out := runHostCommand(t.Context(), t.TempDir(), "echo oops >&2; exit 3", BangTimeout, "")
		assert.Contains(t, out, "oops")
		assert.Contains(t, out, "failed")
	})

	t.Run("caps at the cap", func(t *testing.T) {
		dir := t.TempDir()
		big := strings.Repeat("x", CommandOutputCap+100)
		path := filepath.Join(dir, "big.txt")
		require.NoError(t, os.WriteFile(path, []byte(big), 0o644))
		out := runHostCommand(t.Context(), dir, "cat big.txt", BangTimeout, "")
		assert.Contains(t, out, "more bytes omitted")
		assert.Less(t, len(out), CommandOutputCap+200)
	})
}

func TestHandleWriteLabdef(t *testing.T) {
	t.Parallel()

	t.Run("success writes the file", func(t *testing.T) {
		ts := newTestSession(t)
		res := ts.writeDraft(t, minimalLabdef)
		assert.False(t, res.IsError)
		assert.Contains(t, res.Text, "labdef written to")
		data, err := os.ReadFile(ts.s.cfg.OutPath)
		require.NoError(t, err)
		assert.Equal(t, minimalLabdef, string(data))
	})

	t.Run("validation error round trip", func(t *testing.T) {
		ts := newTestSession(t)
		res := ts.call("write_labdef", `{"yaml":"apiVersion: seclab/v1\nname: BROKEN NAME\n"}`)
		assert.True(t, res.IsError)
		assert.Contains(t, res.Text, "write_labdef rejected")
		_, err := os.Stat(ts.s.cfg.OutPath)
		assert.True(t, os.IsNotExist(err))
	})

	t.Run("gap list reflects review notes", func(t *testing.T) {
		ts := newTestSession(t)
		res := ts.writeDraft(t, minimalLabdef)
		assert.Contains(t, res.Text, "(accounts)")
		assert.Contains(t, res.Text, "(intentional)")

		res = ts.writeDraft(t, completeLabdef)
		assert.Contains(t, res.Text, "no open gaps")
	})

	t.Run("gap list names validator errors", func(t *testing.T) {
		ts := newTestSession(t)
		ts.writeDraft(t, minimalLabdef)
		res := ts.call("write_labdef", `{"yaml":"apiVersion: seclab/v1\nname: x\n"}`)
		assert.True(t, res.IsError)
		assert.Contains(t, res.Text, "validator")
	})

	t.Run("lists assumptions", func(t *testing.T) {
		ts := newTestSession(t)
		withAssumption := minimalLabdef + "# assumed: the health URL from the compose file\n"
		res := ts.writeDraft(t, withAssumption)
		assert.Contains(t, res.Text, "assumptions:")
		assert.Contains(t, res.Text, "the health URL from the compose file")
	})

	t.Run("stage a unlocks after a failed attempt", func(t *testing.T) {
		ts := newTestSession(t)
		res := ts.call("write_labdef", `{"yaml":"apiVersion: seclab/v1\nname: x\n"}`)
		require.True(t, res.IsError)
		// the attempt counts even when rejected, so the ask now joins on validator
		res = ts.call("ask_user", `{"items":[{"topic":"validator","question":"which field?"}]}`)
		assert.True(t, res.IsError) // unattended session refuses, but not with the draft refusal
		assert.Contains(t, res.Text, "no terminal")
	})

	t.Run("empty yaml rejected", func(t *testing.T) {
		ts := newTestSession(t)
		res := ts.call("write_labdef", `{"yaml":"  "}`)
		assert.True(t, res.IsError)
		assert.Contains(t, res.Text, "needs yaml")
	})
}

func TestHandleWriteFile(t *testing.T) {
	t.Parallel()

	t.Run("happy path", func(t *testing.T) {
		ts := newTestSession(t)
		res := ts.call("write_file", `{"path":"compose.yaml","content":"services: {}\n"}`)
		assert.False(t, res.IsError)
		assert.Equal(t, "wrote .seclab/compose.yaml (13 bytes)", res.Text)
		full := filepath.Join(ts.s.root, ".seclab", "compose.yaml")
		data, err := os.ReadFile(full)
		require.NoError(t, err)
		assert.Equal(t, "services: {}\n", string(data))
		info, err := os.Stat(full)
		require.NoError(t, err)
		assert.Equal(t, os.FileMode(0o644), info.Mode().Perm())
	})

	t.Run("parent dirs created", func(t *testing.T) {
		ts := newTestSession(t)
		res := ts.call("write_file", `{"path":"scripts/setup.sh","content":"echo hi\n"}`)
		assert.False(t, res.IsError)
		data, err := os.ReadFile(filepath.Join(ts.s.root, ".seclab", "scripts", "setup.sh"))
		require.NoError(t, err)
		assert.Equal(t, "echo hi\n", string(data))
	})

	t.Run("rejects absolute path", func(t *testing.T) {
		ts := newTestSession(t)
		res := ts.call("write_file", `{"path":"/etc/passwd","content":"x"}`)
		assert.True(t, res.IsError)
	})

	t.Run("rejects dot dot segment", func(t *testing.T) {
		ts := newTestSession(t)
		res := ts.call("write_file", `{"path":"../seclab.yaml","content":"x"}`)
		assert.True(t, res.IsError)
	})

	for _, owned := range []string{"examples/x", "smoke/run-1", ".gitignore", "seclab.draft.yaml"} {
		t.Run("rejects "+owned, func(t *testing.T) {
			ts := newTestSession(t)
			res := ts.call("write_file", `{"path":`+quoteYAML(owned)+`,"content":"x"}`)
			assert.True(t, res.IsError)
		})
	}

	t.Run("rejects over cap content", func(t *testing.T) {
		ts := newTestSession(t)
		big := strings.Repeat("a", WriteFileCap+1)
		res := ts.call("write_file", `{"path":"big.txt","content":`+quoteYAML(big)+`}`)
		assert.True(t, res.IsError)
		assert.Contains(t, res.Text, "over the")
	})

	t.Run("rejects the labdef target", func(t *testing.T) {
		ts := newTestSession(t)
		res := ts.call("write_file", `{"path":"seclab.yaml","content":"x"}`)
		assert.True(t, res.IsError)
		assert.Contains(t, res.Text, "written by write_labdef")
	})

	t.Run("overwrite succeeds", func(t *testing.T) {
		ts := newTestSession(t)
		ts.call("write_file", `{"path":"notes.md","content":"one"}`)
		res := ts.call("write_file", `{"path":"notes.md","content":"two"}`)
		assert.False(t, res.IsError)
		data, err := os.ReadFile(filepath.Join(ts.s.root, ".seclab", "notes.md"))
		require.NoError(t, err)
		assert.Equal(t, "two", string(data))
	})

	t.Run("symlink escape rejected", func(t *testing.T) {
		ts := newTestSession(t)
		outside := t.TempDir()
		require.NoError(t, os.Symlink(outside, filepath.Join(ts.s.root, ".seclab", "escape")))
		res := ts.call("write_file", `{"path":"escape/x.txt","content":"x"}`)
		assert.True(t, res.IsError)
		assert.Contains(t, res.Text, "escapes the working directory")
	})
}

func TestRunHostCommandScrubsSecrets(t *testing.T) {
	// t.Setenv cannot run in parallel tests
	t.Setenv("TEST_API_KEY", "super-secret-value")
	t.Setenv("MY_TOKEN", "tok-123")
	t.Setenv("SECRET_PLACE", "hidden")
	t.Setenv("OPENAI_API_KEY", "sk-openai")

	out := runHostCommand(t.Context(), t.TempDir(), "env", 10*time.Second, "")
	assert.NotContains(t, out, "super-secret-value")
	assert.NotContains(t, out, "tok-123")
	assert.NotContains(t, out, "hidden")
	assert.NotContains(t, out, "sk-openai")
	assert.Contains(t, out, "PATH=", "ordinary env still passes through")
}
func TestScrubEnv(t *testing.T) {
	t.Parallel()

	// case-insensitive substring on the name, so NOT_A_SECRET is
	// scrubbed too, over-broad is safe (fails closed)
	scrubbed := scrubEnv([]string{
		"PATH=/usr/bin",
		"HOME=/home/u",
		"OPENAI_API_KEY=sk",
		"MY_TOKEN=x",
		"client_secret=y",
		"AWS_SECRET_ACCESS_KEY=z",
		"lower_api_key=w",
		"NOT_A_SECRET=1",
	})
	assert.Equal(t, []string{"PATH=/usr/bin", "HOME=/home/u"}, scrubbed)
}

func TestRunHostCommandTimeoutReapsChildren(t *testing.T) {
	t.Parallel()

	start := time.Now()
	out := runHostCommand(t.Context(), t.TempDir(), "sleep 30 & echo started; wait", 300*time.Millisecond, "")
	assert.Less(t, time.Since(start), 10*time.Second, "the timeout must reap the child holding the pipes")
	assert.Contains(t, out, "timed out after 300ms")
}

func TestDisplayCommand(t *testing.T) {
	t.Parallel()

	assert.Equal(t, "ls -la", displayCommand("ls -la"))
	assert.Equal(t, "curl 'http://x/a?b=1'", displayCommand("curl 'http://x/a?b=1'"))

	for _, cmd := range []string{
		"echo a\nrm -rf /",
		"echo a\tr",
		"echo\x00x",
		"echo \u2028\u2029x",
		"echo \u202ex",
		"echo \u2066x\u2069",
	} {
		quoted := displayCommand(cmd)
		assert.NotEqual(t, cmd, quoted, "control characters force quoting")
		assert.NotContains(t, quoted, "\n")
	}
}

func TestRunHostCommandCapsOutput(t *testing.T) {
	t.Parallel()

	out := runHostCommand(t.Context(), t.TempDir(), "yes", time.Second, "")
	assert.Contains(t, out, "more bytes omitted")
	assert.Contains(t, out, "timed out after 1s")
	assert.Less(t, len(out), CommandOutputCap+200)
}

func TestRunHostCommandMergedStreamRace(t *testing.T) {
	t.Parallel()

	// stdout and stderr copy into one cappedWriter concurrently; under
	// -race a shared unsynchronized buffer would report the race.
	out := runHostCommand(t.Context(), t.TempDir(),
		"for i in $(seq 1 200); do echo out$i; echo err$i 1>&2; done", RunCommandTimeout, "")
	assert.Contains(t, out, "out1\n")
	assert.Contains(t, out, "err200")
}

func TestRunHostCommandTmpdir(t *testing.T) {
	t.Parallel()

	tmp := filepath.Join(t.TempDir(), "scratch-tmp")
	out := runHostCommand(t.Context(), t.TempDir(), "env", 10*time.Second, tmp)
	assert.Contains(t, out, "TMPDIR="+tmp)
	assert.DirExists(t, tmp)
}
