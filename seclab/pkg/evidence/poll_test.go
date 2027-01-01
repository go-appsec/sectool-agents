package evidence

import (
	"context"
	"errors"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/go-appsec/sectool-agents/seclab/pkg/box/boxtest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// flowScript routes the poller's exec calls for flow pulls. sizes maps
// guest files to their current size, contents to full content.
func flowScript(sizes map[string]int64, contents map[string]string) func(string) (boxtest.ScriptedExec, bool) {
	return func(cmd string) (boxtest.ScriptedExec, bool) {
		switch {
		case strings.HasPrefix(cmd, "find "):
			var b strings.Builder
			for _, path := range slices.Sorted(maps.Keys(sizes)) {
				b.WriteString(path + "\t" + strconv.FormatInt(sizes[path], 10) + "\n")
			}
			return boxtest.ScriptedExec{Stdout: b.String()}, true
		case strings.Contains(cmd, "tail -c +"):
			path, offset, err := parseTailCommand(cmd)
			if err != nil {
				return boxtest.ScriptedExec{}, false
			}
			full := contents[path]
			if offset > int64(len(full)) {
				return boxtest.ScriptedExec{Stdout: ""}, true
			}
			return boxtest.ScriptedExec{Stdout: full[offset:]}, true
		}
		return boxtest.ScriptedExec{}, false
	}
}

// parseTailCommand extracts the quoted path and the 0-based offset from
// the poller's tail command.
func parseTailCommand(cmd string) (string, int64, error) {
	_, rest, ok := strings.Cut(cmd, "tail -c +")
	if !ok {
		return "", 0, errors.New("not a tail command")
	}
	nStr, _, _ := strings.Cut(rest, " ")
	n, err := strconv.ParseInt(nStr, 10, 64)
	if err != nil {
		return "", 0, err
	}
	start := strings.IndexByte(rest, '\'')
	end := strings.LastIndexByte(rest, '\'')
	if start < 0 || end <= start {
		return "", 0, errors.New("no quoted path")
	}
	return rest[start+1 : end], n - 1, nil
}

func newTestWriter(t *testing.T) *Writer {
	t.Helper()
	w, err := NewWriter(t.TempDir())
	require.NoError(t, err)
	return w
}

func readEvidence(t *testing.T, w *Writer, rel string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(w.Root(), rel))
	require.NoError(t, err)
	return string(data)
}

func TestPollerFlowsIncremental(t *testing.T) {
	t.Parallel()

	ctx := t.Context()
	const flowPath = "/lab/flows/2024/flows.jsonl"
	sizes := map[string]int64{flowPath: 4}
	contents := map[string]string{flowPath: "a\nb\n"}

	fb := boxtest.NewFakeBox()
	fb.ScriptFunc = flowScript(sizes, contents)

	w := newTestWriter(t)
	poller := NewPoller(fb, w, "/lab/flows", nil, time.Time{})

	require.NoError(t, poller.PollOnce(ctx))
	assert.Equal(t, "a\nb\n", readEvidence(t, w, filepath.Join(FlowsDir, "2024", "flows.jsonl")))

	// Unchanged size pulls nothing new.
	require.NoError(t, poller.PollOnce(ctx))
	assert.Equal(t, "a\nb\n", readEvidence(t, w, filepath.Join(FlowsDir, "2024", "flows.jsonl")))

	// Grown file pulls only the suffix.
	contents[flowPath] = "a\nb\nc\nd\n"
	sizes[flowPath] = 8
	require.NoError(t, poller.PollOnce(ctx))
	assert.Equal(t, "a\nb\nc\nd\n", readEvidence(t, w, filepath.Join(FlowsDir, "2024", "flows.jsonl")))

	// Shrunk file restarts the host copy. The chunk carries no trailing
	// newline, so the stream redactor holds it as a partial line until
	// the flush.
	contents[flowPath] = "restart"
	sizes[flowPath] = 7
	require.NoError(t, poller.PollOnce(ctx))
	require.NoError(t, w.FlushStreams())
	assert.Equal(t, "restart", readEvidence(t, w, filepath.Join(FlowsDir, "2024", "flows.jsonl")))
}

func TestPollerContainerLogs(t *testing.T) {
	t.Parallel()

	ctx := t.Context()
	fb := boxtest.NewFakeBox()
	fb.ScriptFunc = func(cmd string) (boxtest.ScriptedExec, bool) {
		switch {
		case strings.Contains(cmd, "docker ps"):
			return boxtest.ScriptedExec{Stdout: "app\ndb\n"}, true
		case strings.Contains(cmd, "docker logs"):
			if strings.Contains(cmd, "'app'") {
				return boxtest.ScriptedExec{Stdout: "app log\n"}, true
			}
			return boxtest.ScriptedExec{Stdout: "db log\n"}, true
		}
		return boxtest.ScriptedExec{}, false
	}

	w := newTestWriter(t)
	poller := NewPoller(fb, w, "", nil, time.Time{})
	poller.Project = "myapp"

	require.NoError(t, poller.PollOnce(ctx))
	assert.Equal(t, "app log\n", readEvidence(t, w, filepath.Join(ContainerLogsDir, "app.log")))
	assert.Equal(t, "db log\n", readEvidence(t, w, filepath.Join(ContainerLogsDir, "db.log")))
}

func TestPollerFiles(t *testing.T) {
	t.Parallel()

	ctx := t.Context()
	const logPath = "/lab/sectool-mcp.log"
	fb := boxtest.NewFakeBox()
	seenStat := 0
	fb.ScriptFunc = func(cmd string) (boxtest.ScriptedExec, bool) {
		switch {
		case strings.Contains(cmd, "stat -c %s"):
			seenStat++
			if seenStat == 1 {
				return boxtest.ScriptedExec{Stdout: "5\n"}, true
			}
			return boxtest.ScriptedExec{Stdout: "11\n"}, true
		case strings.Contains(cmd, "tail -c +"):
			if strings.Contains(cmd, "tail -c +1") {
				return boxtest.ScriptedExec{Stdout: "start"}, true
			}
			return boxtest.ScriptedExec{Stdout: " continued"}, true
		}
		return boxtest.ScriptedExec{}, false
	}

	w := newTestWriter(t)
	poller := NewPoller(fb, w, "", nil, time.Time{})
	poller.TopLevelFiles = map[string]string{logPath: "sectool.log"}

	require.NoError(t, poller.PollOnce(ctx))
	require.NoError(t, poller.PollOnce(ctx))
	// Neither chunk ends with a newline, so the stream redactor holds
	// the partial line until the flush.
	require.NoError(t, w.FlushStreams())
	assert.Equal(t, "start continued", readEvidence(t, w, filepath.Join("evidence", "sectool.log")))
}

func TestPollerArtifacts(t *testing.T) {
	t.Parallel()

	ctx := t.Context()
	fb := boxtest.NewFakeBox()
	fb.ScriptFunc = func(cmd string) (boxtest.ScriptedExec, bool) {
		if strings.HasPrefix(cmd, "find '/var/log/app/'") {
			return boxtest.ScriptedExec{
				Stdout: "/var/log/app/error.log\t4\t1735000000.0\n" +
					"/var/log/app/nginx/access.log\t7\t1735000000.0\n",
			}, true
		}
		return boxtest.ScriptedExec{}, false
	}
	fb.PushedFiles["/var/log/app/error.log"] = []byte("err\n")
	fb.PushedFiles["/var/log/app/nginx/access.log"] = []byte("access\n")

	w := newTestWriter(t)
	poller := NewPoller(fb, w, "", []string{"/var/log/app/**"}, time.Time{})

	require.NoError(t, poller.PollOnce(ctx))
	assert.Equal(t, "err\n", readEvidence(t, w, filepath.Join(ArtifactsDir, "error.log")))
	assert.Equal(t, "access\n", readEvidence(t, w, filepath.Join(ArtifactsDir, "nginx", "access.log")))
}

func TestPollerArtifactOutsideRootIsSkipped(t *testing.T) {
	t.Parallel()

	ctx := t.Context()
	fb := boxtest.NewFakeBox()
	fb.ScriptFunc = func(cmd string) (boxtest.ScriptedExec, bool) {
		if strings.HasPrefix(cmd, "find ") {
			// A planted traversal path is filtered, not pulled.
			return boxtest.ScriptedExec{Stdout: "/var/log/app/../../etc/passwd\t1\t1735000000.0\n"}, true
		}
		return boxtest.ScriptedExec{}, false
	}

	w := newTestWriter(t)
	poller := NewPoller(fb, w, "", []string{"/var/log/app/**"}, time.Time{})

	require.NoError(t, poller.PollOnce(ctx))
	entries, err := os.ReadDir(filepath.Join(w.Root(), ArtifactsDir))
	require.NoError(t, err)
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		names = append(names, e.Name())
	}
	assert.Empty(t, names)
}

func TestPollerSectionFailureDoesNotStopOthers(t *testing.T) {
	t.Parallel()

	ctx := t.Context()
	fb := boxtest.NewFakeBox()
	fb.ScriptFunc = func(cmd string) (boxtest.ScriptedExec, bool) {
		switch {
		case strings.Contains(cmd, "docker ps"):
			return boxtest.ScriptedExec{Stdout: "app\n", ExitCode: 1, Stderr: "docker down"}, true
		case strings.Contains(cmd, "stat -c %s"):
			return boxtest.ScriptedExec{Stdout: "5\n"}, true
		case strings.Contains(cmd, "tail -c +"):
			return boxtest.ScriptedExec{Stdout: "start"}, true
		}
		return boxtest.ScriptedExec{}, false
	}

	w := newTestWriter(t)
	poller := NewPoller(fb, w, "/lab/flows", nil, time.Time{})
	poller.Project = "myapp"
	poller.TopLevelFiles = map[string]string{"/lab/sectool-mcp.log": "sectool.log"}

	err := poller.PollOnce(ctx)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "container logs")
	require.NoError(t, w.FlushStreams())
	assert.Equal(t, "start", readEvidence(t, w, filepath.Join("evidence", "sectool.log")))
}

func TestPollerRunFinalPull(t *testing.T) {
	t.Parallel()

	// An already-cancelled context drives Run into its final pull
	// deterministically, with no sleeps.
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	fb := boxtest.NewFakeBox()
	fb.ScriptFunc = func(cmd string) (boxtest.ScriptedExec, bool) {
		switch {
		case strings.Contains(cmd, "stat -c %s"):
			return boxtest.ScriptedExec{Stdout: "5\n"}, true
		case strings.Contains(cmd, "tail -c +"):
			return boxtest.ScriptedExec{Stdout: "start"}, true
		}
		return boxtest.ScriptedExec{}, false
	}

	w := newTestWriter(t)
	poller := NewPoller(fb, w, "/lab/flows", nil, time.Time{})
	poller.Interval = 10 * time.Millisecond
	poller.TopLevelFiles = map[string]string{"/lab/sectool-mcp.log": "sectool.log"}

	done := make(chan struct{})
	go func() {
		defer close(done)
		poller.Run(ctx)
	}()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("poller did not stop after cancel")
	}

	assert.Equal(t, "start", readEvidence(t, w, filepath.Join("evidence", "sectool.log")))
}

func TestSplitGlob(t *testing.T) {
	t.Parallel()

	cases := []struct {
		glob    string
		root    string
		pattern string
	}{
		{"/var/log/app/**", "/var/log/app/", "**"},
		{"/var/log/app/*.log", "/var/log/app/", "*.log"},
		{"/var/log/app", "/var/log/app", ""},
		{"/var/log/**/*.log", "/var/log/", "**/*.log"},
	}
	for _, tc := range cases {
		root, pattern := splitGlob(tc.glob)
		assert.Equal(t, tc.root, root, tc.glob)
		assert.Equal(t, tc.pattern, pattern, tc.glob)
	}
}

func TestArtifactFindCommand(t *testing.T) {
	t.Parallel()

	root, cmd := artifactFindCommand("/var/log/app/*.log")
	assert.Equal(t, "/var/log/app/", root)
	assert.Contains(t, cmd, `-path '/var/log/app/*.log'`, "the -path argument never doubles the slash")
	assert.Contains(t, cmd, `|| [ ! -d '/var/log/app/' ]`, "a missing root is the empty state, not a failure")
}

func TestPollOnceFailureLoggedOnce(t *testing.T) {
	t.Parallel()

	ctx := t.Context()
	fb := boxtest.NewFakeBox()
	failing := true
	fb.ScriptFunc = func(cmd string) (boxtest.ScriptedExec, bool) {
		if !strings.HasPrefix(cmd, "find ") {
			return boxtest.ScriptedExec{}, false
		}
		if failing {
			return boxtest.ScriptedExec{ExitCode: 1}, true
		}
		return boxtest.ScriptedExec{}, true
	}

	var logged int
	poller := NewPoller(fb, newTestWriter(t), "/lab/flows", nil, time.Time{})
	poller.Logf = func(string, ...any) { logged++ }

	// A standing failure is announced once, not once per poll.
	require.Error(t, poller.PollOnce(ctx))
	require.Error(t, poller.PollOnce(ctx))
	assert.Equal(t, 1, logged)

	// A clean poll re-arms it, so the same failure is reported again.
	failing = false
	require.NoError(t, poller.PollOnce(ctx))
	failing = true
	require.Error(t, poller.PollOnce(ctx))
	assert.Equal(t, 2, logged)
}

func TestPollFlowsCommandGuardsMissingDir(t *testing.T) {
	t.Parallel()

	fb := boxtest.NewFakeBox()
	var findCmd string
	fb.ScriptFunc = func(cmd string) (boxtest.ScriptedExec, bool) {
		if strings.HasPrefix(cmd, "find ") {
			findCmd = cmd
			return boxtest.ScriptedExec{}, true
		}
		return boxtest.ScriptedExec{}, false
	}
	poller := NewPoller(fb, newTestWriter(t), "/lab/flows", nil, time.Time{})

	require.NoError(t, poller.PollOnce(t.Context()))
	assert.Equal(t, "find '/lab/flows' -type f -printf '%p\\t%s\\n' 2>/dev/null || [ ! -d '/lab/flows' ]", findCmd,
		"an absent flows directory exits zero instead of failing every poll")
}
