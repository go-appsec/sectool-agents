package findings

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestHarnessContextRoundTrip(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	w, err := NewFindingWriter(dir)
	require.NoError(t, err)

	filed := FindingFiled{
		Title:             "IDOR on order history",
		Severity:          "high",
		Endpoint:          "GET /orders/{id}",
		Description:       "desc",
		ReproductionSteps: "steps",
		Evidence:          "evidence",
		Impact:            "impact",
		VerificationNotes: "verified from vantage",
		Harness: HarnessContext{
			Variant:     "abc123",
			Vantage:     "client",
			NetworkMode: "isolate",
			LedgerIDs:   []string{"debug-flag", "weak-auth"},
			CleanRepro:  "reproduced on baseline",
		},
	}
	path, err := w.Write(filed)
	require.NoError(t, err)
	assert.Contains(t, path, "finding-01-idor-on-order-history.md")

	raw, err := os.ReadFile(path)
	require.NoError(t, err)
	body := string(raw)
	assert.Contains(t, body, "## Harness Context")
	assert.Contains(t, body, "- **Variant**: abc123")
	assert.Contains(t, body, "- **Active Ledger Entries**: debug-flag, weak-auth")

	// The writer reloads its index from disk, so a second writer must parse the
	// harness section back and still dedup against the finding.
	w2, err := NewFindingWriter(dir)
	require.NoError(t, err)
	assert.True(t, w2.IsDuplicate(filed))
	loaded, lpath, ok := w2.LookupBySequence(1)
	require.True(t, ok)
	assert.Equal(t, path, lpath)
	assert.Equal(t, "abc123", loaded.Harness.Variant)
	assert.Equal(t, "client", loaded.Harness.Vantage)
	assert.Equal(t, "isolate", loaded.Harness.NetworkMode)
	assert.Equal(t, []string{"debug-flag", "weak-auth"}, loaded.Harness.LedgerIDs)
	assert.Equal(t, "reproduced on baseline", loaded.Harness.CleanRepro)
}

func TestHarnessContextOmittedWhenEmpty(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	w, err := NewFindingWriter(dir)
	require.NoError(t, err)

	path, err := w.Write(FindingFiled{Title: "plain", Severity: "low"})
	require.NoError(t, err)
	raw, err := os.ReadFile(path)
	require.NoError(t, err)
	assert.NotContains(t, string(raw), "Harness Context")
	// Section list still ends with Verification.
	assert.True(t, strings.HasSuffix(strings.TrimRight(string(raw), "\n"), "Verification\n\n(none)"))
}

func TestRenderExecRecords(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	w, err := NewFindingWriter(dir)
	require.NoError(t, err)

	path, err := w.Write(FindingFiled{
		Title: "x", Severity: "high", VerificationNotes: "repro'd",
		ExecRecords: []ExecRecord{
			{Scope: "service:app", Command: "sed -i s/a/b/ config.py", Exit: 0, Path: "evidence/exec/exec-verifier-0001.log"},
			{Command: "false", Exit: 1},
		},
	})
	require.NoError(t, err)
	raw, err := os.ReadFile(path)
	require.NoError(t, err)
	body := string(raw)
	assert.Contains(t, body, "### Verifier exec records")
	assert.Contains(t, body, "- sed -i s/a/b/ config.py (service:app, exit 0, evidence/exec/exec-verifier-0001.log)")
	assert.Contains(t, body, "- false (no scope, exit 1, not recorded)")
	// The list rides inside Verification, which stays the last section.
	assert.Greater(t, strings.Index(body, "## Verification"), strings.Index(body, "## Impact"))
	assert.Greater(t, strings.Index(body, "### Verifier exec records"), strings.Index(body, "## Verification"))
	assert.NotContains(t, body[strings.Index(body, "### Verifier exec records"):], "\n## ")
}

func TestWriteHardening(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	w, err := NewFindingWriter(dir)
	require.NoError(t, err)

	filed := FindingFiled{
		Title:             "Debug flag exposes stack traces",
		Severity:          "informational",
		Endpoint:          "GET /error",
		HardeningReason:   "APP_DEBUG=true is an intentional weakening",
		Harness:           HarnessContext{Variant: "v1", Vantage: "client"},
		VerificationNotes: "only reproduces under the weakening tier",
	}
	path, _, err := w.WriteHardening(filed)
	require.NoError(t, err)
	assert.Equal(t, "hardening-01-debug-flag-exposes-stack-traces.md", filepath.Base(path))

	raw, err := os.ReadFile(path)
	require.NoError(t, err)
	assert.Contains(t, string(raw), "**Hardening note**")
	assert.Contains(t, string(raw), "## Verification")

	// Sequences advance independently of findings.
	filed.Title = "second"
	path2, _, err := w.WriteHardening(filed)
	require.NoError(t, err)
	assert.Equal(t, "hardening-02-second.md", filepath.Base(path2))

	// A hardening note does not dedup against findings and vice versa:
	// the hardening notes never enter the finding digest.
	assert.Empty(t, w.Digests())
	_, ok := w.hardeningPath("Debug flag exposes stack traces", "GET /error")
	assert.True(t, ok)
	_, ok = w.hardeningPath("second", "GET /error")
	assert.True(t, ok)
}

func TestCandidateMetaStamping(t *testing.T) {
	t.Parallel()

	pool := NewCandidatePool()
	id := pool.Add(AddInput{
		WorkerID: 2,
		Title:    "idor",
		Meta: CandidateMeta{
			Variant:      "abc",
			Vantage:      "client",
			LedgerActive: []string{"debug-flag"},
		},
	})

	c := pool.ByID(id)
	require.NotNil(t, c)
	assert.Equal(t, "abc", c.Meta.Variant)
	assert.Equal(t, "client", c.Meta.Vantage)
	assert.Equal(t, []string{"debug-flag"}, c.Meta.LedgerActive)
}

func TestFindingSeqFromPathPrefixes(t *testing.T) {
	t.Parallel()

	assert.Equal(t, 3, findingSeqFromPath("findings/finding-03-x.md"))
	assert.Equal(t, 7, findingSeqFromPath("findings/hardening-07-x.md"))
	assert.Equal(t, 0, findingSeqFromPath("findings/unvalidated-07-x.md"))
	assert.Equal(t, 0, findingSeqFromPath("findings/other.md"))
}

func TestWriterHardeningCountSeededFromDisk(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	w, err := NewFindingWriter(dir)
	require.NoError(t, err)
	_, _, err = w.WriteHardening(FindingFiled{Title: "one"})
	require.NoError(t, err)
	_, _, err = w.WriteHardening(FindingFiled{Title: "two"})
	require.NoError(t, err)
	_, err = w.Write(FindingFiled{Title: "finding"})
	require.NoError(t, err)

	w2, err := NewFindingWriter(dir)
	require.NoError(t, err)
	assert.Equal(t, 2, w2.HardeningCount)
	assert.Equal(t, 1, w2.Count)
}

func TestHardeningIndexSeparateFromFindings(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	w, err := NewFindingWriter(dir)
	require.NoError(t, err)

	note := FindingFiled{Title: "Harden login", Endpoint: "POST /login"}
	path, wrote, err := w.WriteHardening(note)
	require.NoError(t, err)
	assert.True(t, wrote)
	assert.Contains(t, path, "hardening-")

	// hardening notes never enter the finding index, so a note never
	// dedups a real finding with the same title and endpoint
	assert.False(t, w.IsDuplicate(note))
	assert.True(t, w.IsHardeningDuplicate(note.Title, note.Endpoint))
	assert.False(t, w.IsHardeningDuplicate("Other", "GET /x"))

	// A second identical hardening note is a duplicate and is not
	// rewritten with a new sequence.
	path2, wrote, err := w.WriteHardening(note)
	require.NoError(t, err)
	assert.False(t, wrote, "the existing note is returned, not a new write")
	assert.Equal(t, path, path2)

	// A fresh writer indexes hardening notes from disk the same way.
	w2, err := NewFindingWriter(dir)
	require.NoError(t, err)
	assert.True(t, w2.IsHardeningDuplicate(note.Title, note.Endpoint))
	assert.False(t, w2.IsDuplicate(note))
	assert.Equal(t, 1, w2.HardeningCount, "count is the max sequence, not the file count")
}

func TestRunCountExcludesHardening(t *testing.T) {
	t.Parallel()

	w, err := NewFindingWriter(t.TempDir())
	require.NoError(t, err)
	_, err = w.Write(FindingFiled{Title: "one"})
	require.NoError(t, err)
	_, _, err = w.WriteHardening(FindingFiled{Title: "note", HardeningReason: "weakened"})
	require.NoError(t, err)
	_, err = w.Write(FindingFiled{Title: "two"})
	require.NoError(t, err)

	assert.Equal(t, 2, w.RunCount())
	assert.Equal(t, 1, w.HardeningRunCount())
}

func TestWriteRejectsHardeningReason(t *testing.T) {
	t.Parallel()

	w, err := NewFindingWriter(t.TempDir())
	require.NoError(t, err)
	_, err = w.Write(FindingFiled{Title: "x", HardeningReason: "weakened"})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "WriteHardening")

	// The replace path refuses too.
	path, err := w.Write(FindingFiled{Title: "clean"})
	require.NoError(t, err)
	_, err = w.Replace(path, FindingFiled{Title: "x", HardeningReason: "weakened"})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "WriteHardening")
}

func TestHardeningWriteReturnsWrote(t *testing.T) {
	t.Parallel()

	w, err := NewFindingWriter(t.TempDir())
	require.NoError(t, err)
	note := FindingFiled{Title: "harden me", Endpoint: "GET /a", HardeningReason: "weakened"}
	path, wrote, err := w.WriteHardening(note)
	require.NoError(t, err)
	assert.True(t, wrote)

	again, wrote, err := w.WriteHardening(note)
	require.NoError(t, err)
	assert.False(t, wrote)
	assert.Equal(t, path, again)
}

func TestFindingFlowIDsRoundTrip(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	w, err := NewFindingWriter(dir)
	require.NoError(t, err)
	filed := FindingFiled{
		Title: "with flows", Severity: "high", Endpoint: "GET /a",
		FlowIDs: []string{"flow-1", "flow-2"},
	}
	path, err := w.Write(filed)
	require.NoError(t, err)

	raw, err := os.ReadFile(path)
	require.NoError(t, err)
	assert.Contains(t, string(raw), "## Flow IDs\n\n- flow-1\n- flow-2")

	w2, err := NewFindingWriter(dir)
	require.NoError(t, err)
	loaded, _, ok := w2.LookupBySequence(1)
	require.True(t, ok)
	assert.Equal(t, []string{"flow-1", "flow-2"}, loaded.FlowIDs)
}
