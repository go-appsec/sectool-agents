package runstate

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func entry(id string, active bool) Entry {
	return Entry{ID: id, Tier: "baseline", Active: active}
}

func TestLedgerAppendDeactivate(t *testing.T) {
	t.Parallel()

	ledger := NewLedger(t.TempDir())
	ledger.Append(entry("a", true))
	ledger.Append(entry("b", true))
	ledger.Append(entry("c", false))

	assert.Equal(t, []string{"a", "b"}, ledger.ActiveIDs())

	assert.True(t, ledger.Deactivate("a"))
	assert.False(t, ledger.Deactivate("missing"))
	assert.Equal(t, []string{"b"}, ledger.ActiveIDs())

	active := ledger.Active()
	require.Len(t, active, 1)
	assert.Equal(t, "b", active[0].ID)
}

func TestLedgerAppendUpsertsByID(t *testing.T) {
	t.Parallel()

	ledger := NewLedger(t.TempDir())
	ledger.Append(Entry{ID: "a", Tier: "baseline", Active: true})
	ledger.Append(Entry{ID: "a", Tier: "weakening", Description: "re-applied", Active: true})

	require.Len(t, ledger.Entries, 1)
	assert.Equal(t, "weakening", ledger.Entries[0].Tier)

	got, ok := ledger.Get("a")
	require.True(t, ok)
	assert.Equal(t, "re-applied", got.Description)
}

func TestLedgerSaveLoad(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	ledger := NewLedger(dir)
	ledger.Append(entry("a", true))
	require.NoError(t, ledger.Save())

	loaded, err := LoadLedger(dir)
	require.NoError(t, err)
	assert.Equal(t, ledger.Entries, loaded.Entries)
}

func TestLedgerLoadMissingIsEmpty(t *testing.T) {
	t.Parallel()

	ledger, err := LoadLedger(t.TempDir())
	require.NoError(t, err)
	assert.Empty(t, ledger.Entries)
}

func TestLedgerSavePermissions(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	ledger := NewLedger(dir)
	ledger.Append(entry("a", true))
	require.NoError(t, ledger.Save())

	info, err := os.Stat(filepath.Join(dir, LedgerName))
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o600), info.Mode().Perm())
}

func TestVariantHashStability(t *testing.T) {
	t.Parallel()

	stable := VariantHash([]string{"a", "b"})
	assert.Equal(t, stable, VariantHash([]string{"a", "b"}))
	assert.NotEqual(t, VariantHash([]string{"a", "b"}), VariantHash([]string{"b", "a"}))
	assert.NotEqual(t, VariantHash([]string{"a"}), VariantHash([]string{"a", "b"}))
	assert.NotEqual(t, VariantHash(nil), VariantHash([]string{"a"}))
}

func TestLedgerVariantHash(t *testing.T) {
	t.Parallel()

	ledger := NewLedger(t.TempDir())
	ledger.Append(entry("b", true))
	ledger.Append(entry("a", true))
	ledger.Append(entry("inactive", false))

	assert.Equal(t, VariantHash([]string{"a", "b"}), ledger.VariantHash())
}
