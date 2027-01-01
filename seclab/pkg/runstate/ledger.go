package runstate

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"

	"github.com/go-analyze/bulk"
)

// LedgerName is the ledger file inside the run directory.
const LedgerName = "ledger.json"

// Entry is one attribution ledger record: an intentional configuration
// applied to the lab. Env carries the set_env
// payload so a replay after recreate can re-apply the entry. Override
// carries a compose_override service fragment the same way. After is
// the patch_file post-image path so re-applies restore the patched
// content, not the pre-image.
type Entry struct {
	ID          string            `json:"id"`
	Tier        string            `json:"tier"`
	Description string            `json:"description,omitempty"`
	Scope       string            `json:"scope,omitempty"`
	Op          string            `json:"op,omitempty"`
	Env         map[string]string `json:"env,omitempty"`
	Override    map[string]any    `json:"override,omitempty"`
	Path        string            `json:"path,omitempty"`
	Content     string            `json:"content,omitempty"`
	Backup      string            `json:"backup,omitempty"`
	After       string            `json:"after,omitempty"`
	Cmd         string            `json:"cmd,omitempty"`
	Replicas    int               `json:"replicas,omitempty"`
	Mode        string            `json:"mode,omitempty"`
	// Requester is the role:worker attribution of the op that applied
	// the entry, empty for controller-internal entries.
	Requester        string `json:"requester,omitempty"`
	AppliedIteration int    `json:"applied_iteration"`
	Active           bool   `json:"active"`
}

// Ledger is the run's attribution ledger, persisted as ledger.json. It
// is safe for concurrent use: lab tool goroutines read while the
// operator writes.
type Ledger struct {
	mu  sync.RWMutex `json:"-"`
	dir string       `json:"-"`

	Entries []Entry `json:"entries"`
}

// NewLedger returns an empty ledger bound to dir.
func NewLedger(dir string) *Ledger {
	return &Ledger{dir: dir}
}

// LoadLedger reads ledger.json from dir. A missing file is an empty
// ledger.
func LoadLedger(dir string) (*Ledger, error) {
	ledger := NewLedger(dir)
	if err := loadJSON(filepath.Join(dir, LedgerName), ledger); err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	ledger.dir = dir
	return ledger, nil
}

// Save writes ledger.json atomically with 0600 permissions.
func (l *Ledger) Save() error {
	l.mu.RLock()
	defer l.mu.RUnlock()
	return writeFileAtomic(filepath.Join(l.dir, LedgerName), l, 0o600)
}

// Append adds an entry, or refreshes an existing id in place: re-applying
// after a recreate is idempotent by id.
func (l *Ledger) Append(e Entry) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for i := range l.Entries {
		if l.Entries[i].ID == e.ID {
			l.Entries[i] = e
			return
		}
	}
	l.Entries = append(l.Entries, e)
}

// Deactivate marks the entry inactive, reporting whether it existed.
func (l *Ledger) Deactivate(id string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	for i := range l.Entries {
		if l.Entries[i].ID == id {
			l.Entries[i].Active = false
			return true
		}
	}
	return false
}

// Remove deletes the entry entirely, reporting whether it existed.
func (l *Ledger) Remove(id string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	for i := range l.Entries {
		if l.Entries[i].ID == id {
			l.Entries = slices.Delete(l.Entries, i, i+1)
			return true
		}
	}
	return false
}

// Get returns the entry with the id.
func (l *Ledger) Get(id string) (Entry, bool) {
	l.mu.RLock()
	defer l.mu.RUnlock()
	for _, e := range l.Entries {
		if e.ID == id {
			return e, true
		}
	}
	return Entry{}, false
}

// Active returns every active entry in insertion order.
func (l *Ledger) Active() []Entry {
	l.mu.RLock()
	defer l.mu.RUnlock()
	return bulk.SliceFilter(func(e Entry) bool { return e.Active }, l.Entries)
}

// All returns a snapshot of every entry in insertion order.
func (l *Ledger) All() []Entry {
	l.mu.RLock()
	defer l.mu.RUnlock()
	return slices.Clone(l.Entries)
}

// Snapshot returns a deep-enough copy of every entry for later Restore.
func (l *Ledger) Snapshot() []Entry {
	return l.All()
}

// Restore replaces the entry list with a previous Snapshot.
func (l *Ledger) Restore(entries []Entry) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.Entries = slices.Clone(entries)
}

// ActiveIDs returns the sorted ids of every active entry.
func (l *Ledger) ActiveIDs() []string {
	l.mu.RLock()
	defer l.mu.RUnlock()
	var ids []string
	for _, e := range l.Entries {
		if e.Active {
			ids = append(ids, e.ID)
		}
	}
	slices.Sort(ids)
	return ids
}

// VariantHash derives the variant hash over the sorted active ids.
func (l *Ledger) VariantHash() string {
	return VariantHash(l.ActiveIDs())
}

// variantHashPrefix domain-separates variant hashes.
const variantHashPrefix = "seclab-variant-v1"

// VariantHash hashes a sorted id list. The hash is stable across
// processes: identical inputs always produce identical output.
func VariantHash(ids []string) string {
	hash := sha256.Sum256([]byte(variantHashPrefix + "\n" + strings.Join(ids, "\n")))
	return hex.EncodeToString(hash[:])
}
