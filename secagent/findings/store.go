package findings

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/go-appsec/sectool-agents/secagent/util"
)

var (
	findingIndexRe     = regexp.MustCompile(`^finding-(\d+)-.*\.md$`)
	hardeningIndexRe   = regexp.MustCompile(`^hardening-(\d+)-.*\.md$`)
	unvalidatedIndexRe = regexp.MustCompile(`^unvalidated-(\d+)-.*\.md$`)
)

// FindingWriter persists verified findings.
type FindingWriter struct {
	mu sync.Mutex
	// mergeMu serializes the snapshot and write-back of read-modify-write
	// composites on existing findings (Replace / MergeExisting) so concurrent
	// merges cannot clobber each other. Always acquired before mu.
	mergeMu     sync.Mutex
	findingsDir string
	// Count is the highest finding-NN-*.md sequence on disk.
	Count int
	// HardeningCount is the highest hardening-NN-*.md sequence on disk.
	HardeningCount int
	// UnvalidatedCount is the highest unvalidated-NN-*.md sequence on disk.
	UnvalidatedCount int
	// runCount counts findings filed in this process only, while paths tracks the
	// files written this run. hardeningRunCount mirrors it for hardening
	// notes so a note can never satisfy a findings-count gate.
	runCount          int
	hardeningRunCount int
	paths             []string
	index             []findingIndexEntry
	// hardeningIndex mirrors index for hardening notes only, so a
	// hardening note can never dedup against a real finding and the
	// behavior is identical before and after a restart.
	hardeningIndex []findingIndexEntry
}

// nameKind selects the file prefix a write sequences under.
type nameKind int

const (
	kindFinding nameKind = iota
	kindHardening
)

func (k nameKind) filename(seq int, title string) string {
	prefix := "finding"
	if k == kindHardening {
		prefix = "hardening"
	}
	return fmt.Sprintf("%s-%02d-%s.md", prefix, seq, titleSlug(title))
}

// findingIndexEntry records one written finding. titleSlug and endpoint are
// cached for fast dedup matching.
type findingIndexEntry struct {
	filed     FindingFiled
	titleSlug string
	endpoint  string
	path      string
	// rev increments on every rewrite, letting MergeExisting detect a
	// concurrent edit while its merge call was in flight.
	rev int
}

// RunCount returns the number of findings filed in this process only.
// Hardening notes never count.
func (w *FindingWriter) RunCount() int {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.runCount
}

// HardeningRunCount returns the number of hardening notes written in this
// process only.
func (w *FindingWriter) HardeningRunCount() int {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.hardeningRunCount
}

// RunPaths returns the paths of all files written this run. The returned
// slice is a copy and safe to range without holding the lock.
func (w *FindingWriter) RunPaths() []string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return slices.Clone(w.paths)
}

// SimilarFinding is a previously written finding whose title is similar
// enough to a new filing to warrant LLM dedup review.
type SimilarFinding struct {
	Filed FindingFiled
	Path  string
}

// NewFindingWriter returns a FindingWriter for findingsDir. Counters are
// seeded from existing files in the directory. A missing directory seeds at
// zero. Returns an error when existing files cannot be read, since writing on
// top of an unknown sequence could truncate findings.
func NewFindingWriter(findingsDir string) (*FindingWriter, error) {
	index, count, err := loadExistingFindingIndex(findingsDir, findingIndexRe)
	if err != nil {
		return nil, err
	}
	hardening, hardeningCount, err := loadExistingFindingIndex(findingsDir, hardeningIndexRe)
	if err != nil {
		return nil, err
	}
	unvalidated, err := loadExistingUnvalidatedMax(findingsDir)
	if err != nil {
		return nil, err
	}
	return &FindingWriter{
		findingsDir:      findingsDir,
		Count:            count,
		HardeningCount:   hardeningCount,
		UnvalidatedCount: unvalidated,
		index:            index,
		hardeningIndex:   hardening,
	}, nil
}

// loadExistingUnvalidatedMax returns the highest unvalidated-NN-*.md sequence
// in findingsDir, or 0 when the directory is missing.
func loadExistingUnvalidatedMax(findingsDir string) (int, error) {
	entries, err := os.ReadDir(findingsDir)
	if err != nil {
		if os.IsNotExist(err) {
			return 0, nil
		}
		return 0, fmt.Errorf("scan findings dir: %w", err)
	}
	var maxValue int
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		m := unvalidatedIndexRe.FindStringSubmatch(e.Name())
		if m == nil {
			continue
		}
		n, err := strconv.Atoi(m[1])
		if err != nil {
			continue
		}
		maxValue = max(maxValue, n)
	}
	return maxValue, nil
}

// loadExistingFindingIndex parses every file matching re into index order.
func loadExistingFindingIndex(findingsDir string, re *regexp.Regexp) ([]findingIndexEntry, int, error) {
	entries, err := os.ReadDir(findingsDir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, 0, nil
		}
		return nil, 0, fmt.Errorf("scan findings dir: %w", err)
	}
	type diskFinding struct {
		seq   int
		entry findingIndexEntry
	}

	var maxValue int
	var loaded []diskFinding
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		m := re.FindStringSubmatch(e.Name())
		if m == nil {
			continue
		}
		n, err := strconv.Atoi(m[1])
		if err != nil {
			continue
		}
		maxValue = max(maxValue, n)
		path := filepath.Join(findingsDir, e.Name())
		raw, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		filed, ok := parseFindingMarkdown(string(raw))
		if !ok {
			continue
		}
		loaded = append(loaded, diskFinding{
			seq:   n,
			entry: indexEntry(filed, path),
		})
	}
	slices.SortFunc(loaded, func(a, b diskFinding) int { return a.seq - b.seq })

	index := make([]findingIndexEntry, 0, len(loaded))
	for _, item := range loaded {
		index = append(index, item.entry)
	}
	return index, maxValue, nil
}

// exactIndex returns the position of the entry with the same title slug and
// canonical endpoint, or -1.
func exactIndex(index []findingIndexEntry, titleSlug, canonEP string) int {
	return slices.IndexFunc(index, func(e findingIndexEntry) bool {
		return titleSlug == e.titleSlug && canonEP == e.endpoint
	})
}

// IsDuplicate reports whether filed matches a written finding on exact
// title-slug AND canonical-endpoint equality. Hardening notes never
// dedup against findings: their index is separate.
func (w *FindingWriter) IsDuplicate(filed FindingFiled) bool {
	w.mu.Lock()
	defer w.mu.Unlock()

	titleSlug := util.Slugify(filed.Title)
	if titleSlug == "" {
		return false
	}
	return exactIndex(w.index, titleSlug, CanonicalEndpoint(filed.Endpoint)) >= 0
}

// IsHardeningDuplicate reports whether a hardening note with the same
// title-slug and canonical endpoint was already written.
func (w *FindingWriter) IsHardeningDuplicate(title, endpoint string) bool {
	_, ok := w.hardeningPath(title, endpoint)
	return ok
}

// MatchesFiled returns the title and path of a written finding whose
// title slug and canonical endpoint both match, or ok false.
func (w *FindingWriter) MatchesFiled(title, endpoint string) (matchedTitle, path string, ok bool) {
	w.mu.Lock()
	defer w.mu.Unlock()

	titleSlug := util.Slugify(title)
	if titleSlug == "" {
		return "", "", false
	}
	idx := exactIndex(w.index, titleSlug, CanonicalEndpoint(endpoint))
	if idx < 0 {
		return "", "", false
	}
	return w.index[idx].filed.Title, w.index[idx].path, true
}

// FindSimilarEntries returns written findings whose title-slug matches or
// whose title is similar to filed.
func (w *FindingWriter) FindSimilarEntries(filed FindingFiled) []SimilarFinding {
	w.mu.Lock()
	defer w.mu.Unlock()

	titleSlug := util.Slugify(filed.Title)
	var out []SimilarFinding
	for _, e := range w.index {
		if titleSlug != "" && titleSlug == e.titleSlug {
			out = append(out, SimilarFinding{Filed: e.filed, Path: e.path})
			continue
		}
		if TitlesSimilar(filed.Title, e.filed.Title) {
			out = append(out, SimilarFinding{Filed: e.filed, Path: e.path})
		}
	}
	return out
}

// Write persists the finding to disk atomically and updates the index. The
// target sequence is bumped past any existing file so a write can never
// truncate one.
func (w *FindingWriter) Write(filed FindingFiled) (string, error) {
	if filed.HardeningReason != "" {
		return "", errors.New("hardening notes must go through WriteHardening")
	}
	return w.writeSequenced(filed, kindFinding)
}

// WriteHardening persists a weakening-only repro as a hardening note
// (hardening-NN-slug.md) so it never counts as a vulnerability finding.
// A note with the same title-slug and canonical endpoint returns the
// existing file with wrote false instead of writing hardening-NN+1.
func (w *FindingWriter) WriteHardening(filed FindingFiled) (path string, wrote bool, err error) {
	if path, ok := w.hardeningPath(filed.Title, filed.Endpoint); ok {
		return path, false, nil
	}
	path, err = w.writeSequenced(filed, kindHardening)
	return path, err == nil, err
}

// hardeningPath returns the written hardening note matching title and
// endpoint exactly, if any.
func (w *FindingWriter) hardeningPath(title, endpoint string) (string, bool) {
	w.mu.Lock()
	defer w.mu.Unlock()

	titleSlug := util.Slugify(title)
	if titleSlug == "" {
		return "", false
	}
	idx := exactIndex(w.hardeningIndex, titleSlug, CanonicalEndpoint(endpoint))
	if idx < 0 {
		return "", false
	}
	return w.hardeningIndex[idx].path, true
}

func (w *FindingWriter) writeSequenced(filed FindingFiled, kind nameKind) (string, error) {
	w.mu.Lock()
	defer w.mu.Unlock()

	if err := os.MkdirAll(w.findingsDir, 0o755); err != nil {
		return "", err
	}
	next := w.nextCount(kind) + 1
	path := filepath.Join(w.findingsDir, kind.filename(next, filed.Title))
	for pathExists(path) {
		next++
		path = filepath.Join(w.findingsDir, kind.filename(next, filed.Title))
	}
	if err := util.WriteFileAtomic(path, []byte(renderFinding(filed)), 0o644); err != nil {
		return "", err
	}
	w.bumpCount(kind, next)
	if kind == kindHardening {
		w.hardeningRunCount++
	} else {
		w.runCount++
	}
	w.paths = append(w.paths, path)
	entry := indexEntry(filed, path)
	if kind == kindHardening {
		w.hardeningIndex = append(w.hardeningIndex, entry)
		return path, nil
	}
	w.index = append(w.index, entry)
	return path, nil
}

// nextCount returns the per-prefix counter a write sequences from.
func (w *FindingWriter) nextCount(kind nameKind) int {
	if kind == kindHardening {
		return w.HardeningCount
	}
	return w.Count
}

// bumpCount advances the per-prefix counter after a successful write.
func (w *FindingWriter) bumpCount(kind nameKind, n int) {
	if kind == kindHardening {
		w.HardeningCount = n
		return
	}
	w.Count = n
}

// Replace rewrites the finding at oldPath with filed, preserving the
// sequence number and renaming if the slug differs. Returns the new path.
func (w *FindingWriter) Replace(oldPath string, filed FindingFiled) (string, error) {
	w.mergeMu.Lock()
	defer w.mergeMu.Unlock()
	return w.replaceLocked(oldPath, filed)
}

// MergeExisting atomically merges into the finding at oldPath, preserving
// the sequence number. It re-reads the latest content and applies mergeFn,
// which may issue a slow LLM call. mergeFn may be invoked multiple times
// when the entry changes concurrently, so it must be safe to re-run.
// Returns the new path.
func (w *FindingWriter) MergeExisting(oldPath string, mergeFn func(existing FindingFiled) (FindingFiled, error)) (string, error) {
	w.mergeMu.Lock()
	defer w.mergeMu.Unlock()

	w.mu.Lock()
	idx := w.indexOfPath(oldPath)
	if idx < 0 {
		w.mu.Unlock()
		return "", fmt.Errorf("merge: path not tracked: %s", oldPath)
	}
	seq := findingSeqFromPath(oldPath)
	w.mu.Unlock()

	for {
		w.mu.Lock()
		idx = w.indexOfSeq(kindFinding, seq)
		if idx < 0 {
			w.mu.Unlock()
			return "", fmt.Errorf("merge: path not tracked: %s", oldPath)
		}
		existing, curPath, curRev := w.index[idx].filed, w.index[idx].path, w.index[idx].rev
		w.mu.Unlock()

		// mergeFn may block on an LLM call, so release mergeMu to keep other
		// merges and file edits from serializing behind it
		w.mergeMu.Unlock()
		merged, err := mergeFn(existing)
		w.mergeMu.Lock()
		if err != nil {
			return "", err
		}

		w.mu.Lock()
		idx = w.indexOfSeq(kindFinding, seq)
		stale := idx < 0 || w.index[idx].rev != curRev
		w.mu.Unlock()
		if !stale {
			return w.replaceLocked(curPath, merged)
		}
		// entry changed during mergeFn, redo the merge on top of new content
	}
}

// replaceLocked performs Replace's work assuming mergeMu is held by the caller.
func (w *FindingWriter) replaceLocked(oldPath string, filed FindingFiled) (string, error) {
	if filed.HardeningReason != "" {
		return "", errors.New("hardening notes must go through WriteHardening")
	}
	w.mu.Lock()
	defer w.mu.Unlock()

	idx := w.indexOfPath(oldPath)
	if idx < 0 {
		return "", fmt.Errorf("replace: path not tracked: %s", oldPath)
	}
	seq := findingSeqFromPath(oldPath)
	if seq <= 0 {
		return "", fmt.Errorf("replace: cannot parse sequence from %s", oldPath)
	}
	newPath := filepath.Join(w.findingsDir, kindFinding.filename(seq, filed.Title))
	if err := util.WriteFileAtomic(newPath, []byte(renderFinding(filed)), 0o644); err != nil {
		return "", err
	}
	if newPath != oldPath {
		if err := os.Remove(oldPath); err != nil && !os.IsNotExist(err) {
			// roll back so the index matches a rescan, keeping both files
			// would duplicate the entry on next start
			if rmErr := os.Remove(newPath); rmErr != nil {
				err = errors.Join(err, rmErr)
			}
			return "", fmt.Errorf("replace: remove old %s: %w", oldPath, err)
		}
	}
	entry := indexEntry(filed, newPath)
	entry.rev = w.index[idx].rev + 1
	w.index[idx] = entry
	for i := range w.paths {
		if w.paths[i] == oldPath {
			w.paths[i] = newPath
			break
		}
	}
	return newPath, nil
}

func (w *FindingWriter) indexOfPath(path string) int {
	return slices.IndexFunc(w.index, func(e findingIndexEntry) bool { return e.path == path })
}

// indexOfSeq returns the index of the entry whose path carries seq under
// kind, or -1. Sequence numbers survive renames, making this the stable
// lookup for queued merges. The kind check keeps a hardening note from
// resolving a finding sequence.
func (w *FindingWriter) indexOfSeq(kind nameKind, seq int) int {
	return slices.IndexFunc(w.index, func(e findingIndexEntry) bool {
		return nameKindFromPath(e.path) == kind && findingSeqFromPath(e.path) == seq
	})
}

// nameKindFromPath reports which prefix a finding path sequences under.
func nameKindFromPath(path string) nameKind {
	if hardeningIndexRe.MatchString(filepath.Base(path)) {
		return kindHardening
	}
	return kindFinding
}

func findingSeqFromPath(path string) int {
	base := filepath.Base(path)
	for _, re := range []*regexp.Regexp{findingIndexRe, hardeningIndexRe} {
		m := re.FindStringSubmatch(base)
		if m == nil {
			continue
		}
		n, err := strconv.Atoi(m[1])
		if err != nil {
			return 0
		}
		return n
	}
	return 0
}

func titleSlug(title string) string {
	slug := util.Slugify(title)
	if slug == "" {
		slug = "untitled"
	}
	if len(slug) > 60 {
		slug = strings.TrimRight(slug[:60], "-")
	}
	return slug
}

func pathExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

func unvalidatedFilename(seq int, title string) string {
	return fmt.Sprintf("unvalidated-%02d-%s.md", seq, titleSlug(title))
}

func indexEntry(filed FindingFiled, path string) findingIndexEntry {
	return findingIndexEntry{
		filed:     filed,
		titleSlug: util.Slugify(filed.Title),
		endpoint:  CanonicalEndpoint(filed.Endpoint),
		path:      path,
	}
}

// LookupBySequence returns the FindingFiled and full path for the finding
// with the given sequence number, or (zero, "", false). Sequence numbers
// survive renames, making this the stable handle for queued merges.
func (w *FindingWriter) LookupBySequence(seq int) (FindingFiled, string, bool) {
	w.mu.Lock()
	defer w.mu.Unlock()

	if idx := w.indexOfSeq(kindFinding, seq); idx >= 0 {
		return w.index[idx].filed, w.index[idx].path, true
	}
	return FindingFiled{}, "", false
}

// WriteUnvalidated persists c to disk as unvalidated-NN-slug.md and returns the path.
func (w *FindingWriter) WriteUnvalidated(c FindingCandidate) (string, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if err := os.MkdirAll(w.findingsDir, 0o755); err != nil {
		return "", err
	}
	next := w.UnvalidatedCount + 1
	name := unvalidatedFilename(next, c.Title)
	for pathExists(filepath.Join(w.findingsDir, name)) {
		next++
		name = unvalidatedFilename(next, c.Title)
	}
	path := filepath.Join(w.findingsDir, name)
	flowList := noneSentinel
	if len(c.FlowIDs) > 0 {
		var fb strings.Builder
		for _, id := range c.FlowIDs {
			_, _ = fmt.Fprintf(&fb, "- %s\n", id)
		}
		flowList = strings.TrimRight(fb.String(), "\n")
	}
	body := fmt.Sprintf(unvalidatedTemplate,
		c.Title,
		util.OrDefault(c.Severity, "unknown"),
		util.OrDefault(c.Endpoint, "N/A"),
		c.WorkerID,
		c.CandidateID,
		util.OrDefault(c.Summary, noneSentinel),
		util.OrDefault(c.EvidenceNotes, noneSentinel),
		util.OrDefault(c.ReproductionHint, noneSentinel),
		flowList,
	)
	if err := util.WriteFileAtomic(path, []byte(body), 0o644); err != nil {
		return "", err
	}
	w.UnvalidatedCount = next
	w.paths = append(w.paths, path)
	return path, nil
}
