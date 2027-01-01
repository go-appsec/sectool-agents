package evidence

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/go-appsec/sectool-agents/secagent/util"
	"github.com/go-appsec/sectool-agents/seclab/pkg/box"
	"github.com/go-appsec/sectool-agents/seclab/pkg/shellx"
)

// PollInterval is the default evidence poll cadence.
const PollInterval = 5 * time.Second

// maxChunkBytes caps one incremental pull so a single exec stays inside
// the SSH output budget.
const maxChunkBytes = 512 * 1024

// finalPullTimeout bounds the shutdown pull so teardown never hangs on
// a wedged box.
const finalPullTimeout = 30 * time.Second

// Poller streams evidence out of the box on an interval: sectool flow
// files by byte offset, project container logs by time window, configured
// in-box files, and lab-declared artifact globs. Each sub-poll reports
// its own failure so the loop survives transient errors, and the loop
// performs one final pull when its context is cancelled.
type Poller struct {
	Box    box.BoxAPI
	Writer *Writer

	Interval  time.Duration
	Project   string   // compose project whose container logs are tailed
	FlowsDir  string   // in-box sectool flow storage directory
	Artifacts []string // guest globs, expanded in-box with find
	// TopLevelFiles maps in-box paths onto evidence-root files, such as
	// the sectool log.
	TopLevelFiles map[string]string

	// Since is the start of the first container-log window: bring-up
	// time, so logs from bring-up itself are captured.
	Since time.Time

	// Logf receives poll failures, nil discards them.
	Logf func(format string, args ...any)

	// lastErrs holds each section's last reported failure text so a
	// standing condition is announced once per change, not per poll.
	lastErrs map[string]string

	mu      sync.Mutex
	offsets map[string]int64     // in-box file -> bytes already pulled
	since   map[string]time.Time // container -> next log window start
	// artifactStamp maps an artifact path onto its size+mtime stamp so
	// unchanged files skip the re-pull.
	artifactStamp map[string]string
}

// NewPoller returns a poller with defaults filled. Since seeds the first
// container-log window. The zero value falls back to now-interval.
func NewPoller(bx box.BoxAPI, writer *Writer, flowsDir string, artifacts []string, since time.Time) *Poller {
	return &Poller{
		Box:           bx,
		Writer:        writer,
		Interval:      PollInterval,
		FlowsDir:      flowsDir,
		Artifacts:     artifacts,
		Since:         since,
		offsets:       make(map[string]int64),
		artifactStamp: make(map[string]string),
	}
}

// Run polls until ctx is cancelled, then performs one final pull.
func (p *Poller) Run(ctx context.Context) {
	interval := p.Interval
	if interval <= 0 {
		interval = PollInterval
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			// Final pull: land whatever accumulated since the last poll, on a
			// bounded context so a hung box cannot stall shutdown forever.
			finalCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), finalPullTimeout)
			_ = p.PollOnce(finalCtx)
			// Release every stream's held partial line so the tail lands.
			if err := p.Writer.FlushStreams(); err != nil {
				p.logf("evidence flush: %v", err)
			}
			cancel()
			return
		case <-ticker.C:
			_ = p.PollOnce(ctx)
		}
	}
}

// PollOnce runs one pull of flows, container logs, in-box files, and
// artifacts, joining the failures of each section. A section's failure
// is logged only when its text changed since its last poll, and a
// clean poll re-arms it, so a standing condition cannot flood the log.
func (p *Poller) PollOnce(ctx context.Context) error {
	sections := []struct {
		name string
		fn   func(context.Context) error
	}{
		{"flows", p.pollFlows},
		{"container logs", p.pollContainerLogs},
		{"files", p.pollFiles},
		{"artifacts", p.pollArtifacts},
	}
	var errs []error
	for _, s := range sections {
		if err := s.fn(ctx); err != nil {
			errs = append(errs, p.pollErr(s.name, err))
			continue
		}
		p.mu.Lock()
		delete(p.lastErrs, s.name)
		p.mu.Unlock()
	}
	return errors.Join(errs...)
}

// pollErr wraps a section failure and logs it only when its text
// differs from the section's last reported failure.
func (p *Poller) pollErr(section string, err error) error {
	wrapped := fmt.Errorf("%s: %w", section, err)
	p.mu.Lock()
	if p.lastErrs == nil {
		p.lastErrs = make(map[string]string)
	}
	changed := p.lastErrs[section] != err.Error()
	p.lastErrs[section] = err.Error()
	p.mu.Unlock()
	if changed {
		p.logf("evidence poll: %v", wrapped)
	}
	return wrapped
}

// pollFlows pulls sectool flow files incrementally by byte offset:
// find lists files with sizes, tail fetches only the new suffix. The
// flows directory only exists once sectool writes its first flow, so
// its absence is the empty state, not a failure.
func (p *Poller) pollFlows(ctx context.Context) error {
	if p.FlowsDir == "" {
		return nil
	}
	res, err := p.Box.Exec(ctx, fmt.Sprintf(
		"find %s -type f -printf '%%p\\t%%s\\n' 2>/dev/null || [ ! -d %s ]", shellx.Quote(p.FlowsDir), shellx.Quote(p.FlowsDir)))
	if err != nil {
		return err
	}
	if res.Failed() {
		return fmt.Errorf("find %s failed: %s", p.FlowsDir, util.OrDefault(util.FirstLine(res.Stderr), "no output"))
	}

	p.mu.Lock()
	defer p.mu.Unlock()
	seen := make(map[string]struct{})
	scanner := bufio.NewScanner(strings.NewReader(res.Stdout))
	var errs []error
	for scanner.Scan() {
		path, sizeStr, found := strings.Cut(scanner.Text(), "\t")
		if !found {
			continue
		}
		size, err := strconv.ParseInt(sizeStr, 10, 64)
		if err != nil {
			continue
		}
		cleaned, err := CleanGuestPath(path)
		if err != nil {
			continue // sanitized-out path
		}
		rel, err := RelUnderRoot(p.FlowsDir, cleaned)
		if err != nil {
			continue // outside the flow root
		}
		seen[cleaned] = struct{}{}
		if err := p.pullIncremental(ctx, cleaned, rel, size); err != nil {
			errs = append(errs, err)
		}
	}
	if err := scanner.Err(); err != nil {
		errs = append(errs, fmt.Errorf("scan flow listing: %w", err))
	}
	if res.Truncated {
		p.logf("evidence poll: flow listing truncated; some flows deferred to the next poll")
	}
	// Forget files that disappeared so a later rebuild restarts cleanly.
	for path := range p.offsets {
		if _, ok := seen[path]; !ok {
			delete(p.offsets, path)
		}
	}
	return errors.Join(errs...)
}

// pullIncremental appends the unread suffix of one guest file to its
// host copy. The caller holds p.mu.
func (p *Poller) pullIncremental(ctx context.Context, path, rel string, size int64) error {
	offset := p.offsets[path]
	if size < offset {
		offset = 0 // rotated or rewritten: restart the host copy
	}
	if size == offset {
		return nil
	}
	chunk, err := p.pullChunk(ctx, path, offset)
	if err != nil {
		return err
	}
	if err := p.Writer.FlowChunk(rel, chunk, offset == 0); err != nil {
		return err
	}
	p.offsets[path] = offset + int64(len(chunk))
	return nil
}

// pullChunk reads up to maxChunkBytes of a guest file starting at the
// offset, through tail so the SFTP channel is not needed.
func (p *Poller) pullChunk(ctx context.Context, path string, offset int64) ([]byte, error) {
	// tail -c +N is 1-based: byte offset+1 is the first unread byte.
	cmd := fmt.Sprintf("tail -c +%d %s 2>/dev/null | head -c %d",
		offset+1, shellx.Quote(path), maxChunkBytes)
	res, err := p.Box.Exec(ctx, cmd)
	if err != nil {
		return nil, err
	}
	if res.Failed() {
		return nil, fmt.Errorf("tail %s failed: %s", path, util.OrDefault(util.FirstLine(res.Stderr), "no output"))
	}
	return []byte(res.Stdout), nil
}

// pollContainerLogs appends each project container's new log output,
// using --since so every poll fetches only the new window. Each
// container's window advances only after a successful fetch, so a
// failed docker logs never loses that slice.
func (p *Poller) pollContainerLogs(ctx context.Context) error {
	if p.Project == "" {
		return nil
	}
	names, err := p.projectContainers(ctx)
	if err != nil {
		return err
	}

	p.mu.Lock()
	if p.since == nil {
		p.since = make(map[string]time.Time)
	}
	defaultSince := p.Since
	if defaultSince.IsZero() {
		defaultSince = time.Now().Add(-p.Interval)
	}
	var windows []struct {
		name  string
		since time.Time
	}
	for _, name := range names {
		window, ok := p.since[name]
		if !ok {
			window = defaultSince
		}
		windows = append(windows, struct {
			name  string
			since time.Time
		}{name, window})
	}
	p.mu.Unlock()

	var errs []error
	for _, w := range windows {
		// The window start is captured before the fetch so logs written
		// while docker logs runs are not silently skipped.
		now := time.Now()
		res, err := p.Box.ExecSudo(ctx, fmt.Sprintf(
			"docker logs --since %s %s 2>&1",
			shellx.Quote(w.since.Format(time.RFC3339)), shellx.Quote(w.name)))
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if res.Failed() {
			errs = append(errs, fmt.Errorf("docker logs %s: %s", w.name, util.OrDefault(util.FirstLine(res.Stderr), "no output")))
			continue
		}
		if res.Truncated {
			p.logf("evidence poll: container log %s truncated at the chunk cap; the window still advances", w.name)
		}
		if err := p.Writer.AppendContainerLog(w.name, []byte(res.Stdout)); err != nil {
			errs = append(errs, err)
			continue
		}
		// The window advances only once the fetch landed.
		p.mu.Lock()
		p.since[w.name] = now
		p.mu.Unlock()
	}
	return errors.Join(errs...)
}

func (p *Poller) projectContainers(ctx context.Context) ([]string, error) {
	res, err := p.Box.ExecSudo(ctx, fmt.Sprintf(
		"docker ps --filter label=com.docker.compose.project=%s --format '{{.Names}}'",
		shellx.Quote(p.Project)))
	if err != nil {
		return nil, err
	}
	if res.Failed() {
		return nil, fmt.Errorf("docker ps failed: %s", util.OrDefault(util.FirstLine(res.Stderr), "no output"))
	}
	var names []string
	for _, line := range strings.Split(res.Stdout, "\n") {
		if name := strings.TrimSpace(line); name != "" {
			names = append(names, name)
		}
	}
	return names, nil
}

// pollFiles pulls the configured top-level in-box files, such as the
// sectool MCP log, with the same offset mechanism as flows.
func (p *Poller) pollFiles(ctx context.Context) error {
	if len(p.TopLevelFiles) == 0 {
		return nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	var errs []error
	for remote, name := range p.TopLevelFiles {
		offset := p.offsets[remote]
		size, err := p.remoteFileSize(ctx, remote)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if size < offset {
			offset = 0 // rotated or rewritten: restart the host copy
		}
		if size == offset {
			continue
		}
		chunk, err := p.pullChunk(ctx, remote, offset)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if werr := p.Writer.WriteTopLevel(name, chunk, offset == 0); werr != nil {
			errs = append(errs, werr)
			continue
		}
		p.offsets[remote] = offset + int64(len(chunk))
	}
	return errors.Join(errs...)
}

func (p *Poller) remoteFileSize(ctx context.Context, path string) (int64, error) {
	res, err := p.Box.Exec(ctx, fmt.Sprintf("stat -c %%s %s 2>/dev/null || echo 0", shellx.Quote(path)))
	if err != nil {
		return 0, err
	}
	if res.Failed() {
		return 0, fmt.Errorf("stat %s failed: %s", path, util.OrDefault(util.FirstLine(res.Stderr), "no output"))
	}
	return strconv.ParseInt(strings.TrimSpace(res.Stdout), 10, 64)
}

// pollArtifacts expands the labdef artifact globs in-box with find and
// pulls every matching file through the sanitizer. Each file's size and
// mtime stamp the skip list, so unchanged artifacts are not re-pulled.
func (p *Poller) pollArtifacts(ctx context.Context) error {
	if len(p.Artifacts) == 0 {
		return nil
	}
	var errs []error
	for _, glob := range p.Artifacts {
		guestRoot, findCmd := artifactFindCommand(glob)
		res, err := p.Box.Exec(ctx, findCmd)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if res.Failed() {
			errs = append(errs, fmt.Errorf("find for %s failed: %s", glob, util.OrDefault(util.FirstLine(res.Stderr), "no output")))
			continue
		}
		for _, line := range strings.Split(res.Stdout, "\n") {
			path, stamp, ok := artifactListingEntry(line)
			if !ok {
				continue
			}
			if err := p.pullArtifact(ctx, guestRoot, path, stamp); err != nil {
				errs = append(errs, err)
			}
		}
	}
	return errors.Join(errs...)
}

// artifactListingEntry splits one find -printf line into its path and
// size+mtime stamp, reporting ok false for malformed output.
func artifactListingEntry(line string) (path, stamp string, ok bool) {
	fields := strings.Split(line, "\t")
	if len(fields) != 3 {
		return "", "", false
	}
	return fields[0], fields[1] + "\t" + fields[2], true
}

func (p *Poller) pullArtifact(ctx context.Context, guestRoot, guestPath, stamp string) error {
	cleaned, err := CleanGuestPath(guestPath)
	if err != nil {
		p.logf("evidence poll: artifact path rejected: %s", guestPath)
		return nil // sanitized-out path
	}
	if _, err := RelUnderRoot(guestRoot, cleaned); err != nil {
		p.logf("evidence poll: artifact path outside %s rejected: %s", guestRoot, guestPath)
		return nil // outside the artifact root
	}
	hostPath, err := p.Writer.ArtifactPath(guestRoot, cleaned)
	if err != nil {
		return err
	}
	p.mu.Lock()
	if p.artifactStamp[cleaned] == stamp {
		p.mu.Unlock()
		return nil // unchanged since the last pull
	}
	p.mu.Unlock()
	if err := os.MkdirAll(filepath.Dir(hostPath), 0o755); err != nil {
		return err
	}
	if err := p.Box.PullFile(ctx, cleaned, hostPath); err != nil {
		return err
	}
	p.mu.Lock()
	p.artifactStamp[cleaned] = stamp
	p.mu.Unlock()
	return nil
}

// artifactFindCommand splits a labdef artifact glob into its static base
// directory and the find command listing matching regular files. The
// printf carries size and mtime so unchanged files skip the re-pull.
// A root that does not exist in the box is the empty state, so the
// find's failure is excused only for that case.
func artifactFindCommand(glob string) (guestRoot, findCmd string) {
	root, pattern := splitGlob(glob)
	missing := " || [ ! -d " + shellx.Quote(root) + " ]"
	if pattern == "" || pattern == "**" {
		return root, fmt.Sprintf("find %s -type f -printf '%%p\t%%s\t%%T@\n' 2>/dev/null%s", shellx.Quote(root), missing)
	}
	return root, fmt.Sprintf("find %s -path %s -type f -printf '%%p\t%%s\t%%T@\n' 2>/dev/null%s",
		// Trim the trailing slash so a root like /var/log/app/ does not
		// produce a double slash inside the -path argument.
		shellx.Quote(root), shellx.Quote(strings.TrimSuffix(root, "/")+"/"+pattern), missing)
}

// splitGlob splits an artifact glob into its static base directory and
// wildcard remainder: /var/log/app/** becomes /var/log/app plus **.
func splitGlob(glob string) (root, pattern string) {
	i := strings.IndexAny(glob, "*?[")
	if i < 0 {
		return strings.TrimSuffix(glob, "/"), ""
	}
	root = glob[:strings.LastIndexByte(glob[:i], '/')+1]
	pattern = strings.TrimPrefix(glob[len(root):], "/")
	return root, pattern
}

func (p *Poller) logf(format string, args ...any) {
	if p.Logf != nil {
		p.Logf(format, args...)
	}
}
