// Package evidence streams run evidence from the box into the host run
// directory: step logs, sectool flows, container logs, and lab-declared
// artifacts. Guest-chosen pull paths are sanitized before any host
// write.
package evidence

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/go-analyze/bulk"
)

// CleanGuestPath enforces the pull rules on a guest-chosen path:
// absolute, no .. components, and not the root. The traversal check
// inspects the raw path because Clean would silently resolve the
// escape. Returns the cleaned path.
func CleanGuestPath(raw string) (string, error) {
	if !strings.HasPrefix(raw, "/") {
		return "", fmt.Errorf("guest path %q must be absolute", raw)
	}
	if slices.Contains(strings.Split(raw, "/"), "..") {
		return "", fmt.Errorf("guest path %q escapes the root", raw)
	}
	clean := path.Clean(raw)
	if clean == "/" {
		return "", fmt.Errorf("guest path %q is not a file", raw)
	}
	return clean, nil
}

// RelUnderRoot returns guestPath relative to guestRoot. Both must be
// absolute and cleaned, and the path must sit under the root.
func RelUnderRoot(guestRoot, guestPath string) (string, error) {
	root := path.Clean(guestRoot)
	rel, err := filepath.Rel(root, path.Clean(guestPath))
	if err != nil || rel == "." || strings.HasPrefix(rel, "..") {
		return "", fmt.Errorf("guest path %s is not under %s", guestPath, guestRoot)
	}
	return filepath.ToSlash(rel), nil
}

// ConfinedJoin joins rel onto base and verifies the result stays inside
// base after cleaning, so a crafted relative path cannot escape the
// host directory it is meant to land in.
func ConfinedJoin(base, rel string) (string, error) {
	if slices.Contains(strings.Split(filepath.ToSlash(rel), "/"), "..") {
		return "", fmt.Errorf("relative path %q escapes the base", rel)
	}
	joined := filepath.Join(base, filepath.FromSlash(rel))
	inside, err := filepath.Rel(base, joined)
	if err != nil || inside == "." || strings.HasPrefix(inside, "..") {
		return "", fmt.Errorf("relative path %q escapes the base", rel)
	}
	return joined, nil
}

// RejectHostSymlinks lstats every component of hostPath below root and
// rejects symlinks, so a guest-planted link cannot redirect a host
// write out of the run directory.
func RejectHostSymlinks(root, hostPath string) error {
	rel, err := filepath.Rel(root, hostPath)
	if err != nil || strings.HasPrefix(rel, "..") {
		return fmt.Errorf("host path %s is not under %s", hostPath, root)
	}
	prefix := root
	for _, component := range strings.Split(filepath.ToSlash(rel), "/") {
		if component == "" || component == "." {
			continue
		}
		prefix = filepath.Join(prefix, component)
		info, err := os.Lstat(prefix)
		if errors.Is(err, fs.ErrNotExist) {
			return nil // nothing left to check below
		}
		if err != nil {
			return fmt.Errorf("host path %s: %w", hostPath, err)
		}
		if info.Mode()&fs.ModeSymlink != 0 {
			return fmt.Errorf("host path %s: symlink component %q is not allowed", hostPath, component)
		}
	}
	return nil
}

// redaction pairs one secret pattern with its replacement text.
type redaction struct {
	re   *regexp.Regexp
	repl string
}

// Redactor rewrites known secret material out of evidence bytes: the
// compiled pattern set plus literal known-secret values. Redaction is
// line-oriented: a line carrying a NUL is binary and passes through,
// text lines around it are still rewritten.
type Redactor struct {
	secrets []string
	res     []redaction
}

// minSecretLen is the minimum length for a literal known secret: a
// 1-3 char credential value would clobber every matching byte sequence
// across the evidence.
const minSecretLen = 6

// NewRedactor compiles the evidence redaction patterns and orders the
// known secrets longest-first so the most specific literal wins. Secrets
// shorter than minSecretLen are dropped from the literal pass.
func NewRedactor(knownSecrets []string) *Redactor {
	patterns := []redaction{
		{regexp.MustCompile(`Authorization: Bearer \S+`), "[redacted:bearer]"},
		{regexp.MustCompile(`eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{5,}`), "[redacted:jwt]"},
		{regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----`), "[redacted:pem]"},
		// No word boundary before the key: ADMIN_PASSWORD and my_token are
		// credentials too, and the [=:]-after-key requirement keeps the
		// match anchored. The value class excludes '[' so a literal pass
		// marker is not re-consumed.
		{regexp.MustCompile(`(?i)(api[_-]?key|secret|token|password)\s*[=:]\s*[^\s\[\]]+`), "[redacted:$1]"},
		{regexp.MustCompile(`AKIA[0-9A-Z]{16}`), "[redacted:aws-key]"},
		{regexp.MustCompile(`(?i)set-cookie:\s*\S+`), "[redacted:cookie]"},
	}
	secrets := bulk.SliceFilter(func(s string) bool { return len(s) >= minSecretLen }, knownSecrets)
	slices.SortFunc(secrets, func(a, b string) int { return len(b) - len(a) })
	return &Redactor{secrets: secrets, res: patterns}
}

// Redact returns b with every known secret and pattern match rewritten.
// Known credentials go first so their specific marker survives the
// generic key=value patterns. Lines carrying a NUL are treated as
// binary and left alone; the rest of a mixed chunk is still rewritten.
func (r *Redactor) Redact(b []byte) []byte {
	if r == nil || len(b) == 0 {
		return b
	}
	if bytes.IndexByte(b, 0) < 0 {
		return r.redactText(b)
	}
	var out []byte
	for len(b) > 0 {
		var line []byte
		if i := bytes.IndexByte(b, '\n'); i >= 0 {
			line, b = b[:i+1], b[i+1:]
		} else {
			line, b = b, nil
		}
		if bytes.IndexByte(line, 0) >= 0 {
			out = append(out, line...)
			continue
		}
		out = append(out, r.redactText(line)...)
	}
	return out
}

// redactText rewrites one NUL-free buffer.
func (r *Redactor) redactText(b []byte) []byte {
	out := b
	for _, secret := range r.secrets {
		out = bytes.ReplaceAll(out, []byte(secret), []byte("[redacted:secret]"))
	}
	for _, red := range r.res {
		out = red.re.ReplaceAll(out, []byte(red.repl))
	}
	return out
}

// Stream markers a stream redactor holds back.
var (
	pemBegin = []byte("-----BEGIN ")
	pemEnd   = []byte("-----END ")
)

// pemHoldCap bounds how much of an unterminated PEM block the stream
// redactor holds before giving up and releasing it.
const pemHoldCap = 64 << 10

// StreamRedactor redacts an appending stream chunk by chunk while
// carrying the trailing partial line, so a secret split across a
// chunk boundary is still caught. An unterminated PEM block is held
// until its END marker or pemHoldCap.
type StreamRedactor struct {
	r       *Redactor
	pending []byte
}

// NewStreamRedactor returns a stream redactor over r.
func NewStreamRedactor(r *Redactor) *StreamRedactor { return &StreamRedactor{r: r} }

// Redact returns the redacted complete lines in pending plus chunk and
// holds the trailing partial line for the next call.
func (s *StreamRedactor) Redact(chunk []byte) []byte {
	buf := append(s.pending, chunk...)
	cut := bytes.LastIndexByte(buf, '\n') + 1
	if i := bytes.LastIndex(buf, pemBegin); i >= 0 && !bytes.Contains(buf[i:], pemEnd) && len(buf)-i <= pemHoldCap {
		cut = i
	}
	if cut <= 0 {
		s.pending = buf
		return nil
	}
	s.pending = slices.Clone(buf[cut:])
	return s.r.Redact(buf[:cut])
}

// Flush redacts and releases whatever is held.
func (s *StreamRedactor) Flush() []byte {
	if len(s.pending) == 0 {
		return nil
	}
	out := s.r.Redact(s.pending)
	s.pending = nil
	return out
}
