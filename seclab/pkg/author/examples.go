package author

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// MaxExampleBytes caps one recorded example file. HAR captures grow
// fast, and every recorded example is staged into the box on replay.
const MaxExampleBytes = 32 << 20

// ExamplesDir is where recorded examples are copied, relative to the
// labdef file's directory (with the default --out that is .seclab/).
// Labdef entries point here so the bring-up source copy stages them
// under /lab/examples.
const ExamplesDir = "examples"

// addExample copies path into the labdef directory's examples folder
// under a sanitized name and records the labdef-relative entry. The
// path resolves inside the working directory and must be a regular
// file, so a FIFO or device cannot wedge the copy. Returns the
// recorded entry.
func (s *session) addExample(path string) (string, error) {
	resolved, err := confinedPath(s.root, path)
	if err != nil {
		return "", fmt.Errorf("example: %w", err)
	}
	name := filepath.Base(resolved)
	if name == "" || name == "." || name == ".." || name == string(filepath.Separator) {
		return "", fmt.Errorf("example needs a file name: %s", path)
	}
	fi, err := os.Stat(resolved)
	if err != nil {
		return "", err
	}
	if !fi.Mode().IsRegular() {
		return "", fmt.Errorf("%s is not a regular file", path)
	}
	if fi.Size() > MaxExampleBytes {
		return "", fmt.Errorf("%s is %d bytes, over the %d example cap", name, fi.Size(), MaxExampleBytes)
	}
	destDir := filepath.Join(s.labdefDir, ExamplesDir)
	if err := os.MkdirAll(destDir, 0o700); err != nil {
		return "", err
	}
	dest := filepath.Join(destDir, name)
	if err := copyFileLimited(resolved, dest, MaxExampleBytes); err != nil {
		return "", err
	}
	rel := ExamplesDir + "/" + name
	s.mu.Lock()
	if !slices.Contains(s.examples, rel) {
		s.examples = append(s.examples, rel)
	}
	s.mu.Unlock()
	return rel, nil
}

// copyFileLimited copies src to dst, refusing files over cap bytes.
func copyFileLimited(src, dst string, capBytes int64) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer func() { _ = in.Close() }()
	// recorded examples may carry captured credentials, keep them 0600
	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	n, err := io.Copy(out, in)
	if err == nil && n > capBytes {
		err = fmt.Errorf("copied %d bytes, over the %d example cap", n, capBytes)
	}
	if err != nil {
		_ = out.Close()
		_ = os.Remove(dst)
		return err
	}
	return out.Close()
}

// recordedExamples snapshots the recorded labdef-relative entries.
func (s *session) recordedExamples() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.examples)
}

// examplesCmd handles `/examples add <path>`: record, copy, and hand the
// entry to the author.
func (s *session) examplesCmd(ctx context.Context, arg string) {
	what, path, _ := strings.Cut(arg, " ")
	if what != "add" || strings.TrimSpace(path) == "" {
		_, _ = fmt.Fprintln(s.cfg.Out, "usage: /examples add <path>")
		return
	}
	rel, err := s.addExample(strings.TrimSpace(path))
	if err != nil {
		_, _ = fmt.Fprintf(s.cfg.Out, "examples: %v\n", err)
		return
	}
	_, _ = fmt.Fprintf(s.cfg.Out, "recorded example %s\n", rel)
	s.stage(fmt.Sprintf("The user recorded an example: %s. Include it in the labdef's examples: list and mine it "+
		"for the real health URL, the account creation shape, and the vantage the user sat in.", rel))
	s.pump(ctx, "")
}
