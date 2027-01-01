package bringup

import (
	"context"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"

	"github.com/go-analyze/bulk"

	"github.com/go-appsec/sectool-agents/seclab/pkg/labdef"
	"github.com/go-appsec/sectool-agents/seclab/pkg/shellx"
)

// Source copy caps, larger trees are rejected so a labdef cannot
// silently stream gigabytes into the box.
const (
	MaxCopyFiles = 20000
	MaxCopyBytes = 512 << 20
)

// guestSourceDir is where app source lands in the box.
const guestSourceDir = "/lab/src"

// guestExamplesDir is where user-provided recon examples land.
const guestExamplesDir = "/lab/examples"

// stepSource copies app source into the box.
func (e *Executor) stepSource(ctx context.Context, log *stepLog) (string, error) {
	// /lab is seclab-owned controller scratch, writable without sudo
	if _, err := e.runSudo(ctx, log, "mkdir -p /lab/src /lab/examples && chown seclab:seclab /lab /lab/src /lab/examples"); err != nil {
		return "", err
	}

	switch e.Def.Source.Kind {
	case labdef.SourceLocalDir:
		skipped, err := e.copyLocalSource(ctx, log)
		if err != nil {
			return "", err
		}
		detail := fmt.Sprintf("copied %d entries", len(e.Def.Source.Copy))
		if skipped > 0 {
			detail += fmt.Sprintf(", %d skipped", skipped)
		}
		log.printf("%s\n", detail)
		return detail, nil
	case labdef.SourceGit:
		// Absent target dir so a replay never reuses a stale tree
		if _, err := e.runSudo(ctx, log, "rm -rf /lab/src"); err != nil {
			return "", err
		}
		if _, err := e.run(ctx, log, fmt.Sprintf("git clone --depth 1 %s %s",
			shellx.Quote(e.Def.Source.Path), guestSourceDir)); err != nil {
			return "", err
		}
	case labdef.SourceImages:
		// Images carry no compose files, push them into /lab/src
		if err := e.copyComposeFiles(ctx, log); err != nil {
			return "", err
		}
		log.printf("images source: compose files copied\n")
	default:
		return "", fmt.Errorf("unknown source kind %q", e.Def.Source.Kind)
	}

	if err := e.copyExamples(ctx, log); err != nil {
		return "", err
	}
	return "examples only", nil
}

func (e *Executor) copyLocalSource(ctx context.Context, log *stepLog) (int, error) {
	srcDir := e.sourceHostDir()
	var skipped int
	for _, entry := range e.Def.Source.Copy {
		n, err := e.copyTree(ctx, log, filepath.Join(srcDir, filepath.FromSlash(entry)), guestSourceDir+"/"+entry)
		if err != nil {
			return skipped, err
		}
		skipped += n
	}
	return skipped, e.copyExamples(ctx, log)
}

// sourceHostDir resolves the host directory source.path is relative to.
func (e *Executor) sourceHostDir() string {
	if e.HostRoot == "" || e.Def.Source.Path == "" || e.Def.Source.Path == "." {
		return e.HostRoot
	}
	return filepath.Join(e.HostRoot, filepath.FromSlash(e.Def.Source.Path))
}

// copyTree SFTPs one host tree into the guest, returning the number of
// skipped non-regular files. Symlinks, sockets, and fifos are skipped
// with a logged note instead of failing the step, since a typical repo
// tree carries symlinks and box confinement does not follow them.
func (e *Executor) copyTree(ctx context.Context, log *stepLog, hostDir, guestDir string) (int, error) {
	var files, total, skipped int64
	walkErr := filepath.WalkDir(hostDir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.Type().IsRegular() {
			if d.IsDir() {
				return nil
			}
			log.printf("skip %s: %s (symlinks and special files are not copied)\n", p, d.Type().String())
			skipped++
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		files++
		total += info.Size()
		if files > MaxCopyFiles {
			return fmt.Errorf("source copy: over-cap tree rejected: more than %d files", MaxCopyFiles)
		}
		if total > MaxCopyBytes {
			return fmt.Errorf("source copy: over-cap tree rejected: more than %d bytes", MaxCopyBytes)
		}
		rel := strings.TrimPrefix(strings.TrimPrefix(p, hostDir), "/")
		guest := path.Join(guestDir, rel)
		log.printf("push %s -> %s\n", p, guest)
		if err := e.Box.PushFile(ctx, p, guest, uint32(info.Mode().Perm())); err != nil {
			return fmt.Errorf("source copy: push %s: %w", rel, err)
		}
		return nil
	})
	return int(skipped), walkErr
}

// copyComposeFiles pushes the compose file named by start.compose plus
// its sibling *.yaml/*.yml overrides (compose.override.yaml and friends)
// from the host into /lab/src at the same relative path, so the
// in-box `docker compose` sees the same file set the user runs locally.
// A missing primary compose file is an error, absent siblings are skipped.
func (e *Executor) copyComposeFiles(ctx context.Context, log *stepLog) error {
	rel := filepath.ToSlash(e.Def.Start.Compose)
	primary := filepath.Join(e.HostRoot, filepath.FromSlash(rel))
	if info, err := os.Stat(primary); err != nil || !info.Mode().IsRegular() {
		return fmt.Errorf("compose file %s: missing on the host", primary)
	}
	stem := strings.TrimSuffix(strings.TrimSuffix(rel, ".yaml"), ".yml")
	siblings, err := filepath.Glob(filepath.Join(e.HostRoot, filepath.FromSlash(stem)+".*"))
	if err != nil {
		return fmt.Errorf("compose files: %w", err)
	}
	hosts := bulk.SlicePrepend(filepath.Join(e.HostRoot, filepath.FromSlash(rel)), siblings)
	seen := make(map[string]struct{}, len(hosts))
	for _, host := range hosts {
		if _, dup := seen[host]; dup {
			continue
		}
		seen[host] = struct{}{}
		if !strings.HasSuffix(host, ".yaml") && !strings.HasSuffix(host, ".yml") {
			continue
		}
		info, err := os.Stat(host)
		if err != nil || !info.Mode().IsRegular() {
			continue
		}
		guestRel := strings.TrimPrefix(filepath.ToSlash(host), strings.TrimSuffix(e.HostRoot, "/")+"/")
		guest := guestSourceDir + "/" + guestRel
		log.printf("push %s -> %s\n", host, guest)
		if err := e.Box.PushFile(ctx, host, guest, 0o644); err != nil {
			return fmt.Errorf("compose file %s: %w", guestRel, err)
		}
	}
	return nil
}

// copyExamples stages the recon example files under
// /lab/examples, keeping the labdef-relative path so same-named files
// in different directories never collide. They are copied with source,
// never executed.
func (e *Executor) copyExamples(ctx context.Context, log *stepLog) error {
	for _, example := range e.Def.Examples {
		host := filepath.Join(e.HostRoot, filepath.FromSlash(example))
		guest := guestExamplesDir + "/" + example
		log.printf("push %s -> %s\n", host, guest)
		if err := e.Box.PushFile(ctx, host, guest, 0o644); err != nil {
			return fmt.Errorf("copy example %s: %w", example, err)
		}
	}
	return nil
}
