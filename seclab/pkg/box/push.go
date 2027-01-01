package box

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"

	"github.com/go-appsec/sectool-agents/secagent/util"
)

// pushStagingPath is where pushed binaries land in the guest before the
// root-owned install into /usr/local/bin.
const pushStagingPath = "/tmp/seclab-push"

// Binary is a host binary to push into the guest.
type Binary struct {
	Name string // guest file name under /usr/local/bin
	Path string // host path
}

// ResolveSectool locates the host sectool binary: an explicit flag wins,
// then a binary co-located with the running executable, then PATH.
func ResolveSectool(explicit string) (string, error) {
	if explicit != "" {
		if err := checkExecutable(explicit); err != nil {
			return "", fmt.Errorf("resolve sectool: %w", err)
		}
		return explicit, nil
	}
	if self, err := os.Executable(); err == nil {
		candidate := filepath.Join(filepath.Dir(self), "sectool")
		if err := checkExecutable(candidate); err == nil {
			return candidate, nil
		}
	}
	path, err := exec.LookPath("sectool")
	if err != nil {
		return "", fmt.Errorf("resolve sectool: %w (use --sectool-bin)", err)
	}
	return path, nil
}

// lookPath wraps exec.LookPath so gate.go keeps one import surface.
func lookPath(name string) (string, error) {
	return exec.LookPath(name)
}

// ResolveInteractsh locates the interactsh-srv binary: an explicit flag
// wins, then a lookup next to the resolved sectool binary.
func ResolveInteractsh(explicit, sectoolPath string) (string, error) {
	if explicit != "" {
		if err := checkExecutable(explicit); err != nil {
			return "", fmt.Errorf("resolve interactsh-srv: %w", err)
		}
		return explicit, nil
	}
	if sectoolPath != "" {
		candidate := filepath.Join(filepath.Dir(sectoolPath), "interactsh-srv")
		if err := checkExecutable(candidate); err == nil {
			return candidate, nil
		}
	}
	return "", errors.New("resolve interactsh-srv: not found next to sectool (use --interactsh-bin)")
}

// PushBinaries copies binaries into the guest at /usr/local/bin with
// mode 0755 owned by root. It returns a name to content-hash map that
// callers record as versions in run.json. Re-push happens after every
// recreate because the boot overlay reset restored the golden state.
func PushBinaries(ctx context.Context, box BoxAPI, bins []Binary) (map[string]string, error) {
	versions := make(map[string]string, len(bins))
	for _, bin := range bins {
		if bin.Name == "" || bin.Path == "" {
			return nil, fmt.Errorf("push %q: name and path are required", bin.Name)
		}
		sum, err := fileSHA256(bin.Path)
		if err != nil {
			return nil, fmt.Errorf("push %s: %w", bin.Name, err)
		}
		staging := pushStagingPath + "/" + bin.Name
		if err := box.PushFile(ctx, bin.Path, staging, 0o644); err != nil {
			return nil, fmt.Errorf("push %s: %w", bin.Name, err)
		}
		res, err := box.ExecSudo(ctx, fmt.Sprintf(
			"mkdir -p /usr/local/bin && install -m 0755 -o root -g root %s /usr/local/bin/%s && rm -f %s",
			staging, bin.Name, staging))
		if err != nil {
			return nil, fmt.Errorf("push %s: %w", bin.Name, err)
		}
		if res.Failed() {
			return nil, fmt.Errorf("push %s: install failed: %s", bin.Name, util.OrDefault(util.FirstLine(res.Stderr), "no output"))
		}
		versions[bin.Name] = sum
	}
	return versions, nil
}

func fileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer func() { _ = f.Close() }()
	hash := sha256.New()
	if _, err := io.Copy(hash, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(hash.Sum(nil)), nil
}

// checkExecutable reports whether path exists and is executable.
func checkExecutable(path string) error {
	info, err := os.Stat(path)
	if err != nil {
		return err
	}
	if info.IsDir() {
		return fmt.Errorf("%s is a directory", path)
	}
	if info.Mode()&0o111 == 0 {
		return fmt.Errorf("%s is not executable", path)
	}
	return nil
}

// ResolveBinaries builds the push list for a run from resolved paths.
// Empty paths are skipped so callers can pass optional binaries.
func ResolveBinaries(sectoolPath, interactshPath string) ([]Binary, error) {
	var bins []Binary
	for _, b := range []struct{ name, path string }{{"sectool", sectoolPath}, {"interactsh-srv", interactshPath}} {
		if b.path == "" {
			continue
		}
		if err := checkExecutable(b.path); err != nil {
			return nil, fmt.Errorf("binary %s: %w", b.name, err)
		}
		bins = append(bins, Binary{Name: b.name, Path: b.path})
	}
	return bins, nil
}
