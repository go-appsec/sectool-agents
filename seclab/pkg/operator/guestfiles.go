package operator

// Guest file writes and the patch_file lifecycle: pre-image and
// post-image backups on the host, staged SFTP pushes, and revert.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"strings"

	"github.com/go-appsec/sectool-agents/secagent/util"
	"github.com/go-appsec/sectool-agents/seclab/pkg/runstate"
	"github.com/go-appsec/sectool-agents/seclab/pkg/shellx"
)

// guestSourceDir is the in-box source root the labdef composes from.
const guestSourceDir = "/lab/src"

// patchArgs is the patch_file payload.
type patchArgs struct {
	Path    string `json:"path"`
	Content string `json:"content"`
}

// applyPatchFile writes content to a path under /lab/src and ledger the
// mutation with the pre-patch content saved to the backup dir, so
// revert_intentional can restore it, and the post-image saved beside it,
// so re-applies after a recreate restore the patched content. Lifecycle
// changes after a patch are separate restart_service ops.
func (ex *Executor) applyPatchFile(ctx context.Context, op Request) (string, error) {
	var args patchArgs
	if err := decodeArgs(op.Args, &args); err != nil {
		return "", err
	}
	rel, err := guestSourceRel(args.Path)
	if err != nil {
		return "", err
	}
	full := guestSourceDir + "/" + rel
	entry := ex.baseEntry(op)
	entry.Scope, entry.Op, entry.Path = rel, string(OpPatchFile), full
	entry.Content, entry.Active = contentHash(args.Content), true
	// Snapshot the pre-patch file through SFTP: an existing empty file
	// yields an empty backup, a missing file records none and revert deletes
	exists, mode, err := ex.guestFileState(ctx, full)
	if err != nil {
		return "", err
	}
	if exists {
		backup, backupErr := ex.pullGuestBackup(ctx, entry.ID, full)
		if backupErr != nil {
			return "", backupErr
		}
		entry.Backup = backup
		entry.Mode = mode
	}
	after, err := ex.writeBackupSuffix(entry.ID, []byte(args.Content), ".after")
	if err != nil {
		return "", err
	}
	entry.After = after
	if err := ex.writeGuestFileMode(ctx, full, []byte(args.Content), mode); err != nil {
		return "", err
	}
	saveErr := ex.appendEntry(entry)
	return ex.warnSave("patched "+rel, saveErr), nil
}

// guestFileState reports whether the guest path exists and its octal
// mode, so the patched file keeps the original permissions.
func (ex *Executor) guestFileState(ctx context.Context, full string) (bool, string, error) {
	res, err := ex.execSudo(ctx, "test -e "+shellx.Quote(full)+" && stat -c %a "+shellx.Quote(full)+" || true")
	if err != nil {
		return false, "", fmt.Errorf("patch_file: stat %s: %w", full, err)
	}
	mode := strings.TrimSpace(res.Stdout)
	if mode == "" {
		return false, "0644", nil
	}
	return true, mode, nil
}

// pullGuestBackup pulls the pre-image of a patch through SFTP into the
// backup dir, returning the path.
func (ex *Executor) pullGuestBackup(ctx context.Context, id, full string) (string, error) {
	if ex.BackupDir == "" {
		return "", errors.New("patch_file needs a BackupDir wired for revert support")
	}
	if err := os.MkdirAll(ex.BackupDir, 0o700); err != nil {
		return "", fmt.Errorf("patch backup dir: %w", err)
	}
	tmp, err := os.CreateTemp(ex.BackupDir, ".pull-*")
	if err != nil {
		return "", fmt.Errorf("patch backup: %w", err)
	}
	tmpPath := tmp.Name()
	_ = tmp.Close()
	defer func() { _ = os.Remove(tmpPath) }()
	if err := ex.Box.PullFile(ctx, full, tmpPath); err != nil {
		return "", fmt.Errorf("patch backup: pull %s: %w", full, err)
	}
	backup := filepath.Join(ex.BackupDir, id+".before")
	if err := os.Rename(tmpPath, backup); err != nil {
		return "", fmt.Errorf("patch backup: %w", err)
	}
	return backup, nil
}

// contentHash summarizes large content as its sha256 so the ledger stays
// small. The full content lands in the patch backup.
func contentHash(content string) string {
	if len(content) <= contentInlineCap {
		return content
	}
	sum := sha256.Sum256([]byte(content))
	return "sha256:" + hex.EncodeToString(sum[:])
}

// contentInlineCap bounds the content stored verbatim in the ledger.
const contentInlineCap = 4 << 10

// writeBackupSuffix stores content under the backup dir with an id
// suffix (.before or .after) and returns the path.
func (ex *Executor) writeBackupSuffix(id string, content []byte, suffix string) (string, error) {
	if ex.BackupDir == "" {
		return "", errors.New("patch_file needs a BackupDir wired for revert support")
	}
	if err := os.MkdirAll(ex.BackupDir, 0o700); err != nil {
		return "", fmt.Errorf("patch backup dir: %w", err)
	}
	path := filepath.Join(ex.BackupDir, id+suffix)
	if err := os.WriteFile(path, content, 0o600); err != nil {
		return "", fmt.Errorf("patch backup: %w", err)
	}
	return path, nil
}

// restorePatchedFile pushes a patch entry's pre-image back or deletes
// the file when the patch created it.
func (ex *Executor) restorePatchedFile(ctx context.Context, entry runstate.Entry) error {
	if Op(entry.Op) != OpPatchFile {
		return nil
	}
	if entry.Backup == "" {
		res, err := ex.execSudo(ctx, "rm -f "+shellx.Quote(entry.Path))
		if err != nil {
			return fmt.Errorf("revert_intentional: delete %s: %w", entry.Path, err)
		}
		if res.Failed() {
			return fmt.Errorf("revert_intentional: delete %s failed", entry.Path)
		}
		return nil
	}
	content, err := os.ReadFile(entry.Backup)
	if err != nil {
		return fmt.Errorf("revert_intentional: read backup %s: %w", entry.Backup, err)
	}
	return ex.writeGuestFile(ctx, entry.Path, content)
}

// writeGuestFileMode pushes content to a guest path with an explicit
// octal mode, an empty mode keeps the default 0644. Only the file is chmodded:
// tightening the parent directory would break directory traversal.
func (ex *Executor) writeGuestFileMode(ctx context.Context, remote string, content []byte, mode string) error {
	if mode == "" {
		mode = "0644"
	}
	if _, err := ex.execSudo(ctx, "mkdir -p "+shellx.Quote(path.Dir(remote))); err != nil {
		return fmt.Errorf("prepare %s: %w", path.Dir(remote), err)
	}
	if err := ex.writeGuestFile(ctx, remote, content); err != nil {
		return err
	}
	chmod, err := ex.execSudo(ctx, "chmod "+mode+" "+shellx.Quote(remote))
	if err != nil {
		return fmt.Errorf("chmod %s: %w", remote, err)
	}
	if chmod.Failed() {
		return fmt.Errorf("chmod %s: %s", remote, util.OrDefault(util.FirstLine(chmod.Stderr, chmod.Stdout), "no output"))
	}
	return nil
}
