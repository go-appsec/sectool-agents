package box

// SFTP file transfer between the host and the box: path validation on
// both sides and a size cap on pulls.

import (
	"context"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"time"
)

// SFTP file transfer between the host and the box: path validation on
// both sides and a size cap on pulls.

// PushFile copies a host file to a guest path over SFTP. Remote parent
// directories are created as needed. The transfer honors ctx and, for
// the large image seeds, reports progress periodically so a multi-minute
// push is not mistaken for a hang.
func (b *Box) PushFile(ctx context.Context, local, remote string, mode uint32) error {
	if !strings.HasPrefix(remote, "/") {
		return fmt.Errorf("push: remote path %q must be absolute", remote)
	}
	if slices.Contains(strings.Split(remote, "/"), "..") {
		return fmt.Errorf("push: remote path %q escapes the root", remote)
	}
	client, err := b.currentClient()
	if err != nil {
		return err
	}
	sftpClient, err := client.sftpClient()
	if err != nil {
		return err
	}
	defer func() { _ = sftpClient.Close() }()
	src, err := os.Open(local)
	if err != nil {
		return fmt.Errorf("push: %w", err)
	}
	defer func() { _ = src.Close() }()
	total := int64(-1)
	if info, err := src.Stat(); err == nil {
		total = info.Size()
	}
	if err := sftpClient.MkdirAll(path.Dir(remote)); err != nil {
		return fmt.Errorf("push: %w", err)
	}
	dst, err := sftpClient.OpenFile(remote, os.O_WRONLY|os.O_CREATE|os.O_TRUNC)
	if err != nil {
		return fmt.Errorf("push: %w", err)
	}
	defer func() { _ = dst.Close() }()
	if err := copyWithProgress(ctx, b.progress, src, dst, "push "+path.Base(remote), total); err != nil {
		return err
	}
	return sftpClient.Chmod(remote, os.FileMode(mode))
}

// pushProgressEvery is how often a long push reports bytes transferred.
var pushProgressEvery = 30 * time.Second

// copyWithProgress copies src into dst in the background so a stalled
// transfer honors ctx, printing a progress line every pushProgressEvery
// once the copy has run that long. Closing dst on cancellation fails
// the in-flight write, which ends the copy goroutine.
func copyWithProgress(ctx context.Context, progress io.Writer, src io.Reader, dst io.WriteCloser, label string, total int64) error {
	counted := &countingReader{r: src}
	copyErr := make(chan error, 1)
	go func() {
		_, err := io.Copy(dst, counted)
		copyErr <- err
	}()
	ticker := time.NewTicker(pushProgressEvery)
	defer ticker.Stop()
	for {
		select {
		case err := <-copyErr:
			if err != nil {
				return fmt.Errorf("%s: %w", label, err)
			}
			return nil
		case <-ctx.Done():
			_ = dst.Close()
			return ctx.Err()
		case <-ticker.C:
			if progress != nil {
				_, _ = fmt.Fprintf(progress, "%s: %s / %s\n", label, humanBytes(counted.n.Load()), humanBytes(total))
			}
		}
	}
}

// countingReader counts bytes read across the copy.
type countingReader struct {
	r io.Reader
	n atomic.Int64
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n.Add(int64(n))
	return n, err
}

// humanBytes renders a byte count for progress lines; a negative total
// is unknown.
func humanBytes(n int64) string {
	if n < 0 {
		return "?"
	}
	switch {
	case n >= 1<<30:
		return fmt.Sprintf("%.1f GiB", float64(n)/(1<<30))
	case n >= 1<<20:
		return fmt.Sprintf("%.1f MiB", float64(n)/(1<<20))
	default:
		return fmt.Sprintf("%d KiB", n>>10)
	}
}

// PullFile copies a guest file to a host path. Guest-chosen paths go
// through sanitizeGuestPath before any guest read. The local
// path must be absolute with no .. component before any host write.
// Only regular files pull, the transfer honors ctx, and the size is
// capped at maxPullBytes.
func (b *Box) PullFile(ctx context.Context, remote, local string) error {
	clean, err := validateLocalPath(local)
	if err != nil {
		return err
	}
	client, err := b.currentClient()
	if err != nil {
		return err
	}
	sftpClient, err := client.sftpClient()
	if err != nil {
		return err
	}
	defer func() { _ = sftpClient.Close() }()
	guestPath, err := sanitizeGuestPath(sftpClient, remote)
	if err != nil {
		return err
	}
	info, err := sftpClient.Lstat(guestPath)
	if err != nil {
		return fmt.Errorf("pull: %w", err)
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("pull: %s is not a regular file", guestPath)
	}
	src, err := sftpClient.Open(guestPath)
	if err != nil {
		return fmt.Errorf("pull: %w", err)
	}
	defer func() { _ = src.Close() }()
	if err := os.MkdirAll(filepath.Dir(clean), 0o755); err != nil {
		return fmt.Errorf("pull: %w", err)
	}
	dst, err := os.OpenFile(clean, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return fmt.Errorf("pull: %w", err)
	}
	defer func() { _ = dst.Close() }()
	copyErr := make(chan error, 1)
	var copied int64
	go func() {
		var cerr error
		copied, cerr = io.Copy(dst, io.LimitReader(src, maxPullBytes+1))
		copyErr <- cerr
	}()
	select {
	case err := <-copyErr:
		if err != nil {
			return fmt.Errorf("pull: %w", err)
		}
	case <-ctx.Done():
		_ = src.Close()
		return ctx.Err()
	}
	if copied > maxPullBytes {
		return fmt.Errorf("pull: %s exceeds the %d byte cap", guestPath, maxPullBytes)
	}
	return nil
}

// writeRemoteFile writes in-memory content to a guest path over SFTP.
func (b *Box) writeRemoteFile(ctx context.Context, remote string, content []byte, mode uint32) error {
	client, err := b.currentClient()
	if err != nil {
		return err
	}
	sftpClient, err := client.sftpClient()
	if err != nil {
		return err
	}
	defer func() { _ = sftpClient.Close() }()
	dst, err := sftpClient.OpenFile(remote, os.O_WRONLY|os.O_CREATE|os.O_TRUNC)
	if err != nil {
		return fmt.Errorf("write %s: %w", remote, err)
	}
	defer func() { _ = dst.Close() }()
	if _, err := dst.Write(content); err != nil {
		return fmt.Errorf("write %s: %w", remote, err)
	}
	return sftpClient.Chmod(remote, os.FileMode(mode))
}

// validateLocalPath enforces the D18 host-side rules for a pull
// destination: absolute, no .. component, checked on the raw path
// because Clean would silently resolve the escape. Callers pass
// absolute evidence paths.
func validateLocalPath(local string) (string, error) {
	if !filepath.IsAbs(local) {
		return "", fmt.Errorf("pull: local path %q must be absolute", local)
	}
	if slices.Contains(strings.Split(filepath.ToSlash(local), "/"), "..") {
		return "", fmt.Errorf("pull: local path %q escapes the root", local)
	}
	return filepath.Clean(local), nil
}

// maxPullBytes caps one host-bound file transfer.
const maxPullBytes = 1 << 30
