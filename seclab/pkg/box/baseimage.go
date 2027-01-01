package box

// Base image download and verification: the pinned checksum table, the
// recipe hash that keys the golden image, and the fetch itself.

import (
	"context"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
)

// baseImages pins the Debian genericcloud base image per architecture.
// The checksums are the published SHA512SUMS values for the pinned
// dated build. Updating the URL requires updating the checksum in the
// same change. The names are the dated build names Debian publishes,
// because undated aliases 404 inside a pinned build directory.
var baseImages = map[string]baseImage{
	"amd64": {
		name:     "debian-13-genericcloud-amd64-20261217-2695.qcow2",
		url:      "https://cloud.debian.org/images/cloud/trixie/20261217-2695/debian-13-genericcloud-amd64-20261217-2695.qcow2",
		checksum: "95353a3ba8480eb3560ccbb6cff82738d9d0fb066cc30fff9ce8d6978468f8cb82d5b935b8f150d3f481f33dba62be6b2236e7a79111e33569762269867a2e42",
	},
	"arm64": {
		name:     "debian-13-genericcloud-arm64-20261217-2695.qcow2",
		url:      "https://cloud.debian.org/images/cloud/trixie/20261217-2695/debian-13-genericcloud-arm64-20261217-2695.qcow2",
		checksum: "d9edec26f04bb196caa6d49e351be5b2b1e34db01cfb954b4a70da605b4c64e2128b7520c8ca25e226da2c504ca56c35df186c3ee62368aa62b5a615c283135c",
	},
}

type baseImage struct {
	name     string
	url      string
	checksum string
}

// ensureBase downloads the pinned base image when absent and always
// verifies its checksum.
func (c *BakeConfig) ensureBase(ctx context.Context, base baseImage) (string, error) {
	if err := os.MkdirAll(c.baseDir(), 0o755); err != nil {
		return "", fmt.Errorf("bake: %w", err)
	}
	if err := os.MkdirAll(c.tmpDir(), 0o755); err != nil {
		return "", fmt.Errorf("bake: %w", err)
	}
	basePath := filepath.Join(c.baseDir(), base.name)
	if _, err := os.Stat(basePath); err == nil {
		if err := verifyChecksum(basePath, base.checksum); err != nil {
			return "", fmt.Errorf("bake: cached base image: %w", err)
		}
		return basePath, nil
	}
	c.note("downloading base image %s", base.name)
	partial := filepath.Join(c.tmpDir(), base.name+".part")
	if err := downloadFile(ctx, base.url, partial); err != nil {
		_ = os.Remove(partial)
		return "", fmt.Errorf("bake: %w", err)
	}
	if err := verifyChecksum(partial, base.checksum); err != nil {
		_ = os.Remove(partial)
		return "", fmt.Errorf("bake: downloaded base image: %w", err)
	}
	if err := os.Rename(partial, basePath); err != nil {
		return "", fmt.Errorf("bake: %w", err)
	}
	return basePath, nil
}

// recipeHash covers everything a golden image depends on: the pinned
// base checksum, both seed files, the bake pipeline source hash, and
// the target arch. Changing any of them produces a new golden image
// name. The source hash is regenerated with `go generate ./pkg/box`.
func recipeHash(arch, baseChecksum, userData, metaData string) string {
	hash := sha256.New()
	for _, part := range []string{bakeSourceHash, arch, baseChecksum, userData, metaData} {
		hash.Write([]byte(part))
		hash.Write([]byte{0})
	}
	return hex.EncodeToString(hash.Sum(nil))
}
func verifyChecksum(path, want string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	var raw []byte
	switch len(want) {
	case sha256.Size * 2:
		sum := sha256.New()
		if _, err := io.Copy(sum, f); err != nil {
			return err
		}
		raw = sum.Sum(nil)
	case sha512.Size * 2:
		sum := sha512.New()
		if _, err := io.Copy(sum, f); err != nil {
			return err
		}
		raw = sum.Sum(nil)
	default:
		return fmt.Errorf("unsupported checksum length %d", len(want))
	}
	if got := hex.EncodeToString(raw); got != want {
		return fmt.Errorf("checksum mismatch: got %s, want %s", got, want)
	}
	return nil
}
func downloadFile(ctx context.Context, url, path string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return fmt.Errorf("download %s: %w", url, err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return fmt.Errorf("download %s: %w", url, err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("download %s: status %s", url, resp.Status)
	}
	out, err := os.Create(path)
	if err != nil {
		return fmt.Errorf("download %s: %w", url, err)
	}
	defer func() { _ = out.Close() }()
	if _, err := io.Copy(out, resp.Body); err != nil {
		return fmt.Errorf("download %s: %w", url, err)
	}
	return nil
}
