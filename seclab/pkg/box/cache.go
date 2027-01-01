package box

import (
	"fmt"
	"os"
	"path/filepath"
)

// DefaultCacheDir resolves the seclab cache root: $SECLAB_CACHE, or
// os.UserCacheDir()/seclab.
func DefaultCacheDir() (string, error) {
	if dir := os.Getenv("SECLAB_CACHE"); dir != "" {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return "", fmt.Errorf("cache dir %s: %w", dir, err)
		}
		return dir, nil
	}
	base, err := os.UserCacheDir()
	if err != nil {
		return "", fmt.Errorf("cache dir: %w", err)
	}
	dir := filepath.Join(base, "seclab")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", fmt.Errorf("cache dir %s: %w", dir, err)
	}
	return dir, nil
}
