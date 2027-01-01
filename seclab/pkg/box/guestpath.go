package box

// Guest path validation for SFTP transfers: absolute, traversal-free,
// and symlink-resolved inside the box.

import (
	"fmt"
	"io/fs"
	"path"
	"slices"
	"strings"

	"github.com/pkg/sftp"
)

// sanitizeGuestPath enforces the pull rules: absolute path, no ..
// components, and no symlink traversal at any component.
func sanitizeGuestPath(client *sftp.Client, raw string) (string, error) {
	clean, err := validateGuestPath(raw)
	if err != nil {
		return "", err
	}
	prefix := ""
	for _, component := range strings.Split(strings.TrimPrefix(clean, "/"), "/") {
		prefix += "/" + component
		info, err := client.Lstat(prefix)
		if err != nil {
			return "", fmt.Errorf("guest path %s: %w", clean, err)
		}
		if info.Mode()&fs.ModeSymlink != 0 {
			return "", fmt.Errorf("guest path %s: symlink component %q is not allowed", clean, component)
		}
	}
	return clean, nil
}

// validateGuestPath checks the pull path is absolute, has no ..
// components, and is not the root, returning the cleaned path. The
// traversal check inspects the raw path because Clean would silently
// resolve the escape.
func validateGuestPath(raw string) (string, error) {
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
