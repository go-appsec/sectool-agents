// Package kvmtest gates the KVM integration suites behind SECLAB_KVM_TEST
// and resolves the shared golden-image cache they boot from. It imports
// nothing from box, so box's own internal tests can use it.
package kvmtest

import (
	"os"
	"path/filepath"
	"testing"
)

// KVMTestEnv is the environment variable that enables the KVM
// integration suite.
const KVMTestEnv = "SECLAB_KVM_TEST"

// KVMCacheEnv overrides the shared cache directory.
const KVMCacheEnv = "SECLAB_KVM_TEST_CACHE"

// KVMCacheEnabled reports whether the KVM integration suite may run.
func KVMCacheEnabled() bool {
	return os.Getenv(KVMTestEnv) == "1"
}

// KVMCacheDir resolves the shared golden-image cache directory: the
// value of SECLAB_KVM_TEST_CACHE, or <user cache dir>/seclab/kvmtest.
// The golden image is content-addressed by recipe hash, so one cache
// is safe to reuse across tests, packages, and runs.
func KVMCacheDir() string {
	if dir := os.Getenv(KVMCacheEnv); dir != "" {
		return dir
	}
	base, err := os.UserCacheDir()
	if err != nil {
		return filepath.Join(os.TempDir(), "seclab-kvmtest")
	}
	return filepath.Join(base, "seclab", "kvmtest")
}

// KVMCache returns the shared golden-image cache directory for
// integration tests. It skips the test unless SECLAB_KVM_TEST=1. The
// directory is deliberately not a t.TempDir: the point is reuse across
// tests and runs. Run directories and other isolated state keep using
// t.TempDir.
func KVMCache(t *testing.T) string {
	t.Helper()
	if !KVMCacheEnabled() {
		t.Skipf("set %s=1", KVMTestEnv)
	}
	return KVMCacheDir()
}
