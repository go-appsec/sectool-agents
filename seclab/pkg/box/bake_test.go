package box

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh"
)

func TestRecipeHash(t *testing.T) {
	t.Parallel()

	t.Run("stable for identical input", func(t *testing.T) {
		first := recipeHash("amd64", "cs", "user", "meta")
		second := recipeHash("amd64", "cs", "user", "meta")
		assert.Equal(t, first, second)
	})

	t.Run("changes with any component", func(t *testing.T) {
		base := recipeHash("amd64", "cs", "user", "meta")
		assert.NotEqual(t, base, recipeHash("arm64", "cs", "user", "meta"))
		assert.NotEqual(t, base, recipeHash("amd64", "cs2", "user", "meta"))
		assert.NotEqual(t, base, recipeHash("amd64", "cs", "user2", "meta"))
		assert.NotEqual(t, base, recipeHash("amd64", "cs", "user", "meta2"))
	})

	t.Run("hash length is sha256 hex", func(t *testing.T) {
		assert.Len(t, recipeHash("amd64", "cs", "user", "meta"), 64)
	})
}

func TestEnsureBootstrapKeypair(t *testing.T) {
	t.Parallel()

	t.Run("generates when absent", func(t *testing.T) {
		cfg := BakeConfig{CacheDir: t.TempDir()}
		privatePEM, public, err := cfg.ensureBootstrapKeypair()
		require.NoError(t, err)
		assert.NotEmpty(t, privatePEM)
		assert.Contains(t, public, "ssh-ed25519 ")

		_, err = os.Stat(filepath.Join(cfg.keysDir(), "bootstrap"))
		require.NoError(t, err)
		_, err = os.Stat(filepath.Join(cfg.keysDir(), "bootstrap.pub"))
		require.NoError(t, err)
	})

	t.Run("reuses existing keypair", func(t *testing.T) {
		cfg := BakeConfig{CacheDir: t.TempDir()}
		first, firstPub, err := cfg.ensureBootstrapKeypair()
		require.NoError(t, err)
		second, secondPub, err := cfg.ensureBootstrapKeypair()
		require.NoError(t, err)
		assert.Equal(t, first, second)
		assert.Equal(t, firstPub, secondPub)
	})

	t.Run("repairs missing public half", func(t *testing.T) {
		cfg := BakeConfig{CacheDir: t.TempDir()}
		first, firstPub, err := cfg.ensureBootstrapKeypair()
		require.NoError(t, err)
		require.NoError(t, os.Remove(filepath.Join(cfg.keysDir(), "bootstrap.pub")))

		_, secondPub, err := cfg.ensureBootstrapKeypair()
		require.NoError(t, err)
		assert.Equal(t, firstPub, secondPub)
		assert.NotEmpty(t, first)
	})

	t.Run("fails on corrupt private key", func(t *testing.T) {
		cfg := BakeConfig{CacheDir: t.TempDir()}
		require.NoError(t, os.MkdirAll(cfg.keysDir(), 0o700))
		require.NoError(t, os.WriteFile(filepath.Join(cfg.keysDir(), "bootstrap"), []byte("junk"), 0o600))
		_, _, err := cfg.ensureBootstrapKeypair()
		assert.Error(t, err)
	})
}

func TestResolveGoldenImage(t *testing.T) {
	t.Parallel()

	cfg := BakeConfig{CacheDir: t.TempDir()}
	_, err := ResolveGoldenImage(cfg)
	require.ErrorIs(t, err, os.ErrNotExist)

	// Create the resolved path. The host key is still missing and a
	// missing key counts as not baked, so EnsureGoldenImage can recover.
	golden, err := ResolveGoldenImage(cfg)
	require.ErrorIs(t, err, os.ErrNotExist)
	require.NoError(t, os.MkdirAll(cfg.goldenDir(), 0o755))
	require.NoError(t, os.WriteFile(golden.Path, []byte("fake"), 0o644))

	_, err = ResolveGoldenImage(cfg)
	require.ErrorIs(t, err, os.ErrNotExist)

	// An empty host key is just as unusable as a missing one.
	require.NoError(t, os.MkdirAll(cfg.keysDir(), 0o700))
	require.NoError(t, os.WriteFile(golden.HostKeyPath, []byte(""), 0o600))
	_, err = ResolveGoldenImage(cfg)
	require.ErrorIs(t, err, os.ErrNotExist)

	require.NoError(t, os.WriteFile(golden.HostKeyPath, []byte("ssh-ed25519 AAAA root@baked\n"), 0o600))
	resolved, err := ResolveGoldenImage(cfg)
	require.NoError(t, err)
	assert.Equal(t, golden.Path, resolved.Path)
	assert.Equal(t, HostArch(), resolved.Arch)
	assert.Contains(t, resolved.HostKeyPath, "golden-hostkey-"+resolved.Hash)
}

func TestVerifyChecksum(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "data")
	require.NoError(t, os.WriteFile(path, []byte("payload"), 0o644))

	t.Run("sha256 match", func(t *testing.T) {
		const sum = "239f59ed55e737c77147cf55ad0c1b030b6d7ee748a7426952f9b852d5a935e5"
		assert.NoError(t, verifyChecksum(path, sum))
	})

	t.Run("mismatch fails", func(t *testing.T) {
		const sum = "0000000000000000000000000000000000000000000000000000000000000000"
		assert.Error(t, verifyChecksum(path, sum))
	})

	t.Run("unsupported length fails", func(t *testing.T) {
		assert.Error(t, verifyChecksum(path, "abc"))
	})
}

func TestSerialTail(t *testing.T) {
	t.Parallel()

	t.Run("missing log", func(t *testing.T) {
		assert.Equal(t, "no serial log", serialTail(filepath.Join(t.TempDir(), "none.log")))
	})

	t.Run("returns last lines", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "serial.log")
		content := "l1\nl2\nl3"
		require.NoError(t, os.WriteFile(path, []byte(content), 0o644))
		tail := serialTail(path)
		assert.Contains(t, tail, "l2")
		assert.Contains(t, tail, "l3")
	})
}

func TestGoldenImageProbedPath(t *testing.T) {
	t.Parallel()

	g := GoldenImage{Path: "/cache/golden/amd64-abc.qcow2"}
	assert.Equal(t, "/cache/golden/amd64-abc.probed", g.ProbedPath())
}

func TestBakeSourceHashMatchesDisk(t *testing.T) {
	t.Parallel()

	// Fails when bake_source_hash.go is stale, a forgotten go generate never ships.
	hash := sha256.New()
	for _, name := range []string{"bake.go", "seed.go", "netpolicy.go", "qemu.go", "disks.go"} {
		raw, err := os.ReadFile(name)
		require.NoError(t, err)
		_, _ = fmt.Fprintf(hash, "%s\x00", name)
		hash.Write(raw)
		hash.Write([]byte{0})
	}
	assert.Equal(t, bakeSourceHash, hex.EncodeToString(hash.Sum(nil)),
		"bake_source_hash.go is stale; run go generate ./pkg/box")
}

func TestWaitForSSHFailFast(t *testing.T) {
	t.Parallel()

	newSigner := func(t *testing.T) ssh.Signer {
		t.Helper()
		privatePEM, _, err := GenerateKeyPair()
		require.NoError(t, err)
		signer, err := LoadSigner(privatePEM)
		require.NoError(t, err)
		return signer
	}

	t.Run("host key mismatch aborts immediately", func(t *testing.T) {
		srv := newSSHTestServer(t)
		srv.serve(t)
		otherPrivate, _, err := GenerateKeyPair()
		require.NoError(t, err)
		otherSigner, err := LoadSigner(otherPrivate)
		require.NoError(t, err)

		start := time.Now()
		_, err = waitForSSH(t.Context(), os.Getpid(), srv.port(), newSigner(t), nil,
			pinHostKeyCallback(otherSigner.PublicKey()), 30*time.Second, "unused.log")
		require.Error(t, err)
		assert.Contains(t, err.Error(), "host key mismatch")
		assert.Less(t, time.Since(start), 5*time.Second, "a host key rejection must not poll")
	})

	t.Run("timeout carries last dial error", func(t *testing.T) {
		// Bind and close a port so dialing fails fast with connection
		// refused while the pid stays alive.
		listenerConfig := net.ListenConfig{}
		listener, err := listenerConfig.Listen(t.Context(), "tcp4", "127.0.0.1:0")
		require.NoError(t, err)
		port := listener.Addr().(*net.TCPAddr).Port
		require.NoError(t, listener.Close())

		_, err = waitForSSH(t.Context(), os.Getpid(), port, newSigner(t), nil,
			ssh.InsecureIgnoreHostKey(), 1*time.Second, "unused.log")
		require.Error(t, err)
		assert.Contains(t, err.Error(), "not up within 1s")
		assert.Contains(t, err.Error(), "last error")
	})

	t.Run("pinned algorithm restricts negotiation", func(t *testing.T) {
		srv := newSSHTestServer(t)
		srv.serve(t)
		client, err := waitForSSH(t.Context(), os.Getpid(), srv.port(), newSigner(t),
			pinnedServerKey(t, srv), pinHostKeyCallback(pinnedServerKey(t, srv)), 10*time.Second, "unused.log")
		require.NoError(t, err)
		t.Cleanup(client.close)
		res, err := client.Exec(t.Context(), "ok", "", "")
		require.NoError(t, err)
		assert.Equal(t, "ok", res.Stdout)
	})
}

func TestEnsureBootstrapKeypairRepairsPub(t *testing.T) {
	t.Parallel()

	cfg := BakeConfig{CacheDir: t.TempDir()}
	_, firstPub, err := cfg.ensureBootstrapKeypair()
	require.NoError(t, err)
	pubPath := filepath.Join(cfg.keysDir(), "bootstrap.pub")
	require.NoError(t, os.WriteFile(pubPath, []byte("ssh-ed25519 AAAA garbage\n"), 0o644))

	_, secondPub, err := cfg.ensureBootstrapKeypair()
	require.NoError(t, err)
	assert.Equal(t, firstPub, secondPub)
	raw, err := os.ReadFile(pubPath)
	require.NoError(t, err)
	assert.Equal(t, firstPub+"\n", string(raw))
}

func TestLaunchReleasesPortBeforeQEMU(t *testing.T) {
	t.Parallel()

	// Inject a held listener directly so the test does not race the other
	// parallel allocators for ephemeral ports.
	var listenerConfig net.ListenConfig
	listener, err := listenerConfig.Listen(t.Context(), "tcp4", "127.0.0.1:0")
	require.NoError(t, err)
	port := listener.Addr().(*net.TCPAddr).Port

	alloc := NewPortAllocator()
	alloc.mu.Lock()
	alloc.held[port] = listener
	alloc.mu.Unlock()

	releasePorts(alloc, port, nil)

	alloc.mu.Lock()
	_, held := alloc.held[port]
	alloc.mu.Unlock()
	assert.False(t, held, "releasePorts must drop the held socket")
}
