package box

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"golang.org/x/crypto/ssh"
)

//go:generate go run gen_bake_source_hash.go

// Default bake timeouts. Bake pays the apt install of docker.io once,
// so its boot timeout is far larger than a per-run boot.
const (
	DefaultBakeBootTimeout     = 20 * time.Minute
	DefaultBakeShutdownTimeout = 3 * time.Minute
	DefaultBootTimeout         = 3 * time.Minute
	dockerInfoPollTimeout      = 60 * time.Second
	// dockerd answers while cloud-init is still installing packages; the
	// ruleset and dnsmasq restart only land once runcmd runs.
	firstBootRulesetTimeout = 3 * time.Minute
	bakeLockFile            = "bake.lock"
)

// BakeConfig controls golden image bake and the golden-image probe.
type BakeConfig struct {
	CacheDir    string
	MemoryMB    int
	CPUs        int
	BootTimeout time.Duration
	Progress    io.Writer
}

// GoldenImage describes a baked golden image and its pinned host key.
type GoldenImage struct {
	Path        string
	Arch        string
	Hash        string
	HostKeyPath string
}

// ProbedPath is the marker file recording a successful golden-image
// probe for this recipe hash.
func (g GoldenImage) ProbedPath() string {
	return strings.TrimSuffix(g.Path, ".qcow2") + ".probed"
}

func (c *BakeConfig) fillDefaults() error {
	if c.CacheDir == "" {
		dir, err := DefaultCacheDir()
		if err != nil {
			return err
		}
		c.CacheDir = dir
	}
	if c.MemoryMB <= 0 {
		c.MemoryMB = 2048
	}
	if c.CPUs <= 0 {
		c.CPUs = 2
	}
	if c.BootTimeout <= 0 {
		c.BootTimeout = DefaultBakeBootTimeout
	}
	return nil
}

func (c *BakeConfig) note(format string, args ...any) {
	if c.Progress != nil {
		_, _ = fmt.Fprintf(c.Progress, format+"\n", args...)
	}
}

func (c *BakeConfig) bootstrapPubKey() string {
	raw, err := os.ReadFile(filepath.Join(c.keysDir(), "bootstrap.pub"))
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(raw))
}

func (c *BakeConfig) keysDir() string   { return filepath.Join(c.CacheDir, "keys") }
func (c *BakeConfig) baseDir() string   { return filepath.Join(c.CacheDir, "base") }
func (c *BakeConfig) goldenDir() string { return filepath.Join(c.CacheDir, "golden") }
func (c *BakeConfig) tmpDir() string    { return filepath.Join(c.CacheDir, "tmp") }

// ResolveGoldenImage computes the golden image path for the current
// recipe (arch, pinned base checksum, seed content, bake source hash)
// and reports os.ErrNotExist when it has not been baked yet. A missing
// or empty pinned host key counts as not baked: a golden image without
// its key can never be SSH-pinned, so EnsureGoldenImage rebakes both.
func ResolveGoldenImage(cfg BakeConfig) (GoldenImage, error) {
	if err := cfg.fillDefaults(); err != nil {
		return GoldenImage{}, err
	}
	arch := HostArch()
	base, ok := baseImages[arch]
	if !ok {
		return GoldenImage{}, fmt.Errorf("bake: no pinned base image for arch %s", arch)
	}
	_, bootstrapPub, err := cfg.ensureBootstrapKeypair()
	if err != nil {
		return GoldenImage{}, err
	}
	userData, metaData, err := BuildBakeSeed(bootstrapPub)
	if err != nil {
		return GoldenImage{}, err
	}
	hash := recipeHash(arch, base.checksum, userData, metaData)
	golden := GoldenImage{
		Path:        filepath.Join(cfg.goldenDir(), arch+"-"+hash+".qcow2"),
		Arch:        arch,
		Hash:        hash,
		HostKeyPath: filepath.Join(cfg.keysDir(), "golden-hostkey-"+hash),
	}
	if _, err := os.Stat(golden.Path); err != nil {
		return golden, fmt.Errorf("golden image %s: %w", golden.Path, os.ErrNotExist)
	}
	info, err := os.Stat(golden.HostKeyPath)
	if err != nil || info.Size() == 0 {
		// A missing or empty key can never match a pin, so the image is
		// as unusable as if it were absent: rebake.
		return golden, fmt.Errorf("golden host key %s: %w", golden.HostKeyPath, os.ErrNotExist)
	}
	return golden, nil
}

// EnsureGoldenImage returns the golden image for the host arch, baking
// it first when missing or incomplete. Bake is idempotent: a golden
// image with a matching recipe hash is reused. A failed bake leaves
// nothing in the golden directory. Partial downloads and seeds live
// under <cache>/tmp and are removed on error.
func EnsureGoldenImage(ctx context.Context, cfg BakeConfig) (GoldenImage, error) {
	if err := cfg.fillDefaults(); err != nil {
		return GoldenImage{}, err
	}
	golden, err := ResolveGoldenImage(cfg)
	if err == nil {
		cfg.note("golden image up to date: %s", golden.Path)
		return golden, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return GoldenImage{}, err
	}
	cfg.note("golden image missing or incomplete, baking (%v)", err)
	release, err := cfg.lockBake()
	if err != nil {
		return GoldenImage{}, err
	}
	defer release()
	// Re-resolve under the lock: a concurrent process may have finished
	// the same bake while we waited.
	golden, err = ResolveGoldenImage(cfg)
	if err == nil {
		cfg.note("golden image up to date after wait: %s", golden.Path)
		return golden, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return GoldenImage{}, err
	}
	return bakeGoldenImage(ctx, cfg, golden)
}

// lockBake takes an exclusive flock on <cache>/tmp/bake.lock so two
// concurrent bakes (parallel test binaries, two seclab processes) never
// interleave keypair generation or the golden rename. The returned
// release func closes the lock file.
func (c *BakeConfig) lockBake() (func(), error) {
	if err := os.MkdirAll(c.tmpDir(), 0o755); err != nil {
		return nil, fmt.Errorf("bake: %w", err)
	}
	lockPath := filepath.Join(c.tmpDir(), bakeLockFile)
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("bake: lock: %w", err)
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		c.note("another bake is running; waiting for it to finish")
		if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
			_ = f.Close()
			return nil, fmt.Errorf("bake: lock: %w", err)
		}
	}
	return func() {
		_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
		_ = f.Close()
	}, nil
}

// bakeGoldenImage runs the full bake pipeline against a resolved but
// missing golden image.
func bakeGoldenImage(ctx context.Context, cfg BakeConfig, golden GoldenImage) (GoldenImage, error) {
	base := baseImages[HostArch()]
	if FindISOTool() == "" {
		return GoldenImage{}, errors.New("bake: no genisoimage or xorriso on PATH (install genisoimage)")
	}
	basePath, err := cfg.ensureBase(ctx, base)
	if err != nil {
		return GoldenImage{}, err
	}
	bootstrapPriv, err := os.ReadFile(filepath.Join(cfg.keysDir(), "bootstrap"))
	if err != nil {
		return GoldenImage{}, fmt.Errorf("bake: bootstrap key: %w", err)
	}
	userData, metaData, err := BuildBakeSeed(cfg.bootstrapPubKey())
	if err != nil {
		return GoldenImage{}, err
	}
	if err := os.MkdirAll(cfg.goldenDir(), 0o755); err != nil {
		return GoldenImage{}, fmt.Errorf("bake: %w", err)
	}
	workDir, err := os.MkdirTemp(cfg.tmpDir(), "bake-*")
	if err != nil {
		return GoldenImage{}, fmt.Errorf("bake: %w", err)
	}
	defer func() { _ = os.RemoveAll(workDir) }()

	cfg.note("baking golden image (this installs docker.io and takes a few minutes)")
	overlay := filepath.Join(workDir, "bake-overlay.qcow2")
	if err := CreateOverlay(ctx, basePath, overlay); err != nil {
		return GoldenImage{}, fmt.Errorf("bake: %w", err)
	}
	seedISO := filepath.Join(workDir, "seed.iso")
	if err := writeSeedISOFiles(ctx, userData, metaData, seedISO); err != nil {
		return GoldenImage{}, fmt.Errorf("bake: %w", err)
	}
	if err := cfg.bakeBoot(ctx, string(bootstrapPriv), overlay, seedISO, workDir, &golden); err != nil {
		return GoldenImage{}, err
	}

	// Flatten the modified overlay into a standalone image and move it
	// into place only on success.
	staged := filepath.Join(workDir, "golden.qcow2")
	if out, err := runQemuImg(ctx, []string{"convert", "-O", "qcow2", overlay, staged}); err != nil {
		return GoldenImage{}, fmt.Errorf("bake: flatten overlay: %w: %s", err, out)
	}
	if err := os.Rename(staged, golden.Path); err != nil {
		return GoldenImage{}, fmt.Errorf("bake: %w", err)
	}
	cfg.note("golden image baked: %s", golden.Path)
	return golden, nil
}

// bakeBoot boots the base overlay with the bake seed, waits for docker,
// captures the host key, and lets cloud-init power the VM off.
func (c *BakeConfig) bakeBoot(ctx context.Context, bootstrapPriv, bootDisk, seedISO, workDir string, golden *GoldenImage) error {
	signer, err := LoadSigner([]byte(bootstrapPriv))
	if err != nil {
		return fmt.Errorf("bake: %w", err)
	}
	alloc := NewPortAllocator()
	defer alloc.ReleaseAll()
	sshPort, err := alloc.Allocate(ctx)
	if err != nil {
		return fmt.Errorf("bake: %w", err)
	}
	// Release the held socket so QEMU's hostfwd bind does not hit EADDRINUSE.
	releasePorts(alloc, sshPort, nil)
	pidFile := filepath.Join(workDir, "qemu.pid")
	serialLog := filepath.Join(workDir, "serial.log")
	pid, err := LaunchQEMU(ctx, LaunchConfig{
		Arch:      golden.Arch,
		MemoryMB:  c.MemoryMB,
		CPUs:      c.CPUs,
		BootDisk:  bootDisk,
		SeedISO:   seedISO,
		SSHPort:   sshPort,
		SerialLog: serialLog,
		PIDFile:   pidFile,
		RunID:     "bake",
		BoxName:   "bake",
	})
	if err != nil {
		return fmt.Errorf("bake: %w", err)
	}
	// Every failure after launch stops the VM so nothing leaks.
	defer StopQEMU(context.WithoutCancel(ctx), pid)
	stopTouch := make(chan struct{})
	defer close(stopTouch)
	_ = touchBakeProbeHeartbeat(c.tmpDir(), "bake")
	startBakeProbeHeartbeat(c.tmpDir(), "bake", stopTouch)
	// Host key is generated inside the image so it cannot be pinned
	// yet. Trust rests on the checksum-pinned base and the loopback
	// port.
	client, err := waitForSSH(ctx, pid, sshPort, signer, nil, ssh.InsecureIgnoreHostKey(), c.BootTimeout, serialLog)
	if err != nil {
		return fmt.Errorf("bake: %w", err)
	}
	defer client.close()
	if err := waitDockerInfo(ctx, client, c.BootTimeout); err != nil {
		return fmt.Errorf("bake: %w", err)
	}
	// The first-boot ruleset must be live before the bake is declared
	// done. A bake that only proves docker misses it.
	if err := waitFirstBootRuleset(ctx, client, firstBootRulesetTimeout); err != nil {
		return fmt.Errorf("bake: %w", err)
	}
	if err := waitDnsmasq(ctx, client, firstBootRulesetTimeout); err != nil {
		return fmt.Errorf("bake: %w", err)
	}
	if err := waitDockerCompose(ctx, client, firstBootRulesetTimeout); err != nil {
		return fmt.Errorf("bake: %w", err)
	}
	pub, err := execStdout(ctx, client, "cat /etc/ssh/ssh_host_ed25519_key.pub")
	if err != nil {
		return fmt.Errorf("bake: read host key: %w", err)
	}
	if err := os.MkdirAll(c.keysDir(), 0o700); err != nil {
		return fmt.Errorf("bake: %w", err)
	}
	// Temp+rename so a torn key is never visible. A key left without
	// its image is inert because ResolveGoldenImage checks the image
	// first.
	if err := os.WriteFile(golden.HostKeyPath+".tmp", []byte(strings.TrimSpace(pub)), 0o600); err != nil {
		return fmt.Errorf("bake: store host key: %w", err)
	}
	if err := os.Rename(golden.HostKeyPath+".tmp", golden.HostKeyPath); err != nil {
		return fmt.Errorf("bake: store host key: %w", err)
	}
	c.note("captured golden host key, waiting for shutdown")
	if err := waitQEMUExit(ctx, pid, DefaultBakeShutdownTimeout); err != nil {
		// cloud-init power_state may have been missed, force it.
		shutdown, execErr := execResult(ctx, client, "sudo -n poweroff")
		if execErr != nil || shutdown.Failed() {
			return fmt.Errorf("bake: vm did not power off: %w", err)
		}
		if waitErr := waitQEMUExit(ctx, pid, DefaultBakeShutdownTimeout); waitErr != nil {
			return fmt.Errorf("bake: %w", waitErr)
		}
	}
	return nil
}

// ensureBootstrapKeypair returns the bake keypair, generating it into
// <cache>/keys/bootstrap when absent. A missing, empty, or mismatched
// public file is repaired by deriving the public half from the private
// key, so a torn or stale .pub can never pin the wrong key.
func (c *BakeConfig) ensureBootstrapKeypair() (privatePEM, publicKey string, err error) {
	if err := os.MkdirAll(c.keysDir(), 0o700); err != nil {
		return "", "", fmt.Errorf("bake: %w", err)
	}
	privPath := filepath.Join(c.keysDir(), "bootstrap")
	pubPath := privPath + ".pub"
	raw, err := os.ReadFile(privPath)
	if errors.Is(err, os.ErrNotExist) {
		var generated []byte
		var public string
		generated, public, err = GenerateKeyPair()
		if err != nil {
			return "", "", fmt.Errorf("bake: %w", err)
		}
		if err := writeKeyFile(privPath, generated, 0o600); err != nil {
			return "", "", fmt.Errorf("bake: %w", err)
		}
		if err := writeKeyFile(pubPath, []byte(public+"\n"), 0o644); err != nil {
			return "", "", fmt.Errorf("bake: %w", err)
		}
		return string(generated), public, nil
	}
	if err != nil {
		return "", "", fmt.Errorf("bake: %w", err)
	}
	privatePEM = string(raw)
	signer, err := LoadSigner(raw)
	if err != nil {
		return "", "", fmt.Errorf("bake: bootstrap keypair at %s is unusable: %w", privPath, err)
	}
	publicKey = strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signer.PublicKey())))
	publicRaw, err := os.ReadFile(pubPath)
	if err == nil && strings.TrimSpace(string(publicRaw)) == publicKey {
		return privatePEM, publicKey, nil
	}
	if err := writeKeyFile(pubPath, []byte(publicKey+"\n"), 0o644); err != nil {
		return "", "", fmt.Errorf("bake: %w", err)
	}
	return privatePEM, publicKey, nil
}

// writeKeyFile writes a key file through temp+rename so a concurrent
// reader never sees a torn key. The temp name is unique per call so
// two processes cannot clobber each other.
func writeKeyFile(path string, content []byte, mode os.FileMode) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".key-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	defer func() { _ = os.Remove(tmpPath) }()
	if _, err := tmp.Write(content); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmpPath, mode); err != nil {
		return err
	}
	return os.Rename(tmpPath, path)
}

// writeSeedISOFiles renders user-data and meta-data into an ISO.
func writeSeedISOFiles(ctx context.Context, userData, metaData, isoPath string) error {
	return WriteSeedISO(ctx, isoPath, []seedFile{
		{Name: "user-data", Content: userData},
		{Name: "meta-data", Content: metaData},
	})
}
