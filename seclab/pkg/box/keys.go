package box

// Per-run SSH keys: generated on the host, seeded into the box through
// the cloud-init seed ISO.

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/crypto/ssh"
)

// Per-run SSH keys: generated on the host, seeded into the box through
// the cloud-init seed ISO.

// ensureRunKey loads or creates the per-run keypair under the run
// directory. The install happens through the seed on every boot
// because a fresh overlay carries only the golden image state.
func (m *Manager) ensureRunKey(runDir string) (ssh.Signer, error) {
	keyDir := filepath.Join(runDir, "keys")
	privPath := filepath.Join(keyDir, "run")
	if err := os.MkdirAll(keyDir, 0o700); err != nil {
		return nil, fmt.Errorf("run key: %w", err)
	}
	privatePEM, err := os.ReadFile(privPath)
	if err != nil {
		if !os.IsNotExist(err) {
			return nil, fmt.Errorf("run key: %w", err)
		}
		privatePEM, _, err = GenerateKeyPair()
		if err != nil {
			return nil, err
		}
		if err := os.WriteFile(privPath, privatePEM, 0o600); err != nil {
			return nil, fmt.Errorf("run key: %w", err)
		}
	}
	signer, err := LoadSigner(privatePEM)
	if err != nil {
		return nil, fmt.Errorf("run key: %w", err)
	}
	return signer, nil
}

// writeRunSeed renders the per-run seed ISO with the run public key and
// the bootcmd that formats and mounts the data disk.
func (m *Manager) writeRunSeed(ctx context.Context, b *Box) error {
	publicKey := publicKeyLine(b.runSigner)
	userData, metaData, err := BuildRunSeed(publicKey, m.cfg.RunID)
	if err != nil {
		return err
	}
	if err := writeSeedISOFiles(ctx, userData, metaData, b.disks.SeedISO); err != nil {
		return fmt.Errorf("run seed: %w", err)
	}
	return nil
}

// publicKeyLine renders the signer's authorized-key line.
func publicKeyLine(signer ssh.Signer) string {
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signer.PublicKey())))
}
