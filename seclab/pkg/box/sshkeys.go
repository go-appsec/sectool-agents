package box

// Host keys and dial configuration for the box control channel: the
// run keypair, the pinned host key, and the dialer.

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"net"
	"os"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

// GenerateKeyPair produces an ed25519 keypair as a PEM private key and
// an authorized_keys public line.
func GenerateKeyPair() (privatePEM []byte, publicLine string, err error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, "", fmt.Errorf("generate keypair: %w", err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, "", fmt.Errorf("generate keypair: %w", err)
	}
	privatePEM = pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	public, err := ssh.NewPublicKey(pub)
	if err != nil {
		return nil, "", fmt.Errorf("generate keypair: %w", err)
	}
	return privatePEM, strings.TrimSpace(string(ssh.MarshalAuthorizedKey(public))), nil
}

// LoadSigner parses a PEM private key into an ssh signer.
func LoadSigner(privatePEM []byte) (ssh.Signer, error) {
	signer, err := ssh.ParsePrivateKey(privatePEM)
	if err != nil {
		return nil, fmt.Errorf("parse private key: %w", err)
	}
	return signer, nil
}

// LoadPinnedHostKey reads an authorized_keys style public key line and
// returns the key to pin SSH against. There is no TOFU prompt
// path anywhere in seclab.
func LoadPinnedHostKey(path string) (ssh.PublicKey, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("load host key: %w", err)
	}
	line := strings.TrimSpace(string(raw))
	if line == "" {
		return nil, fmt.Errorf("load host key %s: empty", path)
	}
	key, _, _, _, err := ssh.ParseAuthorizedKey([]byte(line))
	if err != nil {
		return nil, fmt.Errorf("load host key %s: %w", path, err)
	}
	return key, nil
}

// pinHostKeyCallback rejects any host key that does not match the
// pinned golden image key.
func pinHostKeyCallback(pinned ssh.PublicKey) ssh.HostKeyCallback {
	return func(_ string, _ net.Addr, key ssh.PublicKey) error {
		if bytes.Equal(key.Marshal(), pinned.Marshal()) {
			return nil
		}
		return fmt.Errorf("ssh host key mismatch: got %s %x, want the pinned golden image key", key.Type(), key.Marshal())
	}
}

// hostKeyMismatch reports whether a dial error is a host-key or auth
// rejection. x/crypto wraps the callback error with "ssh: handshake
// failed", so the wrapped text still matches. Both are fatal since
// retrying cannot fix them, so waitForSSH aborts
// instead of polling.
func hostKeyMismatch(err error) bool {
	msg := err.Error()
	return strings.Contains(msg, "host key") || strings.Contains(msg, "unable to authenticate")
}

// sshDialConfig is everything needed to open one SSH connection.
type sshDialConfig struct {
	host      string
	port      int
	user      string
	signer    ssh.Signer
	hostKeyCb ssh.HostKeyCallback
	// pinned, when set, restricts HostKeyAlgorithms to the pinned key's
	// type so a server presenting any other key fails the handshake
	// instead of the callback.
	pinned ssh.PublicKey
	// onHandshakeKey observes every host key the callback sees. Test hook.
	onHandshakeKey func(keyType string)
	// keepaliveInterval overrides the default probe interval. Test hook.
	keepaliveInterval time.Duration
}

func dialSSH(cfg sshDialConfig) (*sshClient, error) {
	client, err := ssh.Dial("tcp", cfg.addr(), cfg.clientConfig())
	if err != nil {
		return nil, fmt.Errorf("ssh %s: %w", cfg.addr(), err)
	}
	interval := cfg.keepaliveInterval
	if interval <= 0 {
		interval = keepaliveInterval
	}
	c := &sshClient{cfg: cfg, client: client, keepaliveInterval: interval, stoppedCh: make(chan struct{})}
	c.startKeepalive()
	return c, nil
}
