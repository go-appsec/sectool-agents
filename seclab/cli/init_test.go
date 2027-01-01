package cli

import (
	"testing"

	"github.com/go-appsec/sectool-agents/seclab/pkg/labdef"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestMainInit(t *testing.T) {
	t.Run("missing model exits two", func(t *testing.T) {
		assert.Equal(t, 2, Main([]string{"init"}))
	})

	t.Run("rejects extra positionals", func(t *testing.T) {
		assert.Equal(t, 2, Main([]string{"init", "a", "b", "--model", "x"}))
	})

	t.Run("missing instructions file exits two", func(t *testing.T) {
		assert.Equal(t, 2, Main([]string{"init", "--model", "x", "--instructions", "/nonexistent/nope.md"}))
	})
}

func TestBootFingerprints(t *testing.T) {
	t.Parallel()

	t.Run("allow is sorted", func(t *testing.T) {
		def := &labdef.Definition{Network: labdef.NetworkConfig{Allow: []string{"192.168.0.0/16", "10.0.0.0/8"}}}
		assert.Equal(t, "10.0.0.0/8,192.168.0.0/16", bootAllowFingerprint(def))
	})

	t.Run("allow order independent", func(t *testing.T) {
		a := &labdef.Definition{Network: labdef.NetworkConfig{Allow: []string{"10.0.0.0/8", "192.168.0.0/16"}}}
		b := &labdef.Definition{Network: labdef.NetworkConfig{Allow: []string{"192.168.0.0/16", "10.0.0.0/8"}}}
		assert.Equal(t, bootAllowFingerprint(a), bootAllowFingerprint(b))
	})

	t.Run("empty allow is blank", func(t *testing.T) {
		assert.Empty(t, bootAllowFingerprint(&labdef.Definition{}))
	})

	t.Run("publish normalizes proto", func(t *testing.T) {
		def := &labdef.Definition{Publish: []string{"app:53", "dns:53/udp"}}
		assert.Equal(t, "app:53/tcp,dns:53/udp", bootPublishFingerprint(def))
	})

	t.Run("publish order independent", func(t *testing.T) {
		a := &labdef.Definition{Publish: []string{"app:53", "dns:53/udp"}}
		b := &labdef.Definition{Publish: []string{"dns:53/udp", "app:53"}}
		assert.Equal(t, bootPublishFingerprint(a), bootPublishFingerprint(b))
	})

	t.Run("empty publish is blank", func(t *testing.T) {
		assert.Empty(t, bootPublishFingerprint(&labdef.Definition{}))
	})

	t.Run("allow drift changes fingerprint", func(t *testing.T) {
		base := &labdef.Definition{Network: labdef.NetworkConfig{Allow: []string{"10.0.0.0/8"}}}
		drifted := &labdef.Definition{Network: labdef.NetworkConfig{Allow: []string{"10.0.0.0/8", "192.168.0.0/16"}}}
		assert.NotEqual(t, bootAllowFingerprint(base), bootAllowFingerprint(drifted))
	})

	t.Run("publish drift changes fingerprint", func(t *testing.T) {
		base := &labdef.Definition{Publish: []string{"app:53"}}
		drifted := &labdef.Definition{Publish: []string{"api:53"}}
		assert.NotEqual(t, bootPublishFingerprint(base), bootPublishFingerprint(drifted))
	})
}

func TestInitApprovalsFlag(t *testing.T) {
	t.Run("off without trust exits two", func(t *testing.T) {
		assert.Equal(t, 2, Main([]string{"init", "--model", "x", "--approvals", "off"}))
	})

	t.Run("unknown value exits two", func(t *testing.T) {
		assert.Equal(t, 2, Main([]string{"init", "--model", "x", "--approvals", "maybe"}))
	})

	t.Run("off with trust parses", func(t *testing.T) {
		f, _, ok := parseInitFlags([]string{"--model", "x", "--approvals", "off", "--i-trust-author-commands", "."})
		require.True(t, ok)
		assert.Equal(t, "off", f.approvals)
		assert.True(t, f.trustCommands)
	})

	t.Run("flags after the dir", func(t *testing.T) {
		f, fs, ok := parseInitFlags([]string{".", "--instructions", "notes.md", "--model", "m"})
		require.True(t, ok)
		assert.Equal(t, "m", f.model)
		assert.Equal(t, "notes.md", f.instructions)
		assert.Equal(t, ".", fs.Arg(0))
	})
}
