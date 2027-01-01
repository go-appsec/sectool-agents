package labdef

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestApplyDefaults(t *testing.T) {
	t.Parallel()

	t.Run("fills project and modes", func(t *testing.T) {
		def := &Definition{Name: "myapp"}
		ApplyDefaults(def)

		assert.Equal(t, "myapp", def.Start.Project)
		assert.Equal(t, NetIsolate, def.Network.Mode)
		assert.Equal(t, OASTInBox, def.OAST.Mode)
	})

	t.Run("open mode defaults public oast", func(t *testing.T) {
		def := &Definition{Name: "myapp", Network: NetworkConfig{Mode: NetOpen}}
		ApplyDefaults(def)

		assert.Equal(t, OASTPublic, def.OAST.Mode)
	})

	t.Run("explicit values are kept", func(t *testing.T) {
		def := &Definition{
			Start:   Start{Project: "custom"},
			Network: NetworkConfig{Mode: NetPreRun},
			OAST:    OASTConfig{Mode: OASTPublic},
		}
		ApplyDefaults(def)

		assert.Equal(t, "custom", def.Start.Project)
		assert.Equal(t, NetPreRun, def.Network.Mode)
		assert.Equal(t, OASTPublic, def.OAST.Mode)
	})

	t.Run("fills gate timeouts", func(t *testing.T) {
		def := &Definition{
			Health: []HealthGate{
				{HTTP: &HTTPGate{}},
				{Timeout: 30 * time.Second, HTTP: &HTTPGate{Status: 201, Timeout: time.Second}},
			},
		}
		ApplyDefaults(def)

		assert.Equal(t, DefaultGateTimeout, def.Health[0].Timeout)
		assert.Equal(t, DefaultHTTPStatus, def.Health[0].HTTP.Status)
		assert.Equal(t, DefaultHTTPTimeout, def.Health[0].HTTP.Timeout)
		assert.Equal(t, 30*time.Second, def.Health[1].Timeout)
		assert.Equal(t, 201, def.Health[1].HTTP.Status)
	})
}

func TestOverrideNetworkMode(t *testing.T) {
	t.Parallel()

	newDef := func() *Definition {
		def := &Definition{Name: "myapp", Network: NetworkConfig{Mode: NetIsolate}}
		ApplyDefaults(def)
		return def
	}

	t.Run("isolate labdef overridden to open", func(t *testing.T) {
		def := newDef()
		require.Equal(t, DefaultOASTMode, def.OAST.Mode)
		require.NoError(t, OverrideNetworkMode(def, NetOpen))
		assert.Equal(t, NetOpen, def.Network.Mode)
		assert.Equal(t, DefaultOpenOASTMode, def.OAST.Mode, "public OAST follows open")
	})

	t.Run("open labdef overridden to isolate", func(t *testing.T) {
		def := &Definition{Name: "myapp", Network: NetworkConfig{Mode: NetOpen}}
		ApplyDefaults(def)
		require.Equal(t, DefaultOpenOASTMode, def.OAST.Mode)
		require.NoError(t, OverrideNetworkMode(def, NetIsolate))
		assert.Equal(t, NetIsolate, def.Network.Mode)
		assert.Equal(t, DefaultOASTMode, def.OAST.Mode, "in-box OAST follows isolate")
	})

	t.Run("explicit oast mode survives override", func(t *testing.T) {
		def := newDef()
		def.OAST.Mode = DefaultOASTMode
		def.oastExplicit = true
		require.NoError(t, OverrideNetworkMode(def, NetOpen))
		assert.Equal(t, NetOpen, def.Network.Mode)
		assert.Equal(t, DefaultOASTMode, def.OAST.Mode)
	})

	t.Run("explicit public oast under isolate override rejected", func(t *testing.T) {
		def := &Definition{Name: "myapp", Network: NetworkConfig{Mode: NetOpen}}
		ApplyDefaults(def)
		def.OAST.Mode = DefaultOpenOASTMode
		def.oastExplicit = true
		err := OverrideNetworkMode(def, NetIsolate)
		require.Error(t, err, "public OAST cannot follow an isolate override")
		assert.Contains(t, err.Error(), "oast.mode")
	})
}
