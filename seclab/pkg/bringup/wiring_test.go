package bringup

import (
	"testing"

	"github.com/go-appsec/sectool-agents/seclab/pkg/box"
	"github.com/go-appsec/sectool-agents/seclab/pkg/labdef"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestPublishMappings(t *testing.T) {
	t.Parallel()

	defFor := func(publish ...string) *labdef.Definition {
		def := testDefinition()
		def.Publish = publish
		labdef.ApplyDefaults(def)
		return def
	}

	t.Run("single entry keys by port", func(t *testing.T) {
		mappings, err := PublishMappings([]box.PublishedPort{{Host: 18080, Guest: 8080}}, defFor("app:8080"))
		require.NoError(t, err)
		require.Len(t, mappings, 1)
		assert.Equal(t, 18080, mappings[0].HostPort)
		assert.Equal(t, 8080, mappings[0].GuestPort)
	})

	t.Run("same port tcp and udp get distinct hosts", func(t *testing.T) {
		mappings, err := PublishMappings([]box.PublishedPort{
			{Host: 18080, Guest: 8080},
			{Host: 18053, Guest: 8080, Proto: "udp"},
		}, defFor("app:8080", "app:8080/udp"))
		require.NoError(t, err)
		require.Len(t, mappings, 2, "proto-keyed allocations must not collide")
		byProto := map[string]int{}
		for _, m := range mappings {
			byProto[m.Proto] = m.HostPort
		}
		assert.Equal(t, 18080, byProto["tcp"])
		assert.Equal(t, 18053, byProto["udp"])
	})

	t.Run("unknown port errors", func(t *testing.T) {
		_, err := PublishMappings([]box.PublishedPort{{Host: 18080, Guest: 8080}}, defFor("app:9090"))
		require.Error(t, err)
		assert.Contains(t, err.Error(), "was not allocated at boot")
	})

	t.Run("udp entry needs a udp allocation", func(t *testing.T) {
		_, err := PublishMappings([]box.PublishedPort{{Host: 18080, Guest: 8080}}, defFor("app:8080/udp"))
		require.Error(t, err)
	})
}

func TestPublishDrift(t *testing.T) {
	t.Parallel()

	t.Run("identical sets", func(t *testing.T) {
		allocated := []box.PublishedPort{{Host: 8080, Guest: 8080}}
		want := []box.PublishedPort{{Guest: 8080}}
		assert.False(t, PublishDrift(allocated, want))
	})

	t.Run("added port", func(t *testing.T) {
		allocated := []box.PublishedPort{{Host: 8080, Guest: 8080}}
		want := []box.PublishedPort{{Guest: 8080}, {Guest: 9090}}
		assert.True(t, PublishDrift(allocated, want))
	})

	t.Run("removed port", func(t *testing.T) {
		allocated := []box.PublishedPort{{Host: 8080, Guest: 8080}, {Host: 9090, Guest: 9090}}
		want := []box.PublishedPort{{Guest: 8080}}
		assert.True(t, PublishDrift(allocated, want))
	})

	t.Run("proto change", func(t *testing.T) {
		allocated := []box.PublishedPort{{Host: 8080, Guest: 8080}}
		want := []box.PublishedPort{{Guest: 8080, Proto: "udp"}}
		assert.True(t, PublishDrift(allocated, want))
	})

	t.Run("empty vs empty", func(t *testing.T) {
		assert.False(t, PublishDrift(nil, nil))
	})
}
