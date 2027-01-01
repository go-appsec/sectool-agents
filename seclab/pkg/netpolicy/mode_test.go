package netpolicy

import (
	"testing"

	"github.com/go-appsec/sectool-agents/seclab/pkg/box"
	"github.com/go-appsec/sectool-agents/seclab/pkg/box/boxtest"
	"github.com/go-appsec/sectool-agents/seclab/pkg/labdef"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestFromLabdef(t *testing.T) {
	t.Parallel()

	def := &labdef.Definition{
		Network: labdef.NetworkConfig{Mode: labdef.NetIsolate, Allow: []string{"10.0.0.0/8"}},
	}
	p := FromLabdef(def)
	assert.Equal(t, labdef.NetIsolate, p.Mode)
	assert.Equal(t, []string{"10.0.0.0/8"}, p.Allow)
}

func TestApplyWarm(t *testing.T) {
	t.Parallel()

	cases := []struct {
		mode      labdef.NetworkMode
		wantPhase box.NetPhase
	}{
		{labdef.NetIsolate, box.NetWarm},
		{labdef.NetOpen, box.NetWarm},
		{labdef.NetPreRun, box.NetCut},
	}
	for _, tc := range cases {
		fb := boxtest.NewFakeBox()
		p := Policy{Mode: tc.mode}
		require.NoError(t, p.ApplyWarm(t.Context(), fb))
		require.Len(t, fb.NetPolicies, 1, string(tc.mode))
		assert.Equal(t, box.NetMode(tc.mode), fb.NetPolicies[0].Mode)
		assert.Equal(t, tc.wantPhase, fb.NetPolicies[0].Phase, string(tc.mode))
	}
}

func TestApplyCut(t *testing.T) {
	t.Parallel()

	t.Run("isolate cuts", func(t *testing.T) {
		fb := boxtest.NewFakeBox()
		p := Policy{Mode: labdef.NetIsolate, Allow: []string{"10.0.0.0/8"}}
		require.NoError(t, p.ApplyCut(t.Context(), fb))
		require.Len(t, fb.NetPolicies, 1)
		assert.Equal(t, box.NetCut, fb.NetPolicies[0].Phase)
		assert.Equal(t, []string{"10.0.0.0/8"}, fb.NetPolicies[0].Allow)
	})

	t.Run("open never cuts", func(t *testing.T) {
		fb := boxtest.NewFakeBox()
		p := Policy{Mode: labdef.NetOpen}
		require.NoError(t, p.ApplyCut(t.Context(), fb))
		assert.Empty(t, fb.NetPolicies)
	})

	t.Run("pre-run re-applies the standing cut", func(t *testing.T) {
		fb := boxtest.NewFakeBox()
		p := Policy{Mode: labdef.NetPreRun}
		require.NoError(t, p.ApplyCut(t.Context(), fb))
		require.Len(t, fb.NetPolicies, 1)
		assert.Equal(t, box.NetCut, fb.NetPolicies[0].Phase)
	})
}

func TestBootPolicy(t *testing.T) {
	t.Parallel()

	cases := []struct {
		mode      labdef.NetworkMode
		wantMode  box.NetMode
		wantPhase box.NetPhase
	}{
		{labdef.NetIsolate, box.NetIsolate, box.NetWarm},
		{labdef.NetOpen, box.NetOpen, box.NetWarm},
		{labdef.NetPreRun, box.NetPreRun, box.NetCut},
	}
	for _, tc := range cases {
		p := Policy{Mode: tc.mode, Allow: []string{"10.0.0.0/8"}}
		got, err := p.BootPolicy()
		require.NoError(t, err, tc.mode)
		assert.Equal(t, tc.wantMode, got.Mode, tc.mode)
		assert.Equal(t, tc.wantPhase, got.Phase, tc.mode)
		assert.Equal(t, []string{"10.0.0.0/8"}, got.Allow, tc.mode)
		assert.Equal(t, string(tc.mode), p.BootMode())
	}

	_, err := Policy{Mode: "bogus"}.BootPolicy()
	require.Error(t, err)
}

// TestNetworkModeParity pins the labdef and box network-mode vocabularies
// to the same values. The two string types exist to keep the schema
// package free of VM code; drift between them would mis-route policy.
func TestNetworkModeParity(t *testing.T) {
	t.Parallel()

	assert.Equal(t, string(box.NetIsolate), string(labdef.NetIsolate))
	assert.Equal(t, string(box.NetOpen), string(labdef.NetOpen))
	assert.Equal(t, string(box.NetPreRun), string(labdef.NetPreRun))
}
