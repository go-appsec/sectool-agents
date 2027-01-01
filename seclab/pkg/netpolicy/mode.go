// Package netpolicy bridges labdef network configuration to the box
// nftables applier. Mode semantics live here so every caller
// applies the cutoff the same way.
package netpolicy

import (
	"context"

	"github.com/go-appsec/sectool-agents/seclab/pkg/box"
	"github.com/go-appsec/sectool-agents/seclab/pkg/labdef"
)

// Policy is the labdef-derived egress policy. The applier resolves the
// uplink interface in-guest.
type Policy struct {
	Mode  labdef.NetworkMode
	Allow []string // CIDR or IP
}

// FromLabdef builds the policy from the definition's network section.
func FromLabdef(def *labdef.Definition) Policy {
	return Policy{
		Mode:  def.Network.Mode,
		Allow: def.Network.Allow,
	}
}

// BootMode returns the labdef's network mode.
func (p Policy) BootMode() string { return string(p.Mode) }

// BootPolicy renders the policy the box boots under: pre-run cuts from
// the first moment, every other mode boots warm. Normalization pins the
// phase per mode.
func (p Policy) BootPolicy() (box.NetPolicy, error) {
	phase := box.NetWarm
	if p.Mode == labdef.NetPreRun {
		phase = box.NetCut
	}
	return p.boxPolicy(phase)
}

// ApplyWarm applies the warm-phase ruleset with egress open. Under
// pre-run the mode's fixed ruleset is the cut: the applier pins
// the phase, so this lands the standing deny from the start.
func (p Policy) ApplyWarm(ctx context.Context, b box.BoxAPI) error {
	policy, err := p.boxPolicy(box.NetWarm)
	if err != nil {
		return err
	}
	return b.ApplyNetPolicy(ctx, policy)
}

// ApplyCut applies the cutoff ruleset. Under open mode it is a no-op:
// egress is never cut. Under isolate it is the boundary cut, under
// pre-run it re-applies the standing cut, as required after a recreate.
func (p Policy) ApplyCut(ctx context.Context, b box.BoxAPI) error {
	if p.Mode == labdef.NetOpen {
		return nil
	}
	policy, err := p.boxPolicy(box.NetCut)
	if err != nil {
		return err
	}
	return b.ApplyNetPolicy(ctx, policy)
}

// boxPolicy renders the applier input. The error is never swallowed: a
// malformed policy must fail the step, not silently apply unvalidated.
func (p Policy) boxPolicy(phase box.NetPhase) (box.NetPolicy, error) {
	// Normalize pins open to warm and pre-run to cut, so the policy is
	// accurate even before it reaches the applier.
	return box.NetPolicy{
		Mode:  box.NetMode(p.Mode),
		Phase: phase,
		Allow: p.Allow,
	}.Normalize()
}
