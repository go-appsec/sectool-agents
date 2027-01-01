package box

import (
	"os/exec"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// allModePhases covers every (mode, phase) input the generator accepts.
// Policies that normalize to cut carry an uplink because the generator
// refuses to emit a cut ruleset against an unresolved interface.
func allModePhases() []NetPolicy {
	return []NetPolicy{
		{Mode: NetIsolate, Phase: NetWarm},
		{Mode: NetIsolate, Phase: NetCut, Uplink: "eth0"},
		{Mode: NetOpen, Phase: NetWarm},
		{Mode: NetOpen, Phase: NetCut},
		{Mode: NetPreRun, Phase: NetWarm, Uplink: "eth0"},
		{Mode: NetPreRun, Phase: NetCut, Uplink: "eth0"},
	}
}

func TestGenerateNetRules(t *testing.T) {
	t.Parallel()

	t.Run("guest to host alias denied in every output", func(t *testing.T) {
		for _, p := range allModePhases() {
			rules, err := GenerateNetRules(p)
			require.NoError(t, err)
			assert.Contains(t, rules, aliasDenyRuleFragment)
			assert.Contains(t, rules, "ct state new "+aliasDenyRuleFragment)
			assert.Contains(t, rules, aliasDenyRuleFragment6)
			assert.Contains(t, rules, "ct state new "+aliasDenyRuleFragment6)
		}
	})

	t.Run("cut always has default deny on uplink", func(t *testing.T) {
		for _, p := range []NetPolicy{
			{Mode: NetIsolate, Phase: NetCut, Uplink: "eth0"},
			{Mode: NetPreRun, Phase: NetCut, Uplink: "eth0"},
		} {
			rules, err := GenerateNetRules(p)
			require.NoError(t, err)
			assert.Contains(t, rules, `ct state new oifname "eth0" counter drop comment "seclab default-deny uplink"`)
		}
	})

	t.Run("cut without uplink rejected", func(t *testing.T) {
		_, err := GenerateNetRules(NetPolicy{Mode: NetIsolate, Phase: NetCut})
		assert.Error(t, err)
	})

	t.Run("warm without uplink accepted", func(t *testing.T) {
		_, err := GenerateNetRules(NetPolicy{Mode: NetIsolate, Phase: NetWarm})
		assert.NoError(t, err)
	})

	t.Run("established accepted before every drop", func(t *testing.T) {
		// The established accept must precede every drop or the
		// controller's SSH and hostfwd replies (source 10.0.2.2) would
		// be dropped.
		for _, p := range allModePhases() {
			rules, err := GenerateNetRules(p)
			require.NoError(t, err, string(p.Mode)+"/"+string(p.Phase))
			for _, chain := range chainBodies(t, rules) {
				drop := strings.Index(chain, "counter drop")
				if drop == -1 {
					continue
				}
				accept := strings.Index(chain, establishedAcceptRule)
				require.NotEqual(t, -1, accept, "chain with a drop must accept established flows")
				assert.Less(t, accept, drop, "established accept must precede every drop")
			}
		}
	})

	t.Run("established accept in output and forward", func(t *testing.T) {
		for _, p := range allModePhases() {
			rules, err := GenerateNetRules(p)
			require.NoError(t, err)
			assert.Equal(t, 2, strings.Count(rules, establishedAcceptRule), string(p.Mode)+"/"+string(p.Phase))
		}
	})

	t.Run("open never has a cut chain", func(t *testing.T) {
		for _, phase := range []NetPhase{NetWarm, NetCut} {
			rules, err := GenerateNetRules(NetPolicy{Mode: NetOpen, Phase: phase})
			require.NoError(t, err)
			assert.NotContains(t, rules, "default-deny")
			assert.NotContains(t, rules, "seclab allow-list")
		}
	})

	t.Run("open pins warm phase", func(t *testing.T) {
		rules, err := GenerateNetRules(NetPolicy{Mode: NetOpen, Phase: NetCut})
		require.NoError(t, err)
		warmRules, err := GenerateNetRules(NetPolicy{Mode: NetOpen, Phase: NetWarm})
		require.NoError(t, err)
		assert.Equal(t, warmRules, rules)
	})

	t.Run("pre-run pins cut phase", func(t *testing.T) {
		rules, err := GenerateNetRules(NetPolicy{Mode: NetPreRun, Phase: NetWarm, Uplink: "eth0"})
		require.NoError(t, err)
		cutRules, err := GenerateNetRules(NetPolicy{Mode: NetPreRun, Phase: NetCut, Uplink: "eth0"})
		require.NoError(t, err)
		assert.Equal(t, cutRules, rules)
	})

	t.Run("allow list renders accept rules before deny", func(t *testing.T) {
		rules, err := GenerateNetRules(NetPolicy{Mode: NetIsolate, Phase: NetCut, Uplink: "eth0", Allow: []string{"10.1.0.0/16", "192.0.2.1"}})
		require.NoError(t, err)
		assert.Contains(t, rules, `ip daddr 10.1.0.0/16 counter accept comment "seclab allow-list"`)
		assert.Contains(t, rules, `ip daddr 192.0.2.1/32 counter accept comment "seclab allow-list"`)
		allow := strings.Index(rules, "seclab allow-list")
		deny := strings.Index(rules, "default-deny uplink")
		require.NotEqual(t, -1, allow)
		require.NotEqual(t, -1, deny)
		assert.Less(t, allow, deny, "allow rules must precede the default deny")
	})

	t.Run("output and forward carry uplink policy", func(t *testing.T) {
		rules, err := GenerateNetRules(NetPolicy{Mode: NetIsolate, Phase: NetCut, Uplink: "eth0"})
		require.NoError(t, err)
		assert.Equal(t, 2, strings.Count(rules, "default-deny uplink"))
		assert.Contains(t, rules, "chain forward {")
		assert.Contains(t, rules, "chain output {")
	})

	t.Run("pure function", func(t *testing.T) {
		p := NetPolicy{Mode: NetIsolate, Phase: NetCut, Uplink: "eth0", Allow: []string{"10.0.0.1"}}
		first, err := GenerateNetRules(p)
		require.NoError(t, err)
		second, err := GenerateNetRules(p)
		require.NoError(t, err)
		assert.Equal(t, first, second)
	})

	t.Run("custom uplink", func(t *testing.T) {
		rules, err := GenerateNetRules(NetPolicy{Mode: NetIsolate, Phase: NetCut, Uplink: "ens5"})
		require.NoError(t, err)
		assert.Contains(t, rules, `oifname "ens5"`)
		assert.NotContains(t, rules, `oifname "eth0"`)
	})

	t.Run("generated file is idempotent", func(t *testing.T) {
		rules, err := GenerateNetRules(NetPolicy{Mode: NetIsolate, Phase: NetCut, Uplink: "eth0"})
		require.NoError(t, err)
		assert.Contains(t, rules, "flush table inet seclab")
	})

	t.Run("snapshot", func(t *testing.T) {
		for _, p := range allModePhases() {
			rules, err := GenerateNetRules(p)
			require.NoError(t, err)
			assertSnapshot(t, rules, "netpolicy", string(p.Mode)+"-"+string(normalizedPhase(p))+".nft")
		}
	})
}

// chainBodies splits a generated ruleset into per-chain rule blocks.
func chainBodies(t *testing.T, rules string) []string {
	t.Helper()
	var bodies []string
	for _, line := range strings.Split(rules, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "chain ") {
			bodies = append(bodies, "")
			continue
		}
		if len(bodies) > 0 && strings.HasPrefix(trimmed, "type filter") {
			bodies[len(bodies)-1] += trimmed + "\n"
			continue
		}
		if len(bodies) > 0 && trimmed != "}" {
			bodies[len(bodies)-1] += trimmed + "\n"
		}
	}
	return bodies
}

func TestNftSyntaxValidation(t *testing.T) {
	t.Parallel()

	nft, err := exec.LookPath("nft")
	if err != nil {
		t.Skip("nft not on PATH")
	}

	for _, p := range allModePhases() {
		rules, err := GenerateNetRules(p)
		require.NoError(t, err)
		cmd := exec.CommandContext(t.Context(), nft, "-c", "-f", "-")
		cmd.Stdin = strings.NewReader(rules)
		out, checkErr := cmd.CombinedOutput()
		if checkErr != nil && needsNetPrivilege(out) {
			t.Skipf("nft -c needs kernel access in this environment: %s", out)
		}
		require.NoError(t, checkErr, "nft -c failed for %s/%s: %s", p.Mode, p.Phase, out)
	}
}

// needsNetPrivilege reports whether nft failed because the environment
// forbids netlink access rather than because the ruleset is invalid.
func needsNetPrivilege(out []byte) bool {
	msg := string(out)
	return strings.Contains(msg, "Operation not permitted") ||
		strings.Contains(msg, "Permission denied") ||
		strings.Contains(msg, "Cache initialization failed") ||
		strings.Contains(msg, "Netlink")
}

func normalizedPhase(p NetPolicy) NetPhase {
	normalized, err := p.Normalize()
	if err != nil {
		return ""
	}
	return normalized.Phase
}

func TestNetPolicyNormalize(t *testing.T) {
	t.Parallel()

	t.Run("empty uplink stays empty", func(t *testing.T) {
		normalized, err := NetPolicy{Mode: NetOpen}.Normalize()
		require.NoError(t, err)
		assert.Empty(t, normalized.Uplink)
		assert.Equal(t, NetWarm, normalized.Phase)
	})

	t.Run("empty mode rejected", func(t *testing.T) {
		_, err := NetPolicy{}.Normalize()
		assert.Error(t, err)
	})

	t.Run("unknown mode rejected", func(t *testing.T) {
		_, err := NetPolicy{Mode: "bogus"}.Normalize()
		assert.Error(t, err)
	})

	t.Run("invalid allow entry rejected", func(t *testing.T) {
		_, err := NetPolicy{Mode: NetIsolate, Allow: []string{"not-an-ip"}}.Normalize()
		assert.Error(t, err)
	})

	t.Run("uplink injection rejected", func(t *testing.T) {
		_, err := NetPolicy{Mode: NetIsolate, Uplink: `eth0" counter drop`}.Normalize()
		assert.Error(t, err)
	})

	t.Run("uplink shell metacharacters rejected", func(t *testing.T) {
		for _, name := range []string{"eth0; id", "eth0 id", "eth 0", "a-very-long-iface-name"} {
			_, err := NetPolicy{Mode: NetIsolate, Uplink: name}.Normalize()
			require.Error(t, err, name)
		}
	})

	t.Run("valid uplink names accepted", func(t *testing.T) {
		for _, name := range []string{"eth0", "ens3", "enp0s3", "if-1.a_b"} {
			normalized, err := NetPolicy{Mode: NetIsolate, Uplink: name}.Normalize()
			require.NoError(t, err, name)
			assert.Equal(t, name, normalized.Uplink)
		}
	})

	t.Run("zoned addresses rejected", func(t *testing.T) {
		_, err := NetPolicy{Mode: NetIsolate, Allow: []string{"fe80::1%eth0"}}.Normalize()
		require.Error(t, err)
		_, err = NetPolicy{Mode: NetIsolate, Allow: []string{"fe80::1%eth0/64"}}.Normalize()
		require.Error(t, err)
	})

	t.Run("host ip normalized to cidr", func(t *testing.T) {
		normalized, err := NetPolicy{Mode: NetIsolate, Phase: NetCut, Allow: []string{"10.1.2.3", "2001:db8::5"}}.Normalize()
		require.NoError(t, err)
		assert.Equal(t, []string{"10.1.2.3/32", "2001:db8::5/128"}, normalized.Allow)
	})

	t.Run("prefix host bits masked", func(t *testing.T) {
		normalized, err := NetPolicy{Mode: NetIsolate, Phase: NetCut, Allow: []string{"10.1.2.3/16"}}.Normalize()
		require.NoError(t, err)
		assert.Equal(t, []string{"10.1.0.0/16"}, normalized.Allow)
	})
}

func TestNetApplyCommands(t *testing.T) {
	t.Parallel()

	t.Run("cut installs jump and flushes conntrack", func(t *testing.T) {
		cmds, err := netApplyCommands(NetPolicy{Mode: NetIsolate, Phase: NetCut, Uplink: "eth0", Allow: []string{"10.0.0.0/8"}})
		require.NoError(t, err)
		joined := strings.Join(cmds, "\n")
		assert.Contains(t, joined, "iptables -N SECLAB-USER")
		assert.Contains(t, joined, "iptables -C DOCKER-USER -o eth0 -j SECLAB-USER")
		assert.NotContains(t, joined, "-i br+", "the jump matches the uplink only, regardless of bridge name")
		assert.Contains(t, joined, "iptables -A SECLAB-USER -d 10.0.0.0/8 -j RETURN")
		assert.Contains(t, joined, "iptables -A SECLAB-USER -j DROP")
		assert.Contains(t, joined, "conntrack -F")
	})

	t.Run("cut keeps established flows alive", func(t *testing.T) {
		cmds, err := netApplyCommands(NetPolicy{Mode: NetIsolate, Phase: NetCut, Uplink: "eth0"})
		require.NoError(t, err)
		joined := strings.Join(cmds, "\n")
		assert.Contains(t, joined, "iptables -C SECLAB-USER -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN")
		assert.Contains(t, joined, "ip6tables -C SECLAB-USER -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN")
		// The conntrack RETURN precedes the DROP so replies pass first.
		returnIdx := strings.Index(joined, "--ctstate ESTABLISHED,RELATED")
		dropIdx := strings.Index(joined, "-j DROP")
		require.NotEqual(t, -1, returnIdx)
		require.NotEqual(t, -1, dropIdx)
		assert.Less(t, returnIdx, dropIdx)
	})

	t.Run("ipv6 allow entries use ip6tables", func(t *testing.T) {
		cmds, err := netApplyCommands(NetPolicy{Mode: NetIsolate, Phase: NetCut, Uplink: "eth0", Allow: []string{"10.0.0.0/8", "2001:db8::/32"}})
		require.NoError(t, err)
		joined := strings.Join(cmds, "\n")
		assert.Contains(t, joined, "ip6tables -A SECLAB-USER -d 2001:db8::/32 -j RETURN")
		assert.NotContains(t, joined, "iptables -A SECLAB-USER -d 2001:db8::/32", "IPv6 entries never reach the v4 binary")
		assert.NotContains(t, joined, "ip6tables -A SECLAB-USER -d 10.0.0.0/8", "v4 entries never reach the v6 binary")
	})

	t.Run("cut without uplink rejected", func(t *testing.T) {
		_, err := netApplyCommands(NetPolicy{Mode: NetIsolate, Phase: NetCut})
		assert.Error(t, err)
	})

	t.Run("warm removes the jump as a unit", func(t *testing.T) {
		cmds, err := netApplyCommands(NetPolicy{Mode: NetIsolate, Phase: NetWarm, Uplink: "eth0"})
		require.NoError(t, err)
		joined := strings.Join(cmds, "\n")
		assert.Contains(t, joined, "iptables -D DOCKER-USER -o eth0 -j SECLAB-USER")
		assert.Contains(t, joined, "iptables -X SECLAB-USER")
		assert.Contains(t, joined, "ip6tables -X SECLAB-USER")
		assert.NotContains(t, joined, "conntrack -F")
	})
}

func TestBoxResolveUplink(t *testing.T) {
	t.Parallel()

	newBox := func(t *testing.T, srv *sshTestServer) *Box {
		t.Helper()
		client := dialTestClient(t, srv, pinnedServerKey(t, srv))
		return &Box{name: "box1", client: client}
	}

	t.Run("resolves default route device", func(t *testing.T) {
		srv := newSSHTestServer(t)
		srv.shellFunc = func(cmd string) string {
			if strings.Contains(cmd, "ip -o -4 route show default") {
				return "ens3\n"
			}
			return ""
		}
		srv.serve(t)
		b := newBox(t, srv)
		p, err := b.resolveUplink(t.Context(), NetPolicy{Mode: NetIsolate, Phase: NetCut})
		require.NoError(t, err)
		assert.Equal(t, "ens3", p.Uplink)
	})

	t.Run("empty route output fails", func(t *testing.T) {
		srv := newSSHTestServer(t)
		srv.shellFunc = func(string) string { return "" }
		srv.serve(t)
		b := newBox(t, srv)
		_, err := b.resolveUplink(t.Context(), NetPolicy{Mode: NetIsolate, Phase: NetCut})
		require.ErrorContains(t, err, "cannot resolve the default-route interface")
	})

	t.Run("explicit uplink is verified", func(t *testing.T) {
		srv := newSSHTestServer(t)
		srv.serve(t)
		srv.exitFunc = func(cmd string) uint32 {
			if strings.Contains(cmd, "ip link show") && strings.Contains(cmd, "nosuch0") {
				return 1
			}
			return 0
		}
		b := newBox(t, srv)

		p, err := b.resolveUplink(t.Context(), NetPolicy{Mode: NetIsolate, Phase: NetCut, Uplink: "ens3"})
		require.NoError(t, err)
		assert.Equal(t, "ens3", p.Uplink)

		_, err = b.resolveUplink(t.Context(), NetPolicy{Mode: NetIsolate, Phase: NetCut, Uplink: "nosuch0"})
		require.ErrorContains(t, err, "not found in guest")
	})
}

func TestVerifyNetPolicyAssertions(t *testing.T) {
	t.Parallel()

	// verifyNetPolicy runs against a live listing. The unit test drives
	// the string assertions through a scripted server.
	listing := func(rules string) func(cmd string) string {
		return func(cmd string) string {
			if strings.Contains(cmd, "nft list table") {
				return rules
			}
			return ""
		}
	}

	cutRules, err := GenerateNetRules(NetPolicy{Mode: NetIsolate, Phase: NetCut, Uplink: "ens3"})
	require.NoError(t, err)
	warmRules, err := GenerateNetRules(NetPolicy{Mode: NetIsolate, Phase: NetWarm})
	require.NoError(t, err)

	t.Run("cut requires uplink drop", func(t *testing.T) {
		srv := newSSHTestServer(t)
		srv.shellFunc = listing(cutRules)
		srv.serve(t)
		b := &Box{name: "box1", client: dialTestClient(t, srv, pinnedServerKey(t, srv))}
		require.NoError(t, b.verifyNetPolicy(t.Context(), NetPolicy{Mode: NetIsolate, Phase: NetCut, Uplink: "ens3"}))
	})

	t.Run("warm rejects an uplink drop", func(t *testing.T) {
		srv := newSSHTestServer(t)
		srv.shellFunc = listing(cutRules)
		srv.serve(t)
		b := &Box{name: "box1", client: dialTestClient(t, srv, pinnedServerKey(t, srv))}
		err := b.verifyNetPolicy(t.Context(), NetPolicy{Mode: NetIsolate, Phase: NetWarm, Uplink: "ens3"})
		require.ErrorContains(t, err, "unexpectedly drops")
	})

	t.Run("real listing passes", func(t *testing.T) {
		// Live nftables expands every counter with packet and byte counts.
		// The normalized listing must still match the generator text.
		cutRules, err := GenerateNetRules(NetPolicy{Mode: NetIsolate, Phase: NetCut, Uplink: "ens3"})
		require.NoError(t, err)
		live := strings.ReplaceAll(cutRules, " counter drop", " counter packets 0 bytes 0 drop")
		srv := newSSHTestServer(t)
		srv.shellFunc = listing(live)
		srv.serve(t)
		b := &Box{name: "box1", client: dialTestClient(t, srv, pinnedServerKey(t, srv))}
		assert.NoError(t, b.verifyNetPolicy(t.Context(), NetPolicy{Mode: NetIsolate, Phase: NetCut, Uplink: "ens3"}))
	})

	t.Run("missing alias drop fails", func(t *testing.T) {
		srv := newSSHTestServer(t)
		srv.shellFunc = listing(strings.ReplaceAll(warmRules, aliasDenyRuleFragment, "ip daddr 10.9.9.9 counter drop"))
		srv.serve(t)
		b := &Box{name: "box1", client: dialTestClient(t, srv, pinnedServerKey(t, srv))}
		err := b.verifyNetPolicy(t.Context(), NetPolicy{Mode: NetIsolate, Phase: NetWarm, Uplink: "ens3"})
		require.ErrorContains(t, err, "alias drop missing")
	})
}

func TestNormalizeNftListing(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name string
		in   string
		want string
	}{
		{
			name: "expanded counter with comment",
			in:   `ct state new ip daddr 10.0.2.2 counter packets 12 bytes 844 drop comment "seclab slirp host alias"`,
			want: `ct state new ip daddr 10.0.2.2 counter drop comment "seclab slirp host alias"`,
		},
		{
			name: "zero counter",
			in:   `ct state new oifname "ens3" counter packets 0 bytes 0 drop comment "x"`,
			want: `ct state new oifname "ens3" counter drop comment "x"`,
		},
		{
			name: "bare counter untouched",
			in:   `ct state new ip daddr 10.0.2.2 counter drop`,
			want: `ct state new ip daddr 10.0.2.2 counter drop`,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tc.want, normalizeNftListing(tc.in))
		})
	}
}

func TestWarnOnce(t *testing.T) {
	t.Parallel()

	var w warnOnce
	assert.True(t, w.allow("iptables"), "first failure announced")
	assert.False(t, w.allow("iptables"), "standing failure stays quiet")
	assert.True(t, w.allow("ip6tables"), "keys are independent")

	w.rearm("iptables")
	assert.True(t, w.allow("iptables"), "a verified jump re-arms its warning")
	assert.False(t, w.allow("ip6tables"), "re-arming one key leaves the others")
}
