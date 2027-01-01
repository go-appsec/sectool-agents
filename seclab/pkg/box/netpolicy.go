package box

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"strings"
	"sync"

	"github.com/go-appsec/sectool-agents/secagent/util"
)

// NetMode is one of the three supported network modes.
type NetMode string

// Supported network modes.
const (
	NetIsolate NetMode = "isolate"
	NetOpen    NetMode = "open"
	NetPreRun  NetMode = "pre-run"
)

// NetPhase selects warm (egress open) or cut (default-deny plus allow-list).
type NetPhase string

// Supported network phases.
const (
	NetWarm NetPhase = "warm"
	NetCut  NetPhase = "cut"
)

// SlirpHostAlias is the slirp host alias IP. Guest traffic to it reaches
// host loopback, so it is denied in every ruleset.
const SlirpHostAlias = "10.0.2.2"

// SlirpHostAlias6 is the IPv6 form of the slirp host alias. It reaches
// host loopback exactly like SlirpHostAlias and gets the same deny.
const SlirpHostAlias6 = "fec0::2"

// SlirpDNS is the slirp DNS forwarder inside the box. The bake seed
// points the guest resolver at it after stopping systemd-resolved.
const SlirpDNS = "10.0.2.3"

// SlirpGuestIP is the fixed slirp address of the box's only network
// interface.
const SlirpGuestIP = "10.0.2.15"

// netPolicyStagePath is where the applier stages the ruleset before
// installing it. It lives under the seclab user's home (0700 directory)
// instead of world-writable /tmp, so an in-box process cannot
// pre-create or swap the file that root will install.
const netPolicyStagePath = "/home/seclab/.seclab/netpolicy.nft"

// Rule comments emitted into the generated ruleset.
const (
	aliasDenyComment       = "seclab slirp host alias"
	uplinkDenyComment      = "seclab default-deny uplink"
	allowListComment       = "seclab allow-list"
	establishedAcceptNote  = "seclab established flows"
	establishedAcceptRule  = "ct state established,related accept"
	aliasDenyRuleFragment  = "ip daddr " + SlirpHostAlias + " counter drop"
	aliasDenyRuleFragment6 = "ip6 daddr " + SlirpHostAlias6 + " counter drop"
	uplinkDenyRuleFragment = "oifname"
)

// uplinkRe validates an interface name. Linux limits names to 15 bytes.
// The character set closes the shell-injection hole where an unquoted
// Uplink reached a root shell line.
var uplinkRe = regexp.MustCompile(`^[A-Za-z0-9._-]{1,15}$`)

// NetPolicy is the input to the ruleset generator and applier.
type NetPolicy struct {
	Mode   NetMode  // NetIsolate, NetOpen, NetPreRun
	Phase  NetPhase // NetWarm (egress open) or NetCut (default-deny + allow)
	Allow  []string // CIDR or IP
	Uplink string   // interface name, empty resolves the default-route device in-guest
}

// Normalize validates the policy, fills defaults, and returns a copy.
// Open mode never cuts and pre-run mode is never lifted, so the phase is
// pinned to the mode's fixed ruleset for those two modes. The uplink is
// left empty when unset: the applier resolves the default-route device
// in the guest.
func (p NetPolicy) Normalize() (NetPolicy, error) {
	out := p
	switch p.Mode {
	case NetIsolate:
		if p.Phase == "" {
			out.Phase = NetWarm
		}
	case NetOpen:
		out.Phase = NetWarm
	case NetPreRun:
		out.Phase = NetCut
	case "":
		return out, errors.New("net policy: mode is required")
	default:
		return out, fmt.Errorf("net policy: unknown mode %q", p.Mode)
	}
	switch out.Phase {
	case NetWarm, NetCut:
	default:
		return out, fmt.Errorf("net policy: unknown phase %q", out.Phase)
	}
	if p.Uplink != "" && !uplinkRe.MatchString(p.Uplink) {
		return out, fmt.Errorf("net policy: invalid uplink %q", p.Uplink)
	}
	allow := make([]string, 0, len(p.Allow))
	for _, entry := range p.Allow {
		cidr, err := normalizeCIDR(entry)
		if err != nil {
			return out, fmt.Errorf("net policy: allow entry %q: %w", entry, err)
		}
		allow = append(allow, cidr)
	}
	out.Allow = allow
	return out, nil
}

func normalizeCIDR(entry string) (string, error) {
	if prefix, err := netip.ParsePrefix(entry); err == nil {
		if prefix.Addr().Zone() != "" {
			return "", errors.New("zoned addresses are not allowed")
		}
		return prefix.Masked().String(), nil
	}
	addr, err := netip.ParseAddr(entry)
	if err != nil {
		return "", errors.New("not a CIDR or IP")
	}
	if addr.Zone() != "" {
		return "", errors.New("zoned addresses are not allowed")
	}
	return netip.PrefixFrom(addr, addr.BitLen()).String(), nil
}

// cut reports whether the policy renders the default-deny ruleset.
func (p NetPolicy) cut() bool {
	if p.Mode == NetPreRun {
		return true
	}
	return p.Mode == NetIsolate && p.Phase == NetCut
}

// GenerateNetRules renders the nftables file for the policy. It is a
// pure function: identical input yields identical output. The ruleset
// owns exactly one table, inet seclab, with the input, forward, and
// output chains. Docker's chains are never touched here. The applier
// manages the single DOCKER-USER jump rule through iptables. A cut
// ruleset requires a resolved uplink.
func GenerateNetRules(p NetPolicy) (string, error) {
	policy, err := p.Normalize()
	if err != nil {
		return "", err
	}
	if policy.cut() && policy.Uplink == "" {
		return "", errors.New("net policy: uplink must be resolved before generating cut rules")
	}
	var b strings.Builder
	b.WriteString("# Generated by seclab. Do not edit.\n")
	b.WriteString("# The bare table plus flush keeps re-application idempotent.\n")
	b.WriteString("table inet seclab\n")
	b.WriteString("flush table inet seclab\n")
	b.WriteString("table inet seclab {\n")
	b.WriteString("  chain input {\n")
	b.WriteString("    type filter hook input priority filter; policy accept;\n")
	b.WriteString("  }\n")
	for _, chain := range []string{"forward", "output"} {
		b.WriteString("  chain " + chain + " {\n")
		b.WriteString("    type filter hook " + chain + " priority filter; policy accept;\n")
		writeEstablishedAccept(&b)
		writeAliasDeny(&b)
		if policy.cut() {
			writeAllowRules(&b, policy.Allow)
			writeUplinkDeny(&b, policy.Uplink)
		}
		b.WriteString("  }\n")
	}
	b.WriteString("}\n")
	return b.String(), nil
}

// writeEstablishedAccept emits the reply-traffic accept. The
// controller's SSH session and every hostfwd connection arrive in the
// guest with source 10.0.2.2, so their replies leave through output
// with daddr 10.0.2.2. Without this rule the standing denies would
// drop them and the box would go unreachable the moment the ruleset
// loads.
func writeEstablishedAccept(b *strings.Builder) {
	fmt.Fprintf(b, "    %s comment %q\n", establishedAcceptRule, establishedAcceptNote)
}

// writeAliasDeny emits the standing slirp host alias drops for
// both address families, scoped to new connections.
func writeAliasDeny(b *strings.Builder) {
	fmt.Fprintf(b, "    ct state new %s comment %q\n", aliasDenyRuleFragment, aliasDenyComment)
	fmt.Fprintf(b, "    ct state new %s comment %q\n", aliasDenyRuleFragment6, aliasDenyComment)
}

// writeUplinkDeny emits the default-deny rule for one uplink, scoped to
// new connections. The ct state match is redundant below the
// established/related accept but documents intent and protects if rule
// order is ever changed.
func writeUplinkDeny(b *strings.Builder, uplink string) {
	fmt.Fprintf(b, "    ct state new %s %q counter drop comment %q\n", uplinkDenyRuleFragment, uplink, uplinkDenyComment)
}

// writeAllowRules emits one accept rule per allow-list entry, before
// any default deny.
func writeAllowRules(b *strings.Builder, allow []string) {
	for _, cidr := range allow {
		family := "ip"
		if strings.Contains(cidr, ":") {
			family = "ip6"
		}
		b.WriteString("    " + family + " daddr " + cidr + " counter accept comment \"" + allowListComment + "\"\n")
	}
}

// seclabUserChain is the iptables chain holding the bridge-to-uplink
// cutoff. It is jumped into from Docker's DOCKER-USER chain, which the
// applier installs in cut phase and removes otherwise, so the only rule
// seclab ever adds to Docker's table is that single jump. The nft
// forward chain is the enforcement point. This path is defense in
// depth, verified after install with a warning when absent.
const seclabUserChain = "SECLAB-USER"

// seclabFamilies are the iptables binaries the applier manages the
// cutoff chain in. The nft forward chain is family-agnostic. These are
// defense in depth for bridge-to-uplink traffic.
var seclabFamilies = []string{"iptables", "ip6tables"}

// conntrackReturnCmd installs the established/related RETURN at the top
// of SECLAB-USER. Without it a forwarded hostfwd reply traversing
// DOCKER-USER would hit the chain's DROP and kill the connection.
func conntrackReturnCmd(bin string) string {
	rule := "-m conntrack --ctstate ESTABLISHED,RELATED -j RETURN"
	return fmt.Sprintf("%s -C %s %s 2>/dev/null || %s -I %s 1 %s", bin, seclabUserChain, rule, bin, seclabUserChain, rule)
}

// netApplyCommands returns the shell commands the applier runs with
// sudo, in order, after the generated nftables file is in place. They
// manage the DOCKER-USER jump as a unit and flush conntrack on cut so
// established flows die with the ruleset. The flush does not kill the
// controller's SSH: the kernel picks the flow back up (nf_conntrack
// tcp_loose defaults to 1), which is exactly why the established/related
// accepts must exist in every chain.
func netApplyCommands(p NetPolicy) ([]string, error) {
	policy, err := p.Normalize()
	if err != nil {
		return nil, err
	}
	if policy.cut() && policy.Uplink == "" {
		return nil, errors.New("net policy: uplink must be resolved before applying cut rules")
	}
	jump := fmt.Sprintf("-o %s -j %s", policy.Uplink, seclabUserChain)
	var cmds []string
	if policy.cut() {
		for _, bin := range seclabFamilies {
			cmds = append(cmds,
				bin+" -N "+seclabUserChain+" 2>/dev/null || true",
				bin+" -F "+seclabUserChain,
				conntrackReturnCmd(bin),
			)
			for _, cidr := range policy.Allow {
				if iptablesBinary(cidr) != bin {
					continue
				}
				cmds = append(cmds, fmt.Sprintf("%s -A %s -d %s -j RETURN", bin, seclabUserChain, cidr))
			}
			cmds = append(cmds, bin+" -A "+seclabUserChain+" -j DROP")
		}
		for _, bin := range seclabFamilies {
			// Docker may not have created DOCKER-USER yet when pre-run
			// applies right after SSH. The nft forward chain enforces the
			// cutoff either way. This jump is defense in depth, verified
			// separately with a warning when absent.
			cmds = append(cmds, fmt.Sprintf(
				"%s -C DOCKER-USER %s 2>/dev/null || %s -I DOCKER-USER 1 %s 2>/dev/null || true", bin, jump, bin, jump))
		}
		cmds = append(cmds, "conntrack -F")
	} else {
		for _, bin := range seclabFamilies {
			cmds = append(cmds,
				fmt.Sprintf("%s -C DOCKER-USER %s 2>/dev/null && %s -D DOCKER-USER %s || true", bin, jump, bin, jump),
				fmt.Sprintf("%s -F %s 2>/dev/null || true", bin, seclabUserChain),
				fmt.Sprintf("%s -X %s 2>/dev/null || true", bin, seclabUserChain),
			)
		}
	}
	return cmds, nil
}

// dockerUserVerifyCommands returns the checks proving the DOCKER-USER
// jump survived installation. The nft chain is the enforcement point,
// so a missing jump is a warning, not an apply failure.
func dockerUserVerifyCommands(p NetPolicy) ([]string, error) {
	policy, err := p.Normalize()
	if err != nil {
		return nil, err
	}
	jump := fmt.Sprintf("-o %s -j %s", policy.Uplink, seclabUserChain)
	cmds := make([]string, 0, len(seclabFamilies))
	for _, bin := range seclabFamilies {
		cmds = append(cmds, fmt.Sprintf("%s -C DOCKER-USER %s", bin, jump))
	}
	return cmds, nil
}

// iptablesBinary picks the family binary for one allow entry.
func iptablesBinary(cidr string) string {
	if strings.Contains(cidr, ":") {
		return "ip6tables"
	}
	return "iptables"
}

// ApplyNetPolicy renders the ruleset for the policy, installs it in the
// guest, and activates it. It is idempotent: the generated file flushes
// the seclab table before re-defining it and the DOCKER-USER jump is
// installed or removed as a unit, so applying the same policy twice is
// safe. An empty Uplink is resolved from the guest's default route. An
// explicit Uplink is verified to exist.
func (b *Box) ApplyNetPolicy(ctx context.Context, p NetPolicy) error {
	policy, err := p.Normalize()
	if err != nil {
		return err
	}
	policy, err = b.resolveUplink(ctx, policy)
	if err != nil {
		return err
	}
	rules, err := GenerateNetRules(policy)
	if err != nil {
		return err
	}
	if err := b.stageRuleset(ctx, rules); err != nil {
		return err
	}
	cmds, err := netApplyCommands(policy)
	if err != nil {
		return err
	}
	for _, cmd := range cmds {
		if _, err := b.execSudoChecked(ctx, cmd); err != nil {
			return fmt.Errorf("net policy: %w", err)
		}
	}
	b.verifyDockerUserJump(ctx, policy)
	return b.verifyNetPolicy(ctx, policy)
}

// resolveUplink fills an empty uplink from the guest's default route or
// verifies an explicit one exists, so the ruleset and the iptables
// commands always agree on the interface that actually carries egress.
func (b *Box) resolveUplink(ctx context.Context, p NetPolicy) (NetPolicy, error) {
	if p.Uplink != "" {
		if _, err := b.execSudoChecked(ctx, "ip link show "+p.Uplink); err != nil {
			return p, fmt.Errorf("net policy: uplink %q not found in guest: %w", p.Uplink, err)
		}
		return p, nil
	}
	res, err := b.execSudoChecked(ctx, "ip -o -4 route show default | awk '{print $5}'")
	if err != nil {
		return p, fmt.Errorf("net policy: %w", err)
	}
	uplink := firstNonEmptyLine(res.Stdout)
	if uplink == "" {
		return p, errors.New("net policy: cannot resolve the default-route interface")
	}
	p.Uplink = uplink
	return p, nil
}

// firstNonEmptyLine returns the first non-blank line of a command's
// output.
func firstNonEmptyLine(s string) string {
	for _, line := range strings.Split(s, "\n") {
		if line = strings.TrimSpace(line); line != "" {
			return line
		}
	}
	return ""
}

// stageRuleset pushes the ruleset through the seclab-owned staging
// path and installs it as root. The pushed file's ownership is checked
// before install so a compromised in-box process cannot have swapped
// it.
func (b *Box) stageRuleset(ctx context.Context, rules string) error {
	if _, err := b.Exec(ctx, "mkdir -p /home/seclab/.seclab && chmod 700 /home/seclab/.seclab"); err != nil {
		return fmt.Errorf("net policy: stage dir: %w", err)
	}
	if err := b.writeRemoteFile(ctx, netPolicyStagePath, []byte(rules), 0o600); err != nil {
		return fmt.Errorf("net policy: stage: %w", err)
	}
	owner, err := b.Exec(ctx, "stat -c %U "+netPolicyStagePath)
	if err != nil || owner.Failed() {
		return fmt.Errorf("net policy: stage ownership check failed: %s", strings.TrimSpace(owner.Stderr))
	}
	if got := strings.TrimSpace(owner.Stdout); got != "seclab" {
		return fmt.Errorf("net policy: staged ruleset owned by %q, want seclab", got)
	}
	if _, err := b.execSudoChecked(ctx, fmt.Sprintf("install -m 0644 %s /etc/nftables.d/seclab.nft && rm -f %s", netPolicyStagePath, netPolicyStagePath)); err != nil {
		return fmt.Errorf("net policy: %w", err)
	}
	if _, err := b.execSudoChecked(ctx, "nft -f /etc/nftables.d/seclab.nft"); err != nil {
		return fmt.Errorf("net policy: %w", err)
	}
	return nil
}

// verifyDockerUserJump warns when the defense-in-depth DOCKER-USER jump
// could not be installed. The nft forward chain remains the enforcement
// point, so the apply still succeeds. Each family's failure is announced
// once per bout: every policy apply retries the jump, so an unchanged
// condition must not repeat on each apply, and a verified jump re-arms
// its warning.
func (b *Box) verifyDockerUserJump(ctx context.Context, p NetPolicy) {
	cmds, err := dockerUserVerifyCommands(p)
	if err != nil {
		b.note("net policy: jump verify: %v", err)
		return
	}
	// cmds is built one per family, in seclabFamilies order.
	for i, cmd := range cmds {
		family := seclabFamilies[i]
		res, err := b.ExecSudo(ctx, cmd)
		if err != nil || res.Failed() {
			if b.jumpWarn.allow(family) {
				detail := util.OrDefault(util.FirstLine(res.Stderr), "no output")
				if err != nil {
					detail = err.Error()
				}
				b.note("net policy: warning: DOCKER-USER jump not installed for %s (%s); the nft forward chain still enforces the cutoff",
					family, strings.TrimPrefix(detail, family+": "))
			}
			return
		}
		b.jumpWarn.rearm(family)
	}
}

// warnOnce hands out each key a single time until it is re-armed, so a
// condition retried on every policy apply is announced once per bout.
// The zero value is ready to use.
type warnOnce struct {
	mu   sync.Mutex
	seen map[string]bool
}

func (w *warnOnce) allow(key string) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.seen == nil {
		w.seen = make(map[string]bool)
	}
	if w.seen[key] {
		return false
	}
	w.seen[key] = true
	return true
}

func (w *warnOnce) rearm(key string) {
	w.mu.Lock()
	delete(w.seen, key)
	w.mu.Unlock()
}

// verifyNetPolicy re-reads the live ruleset and asserts the denies the
// policy promised: the alias drops (v4 and v6) in every phase, plus the
// uplink drop under cut and its absence under warm. The listing is
// normalized first because nft expands counters with live packet and
// byte counts the generator's text never contains.
func (b *Box) verifyNetPolicy(ctx context.Context, p NetPolicy) error {
	res, err := b.ExecSudo(ctx, "nft list table inet seclab")
	if err != nil {
		return fmt.Errorf("net policy: verify: %w", err)
	}
	if res.Failed() {
		return fmt.Errorf("net policy: verify: nft list failed: %s", strings.TrimSpace(res.Stderr))
	}
	listing := normalizeNftListing(res.Stdout)
	if !strings.Contains(listing, "chain output") {
		return errors.New("net policy: verify: seclab table has no output chain")
	}
	if !strings.Contains(listing, aliasDenyRuleFragment) {
		return errors.New("net policy: verify: alias drop missing from the live ruleset")
	}
	if !strings.Contains(listing, aliasDenyRuleFragment6) {
		return errors.New("net policy: verify: ipv6 alias drop missing from the live ruleset")
	}
	if p.cut() {
		if !strings.Contains(listing, `oifname "`+p.Uplink+`" counter drop`) {
			return fmt.Errorf("net policy: verify: uplink drop for %q missing from the live ruleset", p.Uplink)
		}
		return nil
	}
	if strings.Contains(listing, `oifname "`+p.Uplink+`" counter drop`) {
		return fmt.Errorf("net policy: verify: warm ruleset unexpectedly drops %q", p.Uplink)
	}
	return nil
}

// nftCounterRe matches nft's expanded counter rendering.
var nftCounterRe = regexp.MustCompile(`counter packets \d+ bytes \d+`)

// normalizeNftListing collapses expanded counters so the generator's
// text matches the live listing.
func normalizeNftListing(s string) string {
	return nftCounterRe.ReplaceAllString(s, "counter")
}
