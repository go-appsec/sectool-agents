package labdef

import (
	"time"

	"github.com/go-appsec/sectool-agents/seclab/pkg/operator"
)

// APIVersion is the only accepted apiVersion value.
const APIVersion = "seclab/v1"

// SourceKind selects how app source reaches /lab/src in the box.
type SourceKind string

// Supported source kinds.
const (
	SourceLocalDir SourceKind = "local-dir"
	SourceGit      SourceKind = "git"
	SourceImages   SourceKind = "images"
)

// NetworkMode selects the lab boundary mode: isolate, open, or pre-run.
type NetworkMode string

// Supported network modes.
const (
	NetIsolate NetworkMode = "isolate"
	NetOpen    NetworkMode = "open"
	NetPreRun  NetworkMode = "pre-run"
)

// OASTMode selects in-box or public OAST.
type OASTMode string

// Supported OAST modes.
const (
	OASTInBox  OASTMode = "in-box"
	OASTPublic OASTMode = "public"
)

// Tier classifies intentional ledger entries.
type Tier string

// Supported tiers.
const (
	TierBaseline  Tier = operator.TierBaseline
	TierWeakening Tier = operator.TierWeakening
	TierDemo      Tier = operator.TierDemo
)

// ToolingNetwork is the controller-created network holding sectool and
// the OAST server. It is implicit and can never be declared in the
// labdef's networks section.
const ToolingNetwork = "tooling"

// Default timeouts applied when the labdef omits them.
const (
	DefaultGateTimeout  = 2 * time.Minute
	DefaultHTTPTimeout  = 10 * time.Second
	DefaultHTTPStatus   = 200
	DefaultNetworkMode  = NetIsolate
	DefaultOASTMode     = OASTInBox
	DefaultOpenOASTMode = OASTPublic
)

// Definition is a parsed lab definition.
type Definition struct {
	APIVersion  string
	Name        string
	Description string
	Source      Source
	Build       []Step
	Start       Start
	Health      []HealthGate
	Vantages    map[string]Vantage
	Networks    map[string]Network
	Accounts    map[string]Account
	Examples    []string
	Intentional []Intentional
	Network     NetworkConfig
	OAST        OASTConfig
	Publish     []string
	Artifacts   []string
	Placement   Placement

	// oastExplicit records that the YAML set oast.mode, so a network
	// override must not re-derive it. Parsing is the only producer.
	oastExplicit bool

	// publishParsed memoizes PublishEntries.
	publishParsed []PublishEntry
}

// Source declares how app source reaches the box.
type Source struct {
	Kind SourceKind
	Path string   // host path for local-dir, URL for git
	Copy []string // host paths relative to the labdef, copied to /lab/src
}

// Step is one build command, run in /lab/src during the warm phase.
type Step struct {
	Run string
}

// Start declares the compose bring-up.
type Start struct {
	Compose string   // compose file path, relative to /lab/src
	Project string   // compose project name, defaults to the labdef name
	Post    []string // commands after compose up, before health
}

// HealthGate is one deterministic green check, evaluated through a
// vantage container so the network position is real.
type HealthGate struct {
	Name        string
	From        string // vantage:<key>
	HTTP        *HTTPGate
	Script      string // path relative to /lab/src
	Timeout     time.Duration
	PreAccounts bool
}

// HTTPGate checks one URL through the vantage container.
type HTTPGate struct {
	URL     string
	Status  int
	Timeout time.Duration
}

// Vantage is a container the tests run from, one instance per key,
// started by the controller.
type Vantage struct {
	Image    string
	Networks []string
	// Command overrides the keepalive entrypoint for images without
	// /bin/sh, in compose command list form.
	Command []string
	Box     string // box placement, default only

	Caps     []string          // docker --cap-add entries, e.g. NET_ADMIN
	Devices  []string          // docker --device entries, e.g. /dev/net/tun
	Env      map[string]string // docker -e entries
	DNS      string            // docker --dns, one IP
	Hostname string            // docker --hostname
}

// Network is one controller-created docker network.
type Network struct {
	Internal bool
	Box      string // box placement, default only
}

// AccountCreate provisions one account through compose exec.
type AccountCreate struct {
	Service string
	Run     string
}

// Account is one persona for authz testing.
type Account struct {
	Create AccountCreate
	Tier   string
}

// Apply is one operator-vocabulary operation. Baseline-tier entries
// apply only set_env.
type Apply struct {
	Op      operator.Op
	Service string
	Env     map[string]string
}

// Intentional is a ledger seed: a configuration that is never
// reportable as a finding.
type Intentional struct {
	ID          string
	Tier        Tier
	Description string
	Apply       Apply
}

// NetworkConfig is the boundary policy.
type NetworkConfig struct {
	Mode  NetworkMode
	Allow []string // CIDR or IP
}

// OASTConfig selects the OAST deployment.
type OASTConfig struct {
	Mode OASTMode
}

// Placement is the box placement profile, default box only.
type Placement struct {
	Box string
}

// PublishEntry is one parsed publish mapping.
type PublishEntry struct {
	Service string
	Port    int
	Proto   string // "tcp" (default) or "udp"
}

// PublishEntries parses the publish list into service/port pairs,
// memoized so repeated callers do not re-parse. Validate has already
// checked the shape.
func (d *Definition) PublishEntries() ([]PublishEntry, error) {
	if d.publishParsed != nil {
		return d.publishParsed, nil
	}
	out := make([]PublishEntry, 0, len(d.Publish))
	for _, raw := range d.Publish {
		service, port, proto, err := SplitPublish(raw)
		if err != nil {
			return nil, err
		}
		out = append(out, PublishEntry{Service: service, Port: port, Proto: proto})
	}
	d.publishParsed = out
	return out, nil
}
