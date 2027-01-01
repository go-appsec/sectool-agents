package oast

import (
	"fmt"
	"maps"
	"path"
	"path/filepath"
	"slices"
	"strings"

	"github.com/go-appsec/sectool-agents/seclab/pkg/shellx"
)

// Server defaults for the in-box OAST deployment.
const (
	DefaultContainer = "seclab-oast"
	DefaultImage     = "seclab/interactsh:run"
	DefaultBinary    = "/usr/local/bin/interactsh-srv"
	DefaultHTTPPort  = 80
	DefaultDNSPort   = 53
)

// Config describes the in-box interactsh-srv deployment. Networks
// declares attachment order. The stub zone advertises the IP on the
// network AppNetwork resolves to.
type Config struct {
	InBox      bool     // oast.mode: in-box
	Domain     string   // stub zone domain
	Container  string   // container name
	Image      string   // locally imported image tag
	Binary     string   // in-box interactsh-srv path
	HTTPPort   int      // registration endpoint port
	DNSPort    int      // DNS port
	Networks   []string // attachment order, tooling first
	ToolingNet string   // first attachment, defaults to tooling
	// StubNet is the network the stub zone's IP comes from, empty picks
	// the last attachment.
	StubNet string
}

// DefaultConfig returns the standard in-box OAST config.
func DefaultConfig() Config {
	return Config{
		InBox:      true,
		Domain:     DefaultDomain,
		Container:  DefaultContainer,
		Image:      DefaultImage,
		Binary:     DefaultBinary,
		HTTPPort:   DefaultHTTPPort,
		DNSPort:    DefaultDNSPort,
		Networks:   []string{"tooling", "internal"},
		ToolingNet: "tooling",
	}
}

// WithDefaults returns the config with defaults applied.
func (c Config) WithDefaults() Config {
	out := c
	if out.Domain == "" {
		out.Domain = DefaultDomain
	}
	if out.Container == "" {
		out.Container = DefaultContainer
	}
	if out.Image == "" {
		out.Image = DefaultImage
	}
	if out.Binary == "" {
		out.Binary = DefaultBinary
	}
	if out.HTTPPort == 0 {
		out.HTTPPort = DefaultHTTPPort
	}
	if out.DNSPort == 0 {
		out.DNSPort = DefaultDNSPort
	}
	if len(out.Networks) == 0 {
		out.Networks = []string{"tooling", "internal"}
	}
	if out.ToolingNet == "" {
		out.ToolingNet = "tooling"
	}
	return out
}

// AppNetwork is the network the app reaches the OAST server on: the
// configured stub network when set, else the last declared attachment,
// which is not the tooling network in the default config.
func (c Config) AppNetwork() string {
	c = c.WithDefaults()
	if c.StubNet != "" {
		return c.StubNet
	}
	return c.Networks[len(c.Networks)-1]
}

// InteractshURL is the sectool config value pointing sectool at the
// in-box server.
func (c Config) InteractshURL(ip string) string {
	c = c.WithDefaults()
	return fmt.Sprintf("http://%s:%d", ip, c.HTTPPort)
}

// LddCommand renders the in-box shared-object listing of the pushed
// binary. A static binary prints "not a dynamic executable".
func (c Config) LddCommand() string {
	c = c.WithDefaults()
	return "ldd " + shellx.Quote(c.Binary)
}

// ParseLddPaths extracts the absolute library paths ldd resolved: the
// "lib => /path (0x...)" lines and the loader's bare "/path (0x...)"
// line. A static binary yields none. Paths that are not clean absolute
// paths are dropped so only system locations reach the import.
func ParseLddPaths(stdout string) []string {
	var paths []string
	for _, line := range strings.Split(stdout, "\n") {
		line = strings.TrimSpace(line)
		if _, after, found := strings.Cut(line, "=>"); found {
			line = strings.TrimSpace(after)
		}
		libPath, _, _ := strings.Cut(line, " ")
		if !strings.HasPrefix(libPath, "/") || filepath.Clean(libPath) != libPath {
			continue
		}
		paths = append(paths, libPath)
	}
	return paths
}

// ImportCommand renders the docker import turning the pushed
// interactsh-srv binary and its shared objects into a local image
// tagged with the config's image. The image has no base layer, so a
// dynamically linked binary (a plain go install on a host with CGO)
// needs its loader and libraries bundled at their system paths; ldd
// resolved them and symlinks are dereferenced. The binary itself lands
// at the image root under its entrypoint name. No registry pull is
// needed, so this works under pre-run.
func (c Config) ImportCommand(libs []string) string {
	c = c.WithDefaults()
	name := path.Base(c.Binary)
	entrypoint := fmt.Sprintf(`ENTRYPOINT ["/%s"]`, name)
	args := []string{"-C", shellx.Quote(path.Dir(c.Binary)), "-chf", "-", shellx.Quote(name)}
	if len(libs) > 0 {
		args = append(args, "-C", "/")
		for _, lib := range libs {
			args = append(args, shellx.Quote(strings.TrimPrefix(lib, "/")))
		}
	}
	return fmt.Sprintf("tar %s | docker import --change '%s' - %s",
		strings.Join(args, " "), entrypoint, shellx.Quote(c.Image))
}

// RunCommand renders the docker run starting the server on its first
// network. The image is local, so no pull happens. Long flags use the
// double-dash form and the guest IP is passed explicitly: v0.3.10+
// parses single-dash long flags as shorthand clusters (so -http-port
// prints usage and exits) and its public-IP auto-detection fails hard
// inside the sandboxed lab network. skip-acme avoids a doomed wildcard
// cert attempt for the stub domain, which would stall startup under
// cutoff and leak lab traffic to public ACME infrastructure.
func (c Config) RunCommand(guestIP string) string {
	c = c.WithDefaults()
	return fmt.Sprintf("docker run -d --name %s --label seclab.role=oast --network %s %s --domain %s --http-port %d --dns-port %d --ip %s --skip-acme",
		shellx.Quote(c.Container), shellx.Quote(c.Networks[0]), shellx.Quote(c.Image), shellx.Quote(c.Domain), c.HTTPPort, c.DNSPort, shellx.Quote(guestIP))
}

// ConnectCommands renders the docker network connect calls for the
// remaining networks.
func (c Config) ConnectCommands() []string {
	c = c.WithDefaults()
	if len(c.Networks) <= 1 {
		return nil
	}
	var cmds []string
	for _, net := range c.Networks[1:] {
		cmds = append(cmds, fmt.Sprintf("docker network connect %s %s", shellx.Quote(net), shellx.Quote(c.Container)))
	}
	return cmds
}

// InspectIPsCommand renders the docker inspect listing the server IP
// per attached network.
func (c Config) InspectIPsCommand() string {
	c = c.WithDefaults()
	return "docker inspect -f '{{range $k, $v := .NetworkSettings.Networks}}{{$k}} {{$v.IPAddress}}{{\"\\n\"}}{{end}}' " + shellx.Quote(c.Container)
}

// ParseNetworkIPs parses the inspect output into network name to IP.
func ParseNetworkIPs(stdout string) map[string]string {
	out := make(map[string]string)
	for _, line := range strings.Split(stdout, "\n") {
		name, ip, found := strings.Cut(strings.TrimSpace(line), " ")
		if !found || name == "" || ip == "" {
			continue
		}
		out[name] = ip
	}
	return out
}

// RegistrationProbeCommand renders the in-box probe of the
// registration endpoint: a bounded TCP connect to the HTTP listener.
func (c Config) RegistrationProbeCommand(ip string) string {
	c = c.WithDefaults()
	return fmt.Sprintf("timeout 3 bash -c 'exec 3<>/dev/tcp/%s/%d' 2>/dev/null", ip, c.HTTPPort)
}

// ResolveIP picks the server IP on the app-facing network.
func ResolveIP(cfg Config, ips map[string]string) (string, error) {
	cfg = cfg.WithDefaults()
	app := cfg.AppNetwork()
	if ip, ok := ips[app]; ok {
		return ip, nil
	}
	// Fall back to any non-tooling attachment, then to anything at all.
	for _, net := range cfg.Networks {
		if net == cfg.ToolingNet {
			continue
		}
		if ip, ok := ips[net]; ok {
			return ip, nil
		}
	}
	if len(ips) > 0 {
		return ips[slices.Sorted(maps.Keys(ips))[0]], nil
	}
	return "", fmt.Errorf("oast: no IP for %s in %v", app, ips)
}
