package labdef

import (
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/go-appsec/sectool-agents/seclab/pkg/operator"
)

// keyPattern matches the names used as compose projects, container
// name suffixes, and ledger ids.
var keyPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]*$`)

// servicePattern matches compose service names, which allow dots and
// uppercase unlike the labdef key names.
var servicePattern = regexp.MustCompile(`^[a-zA-Z0-9._-]+$`)

// capPattern matches docker capability names like NET_ADMIN.
var capPattern = regexp.MustCompile(`^[A-Z][A-Z0-9_]*$`)

// envKeyPattern matches environment variable names.
var envKeyPattern = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// hostnamePattern matches a single dns label.
var hostnamePattern = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9-]*[a-zA-Z0-9])?$`)

// fromPrefix is the required health gate source prefix, followed by a
// vantage key.
const fromPrefix = "vantage:"

type errfFunc = func(path, format string, args ...any)

// Validate checks the cross-field rules from the schema. Parse calls
// it after ApplyDefaults, so hand-built definitions must fill their
// defaults first.
func (d *Definition) Validate() error {
	var errs []error
	errf := func(path, format string, args ...any) {
		errs = append(errs, fmt.Errorf("%s: %s", path, fmt.Sprintf(format, args...)))
	}

	if d.APIVersion != APIVersion {
		errf("apiVersion", "must be %q", APIVersion)
	}
	if !keyPattern.MatchString(d.Name) {
		errf("name", "%q must be a lowercase dns label", d.Name)
	}
	validateSource(d, errf)
	validateStart(d, errf)
	validateBuild(d, errf)
	validateHealth(d, errf)
	validateVantages(d, errf)
	validateNetworks(d, errf)
	validateAccounts(d, errf)
	validateIntentional(d, errf)
	validateNetworkConfig(d, errf)
	validateOAST(d, errf)
	validatePublish(d, errf)
	validateArtifacts(d, errf)
	validateExamples(d, errf)
	validatePlacementField(d.Placement.Box, "placement.box", errf)

	return errors.Join(errs...)
}

func validateSource(d *Definition, errf errfFunc) {
	switch d.Source.Kind {
	case SourceLocalDir:
		if d.Source.Path == "" {
			errf("source.path", "is required for local-dir")
		}
		if len(d.Source.Copy) == 0 {
			errf("source.copy", "is required for local-dir")
		}
	case SourceGit:
		if d.Source.Path == "" {
			errf("source.path", "is required for git")
		}
	case SourceImages:
		if len(d.Source.Copy) > 0 {
			errf("source.copy", "applies to local-dir only")
		}
	default:
		errf("source.kind", "%q must be one of local-dir, git, images", d.Source.Kind)
	}
	// source.path may be absolute (a host path); traversal adds no
	// boundary, the path is resolved from the labdef directory.
	if d.Source.Path != "" {
		if err := validateHostPath(d.Source.Path); err != nil {
			errf("source.path", "%v", err)
		}
	}
	for i, entry := range d.Source.Copy {
		if err := validateRelHostPath(entry); err != nil {
			errf(fmt.Sprintf("source.copy[%d]", i), "%v", err)
		}
	}
}

func validateStart(d *Definition, errf errfFunc) {
	if d.Start.Compose == "" {
		errf("start.compose", "is required")
	} else if err := validateGuestRelPath(d.Start.Compose); err != nil {
		errf("start.compose", "%v", err)
	}
	if d.Start.Project != "" && !keyPattern.MatchString(d.Start.Project) {
		errf("start.project", "%q must be a lowercase dns label", d.Start.Project)
	}
	for i, post := range d.Start.Post {
		if post == "" {
			errf(fmt.Sprintf("start.post[%d]", i), "is empty")
		}
	}
}

func validateBuild(d *Definition, errf errfFunc) {
	for i, step := range d.Build {
		if step.Run == "" {
			errf(fmt.Sprintf("build[%d].run", i), "is empty")
		}
	}
}

func validateHealth(d *Definition, errf errfFunc) {
	if len(d.Health) == 0 {
		errf("health", "at least one gate is required")
		return
	}
	seen := make(map[string]struct{}, len(d.Health))
	for i, g := range d.Health {
		path := fmt.Sprintf("health[%d]", i)
		if g.Name == "" {
			errf(path+".name", "is required")
		} else if _, dup := seen[g.Name]; dup {
			errf(path+".name", "duplicates gate %q", g.Name)
		} else {
			seen[g.Name] = struct{}{}
		}
		key, ok := strings.CutPrefix(g.From, fromPrefix)
		if !ok || key == "" {
			errf(path+".from", "must be %s<name>", fromPrefix)
		} else if _, declared := d.Vantages[key]; !declared {
			errf(path+".from", "vantage %q is not declared", key)
		}
		switch {
		case g.HTTP != nil && g.Script != "":
			errf(path, "http and script are mutually exclusive")
		case g.HTTP != nil:
			if !strings.HasPrefix(g.HTTP.URL, "http://") && !strings.HasPrefix(g.HTTP.URL, "https://") {
				errf(path+".http.url", "must be an http(s) URL")
			}
			if g.HTTP.Status < 100 || g.HTTP.Status > 599 {
				errf(path+".http.status", "%d is not a valid status", g.HTTP.Status)
			}
			if g.HTTP.Timeout <= 0 {
				errf(path+".http.timeout", "must be positive")
			}
		case g.Script != "":
			if err := validateGuestRelPath(g.Script); err != nil {
				errf(path+".script", "%v", err)
			}
		default:
			errf(path, "needs http or script")
		}
		if g.Timeout <= 0 {
			errf(path+".timeout", "must be positive")
		}
	}
}

func validateVantages(d *Definition, errf errfFunc) {
	if len(d.Vantages) == 0 {
		errf("vantages", "at least one vantage is required")
		return
	}
	for _, key := range slices.Sorted(maps.Keys(d.Vantages)) {
		path := "vantages." + key
		v := d.Vantages[key]
		if !keyPattern.MatchString(key) {
			errf(path, "name must be a lowercase dns label")
		}
		if v.Image == "" {
			errf(path+".image", "is required")
		}
		if len(v.Networks) == 0 {
			errf(path+".networks", "at least one network is required")
		}
		for i, net := range v.Networks {
			if !isValidNetworkRef(net, d.Networks) {
				errf(fmt.Sprintf("%s.networks[%d]", path, i), "network %q is not declared", net)
			}
		}
		for i, c := range v.Command {
			if strings.TrimSpace(c) == "" {
				errf(fmt.Sprintf("%s.command[%d]", path, i), "command entries must be non-empty strings")
			}
		}
		for i, capName := range v.Caps {
			if !capPattern.MatchString(capName) {
				errf(fmt.Sprintf("%s.caps[%d]", path, i), "%q must be a docker capability name", capName)
			}
		}
		for i, dev := range v.Devices {
			if !strings.HasPrefix(dev, "/dev/") {
				errf(fmt.Sprintf("%s.devices[%d]", path, i), "%q must be an absolute /dev path", dev)
			}
		}
		for _, name := range slices.Sorted(maps.Keys(v.Env)) {
			envPath := path + ".env." + name
			if !envKeyPattern.MatchString(name) {
				errf(envPath, "%q must be an environment variable name", name)
			}
			if v.Env[name] == "" {
				errf(envPath, "is empty")
			}
		}
		if v.DNS != "" {
			addr, err := netip.ParseAddr(v.DNS)
			if err != nil {
				errf(path+".dns", "%q must be an IP address, not a hostname", v.DNS)
			} else if addr.Zone() != "" {
				errf(path+".dns", "zoned addresses are not allowed")
			}
		}
		if v.Hostname != "" && !hostnamePattern.MatchString(v.Hostname) {
			errf(path+".hostname", "%q must be a dns label", v.Hostname)
		}
		validatePlacementField(v.Box, path+".box", errf)
	}
}

func validateNetworks(d *Definition, errf errfFunc) {
	for _, key := range slices.Sorted(maps.Keys(d.Networks)) {
		path := "networks." + key
		if key == ToolingNetwork {
			errf(path, "is reserved for the controller")
			continue
		}
		if !keyPattern.MatchString(key) {
			errf(path, "name must be a lowercase dns label")
		}
		validatePlacementField(d.Networks[key].Box, path+".box", errf)
	}
}

func validateAccounts(d *Definition, errf errfFunc) {
	for _, key := range slices.Sorted(maps.Keys(d.Accounts)) {
		path := "accounts." + key
		acct := d.Accounts[key]
		if !keyPattern.MatchString(key) {
			errf(path, "name must be a lowercase dns label")
		}
		if acct.Create.Service == "" {
			errf(path+".create.service", "is required")
		} else if !servicePattern.MatchString(acct.Create.Service) {
			errf(path+".create.service", "%q must be a compose service name", acct.Create.Service)
		}
		if acct.Create.Run == "" {
			errf(path+".create.run", "is required")
		}
		if acct.Tier == "" {
			errf(path+".tier", "is required")
			continue
		}
		switch acct.Tier {
		case "admin", "user", "service":
		default:
			errf(path+".tier", "%q must be one of admin, user, service", acct.Tier)
		}
	}
}

func validateIntentional(d *Definition, errf errfFunc) {
	seen := make(map[string]struct{}, len(d.Intentional))
	for i, entry := range d.Intentional {
		path := fmt.Sprintf("intentional[%d]", i)
		if entry.ID == "" {
			errf(path+".id", "is required")
		} else if !keyPattern.MatchString(entry.ID) {
			errf(path+".id", "%q must be a lowercase dns label", entry.ID)
		} else if _, dup := seen[entry.ID]; dup {
			errf(path+".id", "duplicates entry %q", entry.ID)
		} else {
			seen[entry.ID] = struct{}{}
		}
		switch entry.Tier {
		case TierBaseline, TierWeakening, TierDemo:
		default:
			errf(path+".tier", "%q must be one of baseline, weakening, demo", entry.Tier)
		}
		if entry.Description == "" {
			errf(path+".description", "is required for attribution")
		}
		if !operator.Valid(entry.Apply.Op) {
			errf(path+".apply.op", "%q is not in the operator vocabulary", entry.Apply.Op)
		} else {
			// Intentional supports set_env and compose_override only
			switch entry.Apply.Op {
			case operator.OpSetEnv, operator.OpComposeOverride:
			default:
				errf(path+".apply.op", "%q is not yet supported under intentional; use set_env or compose_override", entry.Apply.Op)
			}
			// Bring-up cannot replay compose overrides, baseline is set_env only
			if entry.Tier == TierBaseline && entry.Apply.Op != operator.OpSetEnv {
				errf(path+".apply.op", "baseline intentional entries support set_env only; compose_override is mutation-only")
			}
		}
		if entry.Apply.Op == operator.OpSetEnv {
			if entry.Apply.Service == "" {
				errf(path+".apply.service", "is required for set_env")
			}
			if len(entry.Apply.Env) == 0 {
				errf(path+".apply.env", "is required for set_env")
			}
		}
		if (entry.Apply.Op == operator.OpSetEnv || entry.Apply.Op == operator.OpComposeOverride) && entry.Apply.Service != "" && !servicePattern.MatchString(entry.Apply.Service) {
			errf(path+".apply.service", "%q must be a compose service name", entry.Apply.Service)
		}
	}
}

func validateNetworkConfig(d *Definition, errf errfFunc) {
	switch d.Network.Mode {
	case NetIsolate, NetOpen, NetPreRun:
	default:
		errf("network.mode", "%q must be one of isolate, open, pre-run", d.Network.Mode)
	}
	for i, entry := range d.Network.Allow {
		if err := validateCIDR(entry); err != nil {
			errf(fmt.Sprintf("network.allow[%d]", i), "%v", err)
			continue
		}
		if d.Network.Mode != NetOpen && isDefaultRoute(entry) {
			errf(fmt.Sprintf("network.allow[%d]", i), "default route under %s neutralises the cutoff; use network.mode open", d.Network.Mode)
		}
	}
}

// isDefaultRoute reports whether the entry is a zero-length prefix.
func isDefaultRoute(raw string) bool {
	prefix, err := netip.ParsePrefix(raw)
	return err == nil && prefix.Bits() == 0
}

func validateOAST(d *Definition, errf errfFunc) {
	switch d.OAST.Mode {
	case OASTInBox, OASTPublic:
	default:
		errf("oast.mode", "%q must be one of in-box, public", d.OAST.Mode)
		return
	}
	if d.OAST.Mode == OASTPublic && d.Network.Mode != NetOpen {
		errf("oast.mode", "public requires network.mode open: under isolate the cutoff blocks callbacks to a public server")
	}
}

func validatePublish(d *Definition, errf errfFunc) {
	seen := make(map[string]struct{}, len(d.Publish))
	ports := make(map[portKey]string, len(d.Publish))
	for i, raw := range d.Publish {
		path := fmt.Sprintf("publish[%d]", i)
		service, port, proto, err := SplitPublish(raw)
		if err != nil {
			errf(path, "%v", err)
			continue
		}
		if !servicePattern.MatchString(service) {
			errf(path, "%q must be a compose service name", service)
		}
		id := fmt.Sprintf("%s:%d:%s", service, port, proto)
		if _, dup := seen[id]; dup {
			errf(path, "duplicates %q", id)
		} else {
			seen[id] = struct{}{}
		}
		key := portKey{port: port, proto: proto}
		if owner, dup := ports[key]; dup {
			errf(path, "port %d %s is already published by %q", port, proto, owner)
		} else {
			ports[key] = service
		}
	}
}

// portKey is one host port collision key: the same port may publish
// once per protocol.
type portKey struct {
	port  int
	proto string
}

// SplitPublish parses one publish entry: service:port with an optional
// /tcp or /udp suffix. An entry without a suffix is tcp.
func SplitPublish(raw string) (string, int, string, error) {
	service, portStr, found := strings.Cut(raw, ":")
	if !found || service == "" || portStr == "" {
		return "", 0, "", fmt.Errorf("%q must be service:port", raw)
	}
	proto := "tcp"
	portPart := portStr
	if part, suffix, ok := strings.Cut(portStr, "/"); ok {
		switch suffix {
		case "tcp", "udp":
			proto = suffix
			portPart = part
		default:
			return "", 0, "", fmt.Errorf("%q: protocol must be tcp or udp", raw)
		}
	}
	port, err := strconv.Atoi(portPart)
	if err != nil || port < 1 || port > 65535 {
		return "", 0, "", fmt.Errorf("%q: port must be 1-65535", raw)
	}
	return service, port, proto, nil
}

func validateArtifacts(d *Definition, errf errfFunc) {
	for i, raw := range d.Artifacts {
		if err := validateGuestAbsPath(raw); err != nil {
			errf(fmt.Sprintf("artifacts[%d]", i), "%v", err)
		}
	}
}

func validateExamples(d *Definition, errf errfFunc) {
	for i, raw := range d.Examples {
		if err := validateRelHostPath(raw); err != nil {
			errf(fmt.Sprintf("examples[%d]", i), "%v", err)
		}
	}
}

// validatePlacementField accepts only the default box.
func validatePlacementField(box, path string, errf errfFunc) {
	if box != "" && box != "default" {
		errf(path, "%q is not the default box; only the default box is supported", box)
	}
}

// isValidNetworkRef accepts declared labdef networks plus the implicit
// tooling network.
func isValidNetworkRef(name string, declared map[string]Network) bool {
	if name == ToolingNetwork {
		return true
	}
	_, ok := declared[name]
	return ok
}

// validateHostPath checks a host-side path that may be absolute (a
// host path) or labdef-relative. `..` is allowed: the path is resolved
// explicitly against the labdef directory, so traversal adds no
// boundary there.
func validateHostPath(raw string) error {
	if raw == "" {
		return errors.New("is empty")
	}
	return nil
}

// validateRelHostPath checks a host-side path relative to the labdef:
// relative, no dot-dot escape, non-empty.
func validateRelHostPath(raw string) error {
	if raw == "" {
		return errors.New("is empty")
	}
	if strings.HasPrefix(raw, "/") {
		return errors.New("must be relative to the labdef")
	}
	if slices.Contains(strings.Split(raw, "/"), "..") {
		return errors.New("must not escape the labdef directory")
	}
	return nil
}

// validateGuestRelPath checks a path relative to /lab/src in the box.
func validateGuestRelPath(raw string) error {
	if raw == "" {
		return errors.New("is empty")
	}
	if strings.HasPrefix(raw, "/") {
		return errors.New("must be relative to /lab/src")
	}
	if slices.Contains(strings.Split(raw, "/"), "..") {
		return errors.New("must not escape /lab/src")
	}
	return nil
}

// validateGuestAbsPath checks a guest absolute path used for artifact
// pulls, wildcards allowed and traversal rejected.
func validateGuestAbsPath(raw string) error {
	if raw == "" {
		return errors.New("is empty")
	}
	if !strings.HasPrefix(raw, "/") {
		return errors.New("must be an absolute guest path")
	}
	if slices.Contains(strings.Split(raw, "/"), "..") {
		return errors.New("must not traverse upward")
	}
	return nil
}

// validateCIDR accepts CIDR or IP entries, rejecting hostnames and zoned
// addresses like box.normalizeCIDR.
func validateCIDR(raw string) error {
	if prefix, err := netip.ParsePrefix(raw); err == nil {
		if prefix.Addr().Zone() != "" {
			return errors.New("zoned addresses are not allowed")
		}
		return nil
	}
	addr, err := netip.ParseAddr(raw)
	if err != nil {
		return errors.New("must be a CIDR or IP, not a hostname")
	}
	if addr.Zone() != "" {
		return errors.New("zoned addresses are not allowed")
	}
	return nil
}
