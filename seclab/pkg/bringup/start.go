package bringup

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/go-analyze/bulk"

	"github.com/go-appsec/sectool-agents/seclab/pkg/labdef"
	"github.com/go-appsec/sectool-agents/seclab/pkg/runstate"
	"github.com/go-appsec/sectool-agents/seclab/pkg/shellx"
)

// compose override files the executor owns inside /lab/src.
const (
	publishOverrideFile  = "seclab.override.yaml"
	baselineOverrideFile = "seclab-baseline.yaml"

	// vantageRunningWait is how long a vantage must stay up before the
	// step trusts it (images whose ENTRYPOINT exits immediately).
	vantageRunningWait = 2 * time.Second

	// publishProbeTimeout bounds one HTTP liveness probe of a published
	// port, the caller polls so a short per-probe cap is fine.
	publishProbeTimeout = 3 * time.Second
)

// stepNetworks creates the controller-owned docker networks and records
// the docker bridge gateway IPs the resolver
// listens on. The tooling network is implicit and always created.
func (e *Executor) stepNetworks(ctx context.Context, log *stepLog) (string, error) {
	if _, err := e.runSudo(ctx, log, "docker network inspect "+shellx.Quote(labdef.ToolingNetwork)+" >/dev/null 2>&1 || docker network create "+labdef.ToolingNetwork); err != nil {
		return "", err
	}
	created := 0
	for _, name := range slices.Sorted(maps.Keys(e.Def.Networks)) {
		net := e.Def.Networks[name]
		create := "docker network create"
		if net.Internal {
			create += " --internal"
		}
		cmd := "docker network inspect " + shellx.Quote(name) + " >/dev/null 2>&1 || " + create + " " + shellx.Quote(name)
		if _, err := e.runSudo(ctx, log, cmd); err != nil {
			return "", err
		}
		created++
	}

	e.gateways = nil
	names := bulk.SlicePrepend(labdef.ToolingNetwork, slices.Sorted(maps.Keys(e.Def.Networks)))
	for _, name := range names {
		res, err := e.runSudo(ctx, log, fmt.Sprintf(
			"docker network inspect %s --format '{{(index .IPAM.Config 0).Gateway}}'", shellx.Quote(name)))
		if err != nil {
			return "", err
		}
		gateway := strings.TrimSpace(res.Stdout)
		if gateway == "" {
			return "", fmt.Errorf("network %s: no bridge gateway", name)
		}
		e.gateways = append(e.gateways, gateway)
	}
	return fmt.Sprintf("%d labdef networks, gateways %s", created, strings.Join(e.gateways, ", ")), nil
}

// vantageRunFlags renders the capability flags for one vantage:
// cap-add, device, dns, hostname, and env entries, shell-quoted.
func vantageRunFlags(v labdef.Vantage) string {
	var b strings.Builder
	for _, capName := range v.Caps {
		b.WriteString(" --cap-add " + shellx.Quote(capName))
	}
	for _, dev := range v.Devices {
		b.WriteString(" --device " + shellx.Quote(dev))
	}
	if v.DNS != "" {
		b.WriteString(" --dns " + shellx.Quote(v.DNS))
	}
	if v.Hostname != "" {
		b.WriteString(" --hostname " + shellx.Quote(v.Hostname))
	}
	for _, key := range slices.Sorted(maps.Keys(v.Env)) {
		b.WriteString(" -e " + shellx.Quote(key+"="+v.Env[key]))
	}
	return b.String()
}

// stepVantages starts one container per vantage key with plain
// docker run. Every container idles until teardown via an overridden
// entrypoint unless the labdef declares command, so images whose
// ENTRYPOINT exits immediately stay running.
func (e *Executor) stepVantages(ctx context.Context, log *stepLog) (string, error) {
	// The pull-images step gathered every image while the network was
	// warm, so isolate and pre-run refuse to pull and a missed image
	// fails loudly instead of timing out on the uplink.
	var pullPolicy string
	if e.Policy.Mode != labdef.NetOpen {
		pullPolicy = " --pull never"
	}
	var started int
	for _, key := range slices.Sorted(maps.Keys(e.Def.Vantages)) {
		vantage := e.Def.Vantages[key]
		name := VantageContainer(key)
		networks := slices.Clone(vantage.Networks)
		slices.Sort(networks)
		// Remove any stale container left by a failed start
		recreate := "docker rm -f " + shellx.Quote(name) + " 2>/dev/null || true; "
		var cmd string
		if len(vantage.Command) > 0 {
			// Explicit keepalive: the list rides after the image like
			// compose command, each element shell-quoted.
			parts := make([]string, 0, len(vantage.Command))
			for _, c := range vantage.Command {
				parts = append(parts, shellx.Quote(c))
			}
			cmd = fmt.Sprintf("docker run -d --name %s --label seclab.role=vantage --label seclab.vantage=%s --network %s%s%s %s %s",
				shellx.Quote(name), shellx.Quote(key), shellx.Quote(networks[0]), pullPolicy, vantageRunFlags(vantage), shellx.Quote(vantage.Image), strings.Join(parts, " "))
		} else {
			cmd = fmt.Sprintf("docker run -d --name %s --label seclab.role=vantage --label seclab.vantage=%s --network %s%s%s --entrypoint /bin/sh %s -c %s",
				shellx.Quote(name), shellx.Quote(key), shellx.Quote(networks[0]), pullPolicy, vantageRunFlags(vantage), shellx.Quote(vantage.Image), shellx.Quote("exec sleep infinity"))
		}
		if _, err := e.runSudo(ctx, log, recreate+cmd); err != nil {
			return "", err
		}
		for _, net := range networks[1:] {
			if _, err := e.runSudo(ctx, log, fmt.Sprintf("docker network connect %s %s",
				shellx.Quote(net), shellx.Quote(name))); err != nil {
				return "", err
			}
		}
		if err := e.checkVantageRunning(ctx, key, name); err != nil {
			return "", err
		}
		started++
	}
	return fmt.Sprintf("%d vantages", started), nil
}

// checkVantageRunning turns a vantage image that exits immediately into
// a clear start failure with the container's logs instead of a silent
// health-red later.
func (e *Executor) checkVantageRunning(ctx context.Context, key, name string) error {
	deadline := time.Now().Add(vantageRunningWait)
	for {
		res, err := e.probeSudo(ctx, "docker inspect -f '{{.State.Running}}' "+shellx.Quote(name))
		if err != nil {
			return fmt.Errorf("vantage %s: %w", key, err)
		}
		if strings.TrimSpace(res.Stdout) == "true" {
			return nil
		}
		if !time.Now().Before(deadline) {
			logRes, _ := e.probeSudo(ctx, "docker logs --tail 50 "+shellx.Quote(name)+" 2>&1")
			stateRes, _ := e.probeSudo(ctx, "docker inspect -f '{{.State.Status}} exit={{.State.ExitCode}}' "+shellx.Quote(name))
			return fmt.Errorf("vantage %s is not running after %s: state %s, logs: %s (image must have /bin/sh and sleep, or declare command)",
				key, vantageRunningWait, strings.TrimSpace(stateRes.Stdout), strings.TrimSpace(logRes.Stdout))
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(e.PollInterval):
		}
	}
}

// VantageContainer is the container name for one vantage key.
func VantageContainer(key string) string {
	return "seclab-vantage-" + key
}

// composeCmd renders a compose command line in /lab/src with every
// override file the executor has written so far.
func (e *Executor) composeCmd(args string) string {
	files := bulk.SlicePrepend(e.Def.Start.Compose, e.composeFiles)
	quoted := make([]string, 0, len(files))
	for _, f := range files {
		quoted = append(quoted, "-f "+shellx.Quote(f))
	}
	return fmt.Sprintf("cd %s && docker compose %s -p %s %s",
		guestSourceDir, strings.Join(quoted, " "), shellx.Quote(e.Def.Start.Project), args)
}

// ComposeFiles returns the compose file list bring-up resolves: the labdef
// compose file plus every override file it wrote, in -f order. The operator
// appends its own mutation file after these.
func (e *Executor) ComposeFiles() []string {
	return bulk.SlicePrepend(e.Def.Start.Compose, e.composeFiles)
}

// composeConfig is the subset of `compose config --format json` the
// executor reads.
type composeConfig struct {
	Services map[string]composeServiceConfig `json:"services"`
	Networks map[string]composeNetworkConfig `json:"networks"`
}

type composeServiceConfig struct {
	Image  string              `json:"image"`
	Ports  []composePortConfig `json:"ports"`
	Expose []string            `json:"expose"`
}

type composePortConfig struct {
	Target    int    `json:"target"`
	Published any    `json:"published"`
	Protocol  string `json:"protocol"`
}

type composeNetworkConfig struct {
	External bool   `json:"external"`
	Name     string `json:"name"`
}

// resolveComposeConfig runs `compose config --format json` in /lab/src
// and parses the resolved project model the executor reads.
func (e *Executor) resolveComposeConfig(ctx context.Context, log *stepLog) (composeConfig, error) {
	res, err := e.runSudo(ctx, log, e.composeCmd("config --format json"))
	if err != nil {
		return composeConfig{}, err
	}
	var cfg composeConfig
	if err := json.Unmarshal([]byte(res.Stdout), &cfg); err != nil {
		return composeConfig{}, fmt.Errorf("parse compose config: %w", err)
	}
	return cfg, nil
}

// stepStart brings the compose project up. The service
// names the schema defers to runtime are checked here, after compose
// config resolves, along with the external-network contract.
func (e *Executor) stepStart(ctx context.Context, log *stepLog) (string, error) {
	cfg, err := e.resolveComposeConfig(ctx, log)
	if err != nil {
		return "", err
	}

	if err := e.checkRuntimeServices(cfg); err != nil {
		return "", err
	}
	if err := e.checkExternalNetworks(cfg); err != nil {
		return "", err
	}
	if err := e.checkPublishTargets(ctx, log, cfg); err != nil {
		return "", err
	}

	if e.Policy.Mode == labdef.NetPreRun {
		// Every image must already be present, nothing may be pulled.
		for _, service := range slices.Sorted(maps.Keys(cfg.Services)) {
			image := cfg.Services[service].Image
			if _, err := e.runSudo(ctx, log, "docker image inspect "+shellx.Quote(image)); err != nil {
				return "", fmt.Errorf("pre-run: image %s is not present in the box", image)
			}
		}
	}

	if len(e.Publish) > 0 {
		override, err := renderPortOverride(e.Publish)
		if err != nil {
			return "", err
		}
		if err := e.writeGuestFile(ctx, log, guestSourceDir+"/"+publishOverrideFile, override, 0o644); err != nil {
			return "", err
		}
		e.composeFiles = append(e.composeFiles, publishOverrideFile)
	}

	up := "up -d --wait --wait-timeout " + strconv.FormatInt(int64(e.gateWaitTimeout().Seconds()), 10)
	if e.Policy.Mode != labdef.NetOpen {
		up += " --pull never"
	}
	if _, err := e.runSudo(ctx, log, e.composeCmd(up)); err != nil {
		return "", err
	}

	for _, post := range e.Def.Start.Post {
		postCtx, cancel := context.WithTimeout(ctx, e.BuildStepTimeout)
		_, err := e.run(postCtx, log, "cd "+guestSourceDir+" && "+post)
		cancel()
		if err != nil {
			return "", err
		}
	}
	detail := "compose up"
	if len(e.Publish) > 0 {
		detail += " with " + strconv.Itoa(len(e.Publish)) + " published ports"
	}
	return detail, nil
}

// checkRuntimeServices validates publish and account service names
// against the resolved compose config (schema rule: checked at runtime,
// not at parse time).
func (e *Executor) checkRuntimeServices(cfg composeConfig) error {
	var errs []string
	for _, entry := range e.Publish {
		if _, ok := cfg.Services[entry.Service]; !ok {
			errs = append(errs, fmt.Sprintf("publish %s:%d: service %q is not in the compose file",
				entry.Service, entry.ContainerPort, entry.Service))
		}
	}
	for _, name := range slices.Sorted(maps.Keys(e.Def.Accounts)) {
		service := e.Def.Accounts[name].Create.Service
		if _, ok := cfg.Services[service]; !ok {
			errs = append(errs, fmt.Sprintf("account %q: service %q is not in the compose file", name, service))
		}
	}
	if len(errs) > 0 {
		return fmt.Errorf("%s", strings.Join(errs, "; "))
	}
	return nil
}

// checkExternalNetworks proves the compose file joins the
// controller-created networks instead of letting compose create its own
// project-prefixed copies the app would never share with the vantages.
func (e *Executor) checkExternalNetworks(cfg composeConfig) error {
	var errs []string
	for name := range e.Def.Networks {
		resolved, ok := cfg.Networks[name]
		if !ok {
			errs = append(errs, fmt.Sprintf("network %q: the compose file does not declare it; add it with external: true and name: %s", name, name))
			continue
		}
		if !resolved.External {
			errs = append(errs, fmt.Sprintf("network %q: must be declared external: true in the compose file so compose joins the controller-created network", name))
		} else if resolved.Name != "" && resolved.Name != name {
			errs = append(errs, fmt.Sprintf("network %q: external network name %q must match the labdef network name", name, resolved.Name))
		}
	}
	if len(errs) > 0 {
		return fmt.Errorf("%s", strings.Join(errs, "; "))
	}
	return nil
}

// checkPublishTargets proves each publish entry's container port is
// actually exposed by its service, since compose resolves nothing for ports.
// A ports entry with a matching target and protocol satisfies the check,
// as does an expose string of "<port>" (tcp) or "<port>/<proto>". When the
// service declares neither, the image's EXPOSE metadata is accepted:
// `docker compose config` does not fold it in.
func (e *Executor) checkPublishTargets(ctx context.Context, log *stepLog, cfg composeConfig) error {
	var errs []string
	for _, entry := range e.Publish {
		svc, ok := cfg.Services[entry.Service]
		if !ok {
			continue
		}
		if svc.exposesPort(entry.ContainerPort, protoOrDefault(entry.Proto)) {
			continue
		}
		if e.imageExposes(ctx, log, svc.Image, entry.ContainerPort, protoOrDefault(entry.Proto)) {
			continue
		}
		errs = append(errs, fmt.Sprintf("publish %s:%d: service %q does not expose container port %d %s (add an expose or ports entry)",
			entry.Service, entry.ContainerPort, entry.Service, entry.ContainerPort, protoOrDefault(entry.Proto)))
	}
	if len(errs) > 0 {
		return fmt.Errorf("%s", strings.Join(errs, "; "))
	}
	return nil
}

// imageExposes inspects the service image's EXPOSE metadata and reports
// whether it covers port on proto. A missing image, a failed inspect, or
// no matching entry reports false so the caller keeps its error.
func (e *Executor) imageExposes(ctx context.Context, log *stepLog, image string, port int, proto string) bool {
	if image == "" {
		return false
	}
	res, err := e.runSudo(ctx, log, "docker image inspect --format '{{json .Config.ExposedPorts}}' "+shellx.Quote(image))
	if err != nil {
		return false
	}
	var exposed map[string]any
	if err := json.Unmarshal([]byte(strings.TrimSpace(res.Stdout)), &exposed); err != nil {
		return false
	}
	if _, ok := exposed[fmt.Sprintf("%d/%s", port, proto)]; ok {
		return true
	}
	if proto == "tcp" {
		_, ok := exposed[strconv.Itoa(port)]
		return ok
	}
	return false
}

// protoOrDefault collapses an empty declared protocol to tcp.
func protoOrDefault(proto string) string {
	if proto == "" {
		return "tcp"
	}
	return proto
}

// exposesPort reports whether the service's ports or expose entries
// cover container port on proto. An undeclared protocol counts as tcp
// only: a udp publish needs an explicit udp declaration.
func (s composeServiceConfig) exposesPort(port int, proto string) bool {
	for _, p := range s.Ports {
		if p.Target != port {
			continue
		}
		declared := p.Protocol
		if declared == "" || declared == "tcp" {
			if proto == "tcp" {
				return true
			}
			continue
		}
		if declared == proto {
			return true
		}
	}
	for _, raw := range s.Expose {
		portStr, declared, _ := strings.Cut(raw, "/")
		if declared == "" {
			declared = "tcp"
		}
		if portStr == strconv.Itoa(port) && declared == proto {
			return true
		}
	}
	return false
}

// stepPublish verifies each pre-allocated host port is live with an
// HTTP GET that accepts any response
func (e *Executor) stepPublish(ctx context.Context, log *stepLog) (string, error) {
	if len(e.Publish) == 0 {
		log.printf("nothing published\n")
		return "", errSkipped
	}
	for _, mapping := range e.Publish {
		if err := e.waitForPublish(ctx, log, mapping); err != nil {
			return "", err
		}
	}
	e.State.Published = e.Publish
	return fmt.Sprintf("%d published ports live", len(e.Publish)), nil
}

func (e *Executor) waitForPublish(ctx context.Context, log *stepLog, mapping runstate.PublishedMapping) error {
	if mapping.Proto == "udp" {
		log.printf("publish %s:%d udp: no HTTP probe, health gates cover it\n", mapping.Service, mapping.ContainerPort)
		return nil
	}
	addr := fmt.Sprintf("http://127.0.0.1:%d/", mapping.HostPort)
	wait := e.PublishWait
	if wait <= 0 {
		wait = DefaultPublishWait
	}
	deadline := time.Now().Add(wait)
	client := &http.Client{Timeout: publishProbeTimeout}
	for {
		req, reqErr := http.NewRequestWithContext(ctx, http.MethodGet, addr, nil)
		if reqErr != nil {
			return fmt.Errorf("publish %s:%d: %w", mapping.Service, mapping.ContainerPort, reqErr)
		}
		res, err := client.Do(req)
		if err == nil {
			_ = res.Body.Close()
			log.printf("publish %s:%d live on %s (status %d)\n", mapping.Service, mapping.ContainerPort, addr, res.StatusCode)
			return nil
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if !time.Now().Before(deadline) {
			return fmt.Errorf("publish %s:%d: %s is not reachable: %w",
				mapping.Service, mapping.ContainerPort, addr, err)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(e.PollInterval):
		}
	}
}

// gateWaitTimeout sums the health gate timeouts as the compose up
// --wait budget, floored so trivial labdefs still get a usable window.
func (e *Executor) gateWaitTimeout() time.Duration {
	var sum time.Duration
	for _, gate := range e.Def.Health {
		if gate.Timeout > 0 {
			sum += gate.Timeout
		}
	}
	return max(60*time.Second, sum)
}

// renderPortOverride writes the compose override binding each published
// container port to its guest port. Compose must not publish the same
// ports itself, the override owns publishing.
func renderPortOverride(mappings []runstate.PublishedMapping) ([]byte, error) {
	ports := make(map[string]composeService)
	for _, m := range mappings {
		svc := ports[m.Service]
		if m.Proto == "udp" {
			svc.Ports = append(svc.Ports, fmt.Sprintf("%d:%d/udp", m.ContainerPort, m.GuestPort))
		} else {
			svc.Ports = append(svc.Ports, fmt.Sprintf("%d:%d", m.ContainerPort, m.GuestPort))
		}
		ports[m.Service] = svc
	}
	return marshalComposeOverride(composeOverride{Services: ports})
}

// composeOverride is the YAML shape of the executor's override files.
type composeOverride struct {
	Services map[string]composeService `yaml:"services"`
}

type composeService struct {
	Environment map[string]string `yaml:"environment,omitempty"`
	Ports       []string          `yaml:"ports,omitempty"`
}
