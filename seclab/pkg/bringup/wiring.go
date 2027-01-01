package bringup

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/go-appsec/sectool-agents/seclab/pkg/box"
	"github.com/go-appsec/sectool-agents/seclab/pkg/labdef"
	"github.com/go-appsec/sectool-agents/seclab/pkg/runstate"
)

// BootPublishPorts lists the guest ports QEMU must forward at boot: one
// per labdef publish entry, with host ports allocated by the manager.
func BootPublishPorts(def *labdef.Definition) []box.PublishedPort {
	entries, err := def.PublishEntries()
	if err != nil {
		return nil
	}
	ports := make([]box.PublishedPort, 0, len(entries))
	for _, entry := range entries {
		ports = append(ports, box.PublishedPort{Guest: entry.Port, Proto: entry.Proto})
	}
	return ports
}

// PublishMappings joins the labdef publish list with the host ports the
// manager allocated at boot. Allocations key by guest port and protocol,
// matching the labdef validation's duplicate rule.
func PublishMappings(allocated []box.PublishedPort, def *labdef.Definition) ([]runstate.PublishedMapping, error) {
	entries, err := def.PublishEntries()
	if err != nil {
		return nil, err
	}
	hostByPort := make(map[string]int, len(allocated))
	for _, p := range allocated {
		hostByPort[fmt.Sprintf("%d/%s", p.Guest, protoOrDefault(p.Proto))] = p.Host
	}
	mappings := make([]runstate.PublishedMapping, 0, len(entries))
	for _, entry := range entries {
		host, ok := hostByPort[fmt.Sprintf("%d/%s", entry.Port, protoOrDefault(entry.Proto))]
		if !ok {
			return nil, fmt.Errorf("publish %s:%d was not allocated at boot", entry.Service, entry.Port)
		}
		mappings = append(mappings, runstate.PublishedMapping{
			Service:       entry.Service,
			ContainerPort: entry.Port,
			GuestPort:     entry.Port,
			HostPort:      host,
			Proto:         entry.Proto,
		})
	}
	return mappings, nil
}

// PublishDrift reports whether the boot-time publish set differs from
// what the definition now needs, comparing guest port and protocol
// pairs as sets. A caller holding a live box uses it to decide a
// re-boot instead of failing on an unallocated port.
func PublishDrift(allocated, want []box.PublishedPort) bool {
	key := func(p box.PublishedPort) string {
		proto := p.Proto
		if proto == "" {
			proto = "tcp"
		}
		return fmt.Sprintf("%d/%s", p.Guest, proto)
	}
	allocSet := make(map[string]struct{}, len(allocated))
	for _, p := range allocated {
		allocSet[key(p)] = struct{}{}
	}
	wantSet := make(map[string]struct{}, len(want))
	for _, p := range want {
		wantSet[key(p)] = struct{}{}
	}
	if len(allocSet) != len(wantSet) {
		return true
	}
	for k := range wantSet {
		if _, ok := allocSet[k]; !ok {
			return true
		}
	}
	return false
}

// PrepareRunDir creates the run directory layout: the labdef
// copy, plus empty chronicles and findings directories.
func PrepareRunDir(runDir, labdefPath string) error {
	if err := os.MkdirAll(runDir, 0o755); err != nil {
		return err
	}
	for _, dir := range []string{"chronicles", "findings"} {
		if err := os.MkdirAll(filepath.Join(runDir, dir), 0o755); err != nil {
			return err
		}
	}
	data, err := os.ReadFile(labdefPath)
	if err != nil {
		return fmt.Errorf("read labdef: %w", err)
	}
	if err := os.WriteFile(filepath.Join(runDir, "labdef.yaml"), data, 0o644); err != nil {
		return fmt.Errorf("copy labdef: %w", err)
	}
	return nil
}
