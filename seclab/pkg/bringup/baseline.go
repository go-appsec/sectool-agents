package bringup

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/go-analyze/bulk"

	"github.com/go-appsec/sectool-agents/secagent/util"
	"github.com/go-appsec/sectool-agents/seclab/pkg/labdef"
	"github.com/go-appsec/sectool-agents/seclab/pkg/operator"
	"github.com/go-appsec/sectool-agents/seclab/pkg/runstate"
	"github.com/go-appsec/sectool-agents/seclab/pkg/shellx"
	"gopkg.in/yaml.v3"
)

// stepBaselineEnv applies the baseline-tier intentional entries before
// the start step, rendering seclab-baseline.yaml into the compose file
// list so stepStart's `compose up` already includes it.
func (e *Executor) stepBaselineEnv(ctx context.Context, log *stepLog) (string, error) {
	entries := baselineEntries(e.Def)
	if err := e.applyIntentional(ctx, log, entries); err != nil {
		return "", err
	}
	if len(entries) == 0 {
		return "no baseline-tier entries", nil
	}
	return "baseline env applied to " + strconv.Itoa(len(entries)) + " services", nil
}

// stepBaseline captures the baseline state on the first green bring-up.
// A replay after a recreate verifies the lab still
// matches the stored baseline variant and never rewrites the file.
func (e *Executor) stepBaseline(ctx context.Context, log *stepLog) (string, error) {
	if !e.recordBaseline {
		variant := e.baselineTierVariant()
		stored, err := LoadBaseline(e.State.Dir())
		if err != nil {
			return "", fmt.Errorf("replay without a stored baseline to compare against: %w", err)
		}
		if variant != stored.Variant {
			return "", fmt.Errorf("baseline drift after replay: ledger baseline variant %s, stored %s", shortHash(variant), shortHash(stored.Variant))
		}
		e.State.Variant = stored.Variant
		return "replay matches baseline variant " + shortHash(stored.Variant), nil
	}
	baseline, err := e.captureBaseline(ctx, log)
	if err != nil {
		return "", err
	}
	baseline.CapturedAt = time.Now().UTC().Format(time.RFC3339)
	if err := SaveBaseline(e.State.Dir(), baseline); err != nil {
		return "", err
	}
	e.State.Variant = baseline.Variant
	return "variant " + shortHash(baseline.Variant) + ", " + strconv.Itoa(len(baseline.Containers)) + " containers", nil
}

// baselineTierVariant hashes the ledger's active baseline-tier entry
// IDs with the same hash the full variant uses, restricted to the
// baseline tier.
func (e *Executor) baselineTierVariant() string {
	active := bulk.SliceFilter(func(entry runstate.Entry) bool {
		return entry.Tier == string(labdef.TierBaseline)
	}, e.Ledger.Active())
	ids := make([]string, 0, len(active))
	for _, entry := range active {
		ids = append(ids, entry.ID)
	}
	slices.Sort(ids)
	return runstate.VariantHash(ids)
}

// shortHash renders the leading characters of a variant hash.
func shortHash(hash string) string {
	if len(hash) > 12 {
		return hash[:12]
	}
	return hash
}

// baselineEntries converts the labdef's baseline-tier intentional
// entries into ledger entries, the only ones applied during bring-up.
func baselineEntries(def *labdef.Definition) []runstate.Entry {
	entries := make([]runstate.Entry, 0, len(def.Intentional))
	for _, in := range def.Intentional {
		if in.Tier != labdef.TierBaseline {
			continue
		}
		entries = append(entries, runstate.Entry{
			ID:          in.ID,
			Tier:        string(in.Tier),
			Description: in.Description,
			Scope:       in.Apply.Service,
			Op:          string(in.Apply.Op),
			Env:         in.Apply.Env,
			Active:      true,
		})
	}
	return entries
}

// applyIntentional applies intentional entries through the operator
// vocabulary, set_env only via a compose override.
func (e *Executor) applyIntentional(ctx context.Context, log *stepLog, entries []runstate.Entry) error {
	envs := make(map[string]map[string]string)
	applied := make([]runstate.Entry, 0, len(entries))
	for _, entry := range entries {
		if _, done := e.appliedIDs[entry.ID]; done {
			continue
		}
		switch operator.Op(entry.Op) {
		case operator.OpSetEnv:
			if entry.Scope == "" || len(entry.Env) == 0 {
				return fmt.Errorf("intentional entry %q: set_env needs a service and env", entry.ID)
			}
			if envs[entry.Scope] == nil {
				envs[entry.Scope] = make(map[string]string)
			}
			for k, v := range entry.Env {
				envs[entry.Scope][k] = v
			}
			applied = append(applied, entry)
			e.appliedIDs[entry.ID] = struct{}{}
		default:
			if entry.Tier == string(labdef.TierWeakening) || entry.Tier == string(labdef.TierDemo) {
				// Mutation-tier entries replay through the operator's own
				// re-apply path, not bring-up.
				continue
			}
			return fmt.Errorf("intentional entry %q: op %q is not applied during bring-up", entry.ID, entry.Op)
		}
	}
	if len(envs) == 0 {
		return nil
	}

	override := composeOverride{Services: make(map[string]composeService, len(envs))}
	for _, service := range slices.Sorted(maps.Keys(envs)) {
		override.Services[service] = composeService{Environment: envs[service]}
	}
	content, err := marshalComposeOverride(override)
	if err != nil {
		return err
	}
	if err := e.writeGuestFile(ctx, log, guestSourceDir+"/"+baselineOverrideFile, content, 0o644); err != nil {
		return err
	}
	e.composeFiles = append(e.composeFiles, baselineOverrideFile)

	services := shellx.QuoteJoin(slices.Sorted(maps.Keys(envs)))
	if _, err := e.runSudo(ctx, log, e.composeCmd("up -d --no-deps "+services)); err != nil {
		return err
	}

	// Record the entries only after the mutation succeeded.
	for _, entry := range applied {
		e.Ledger.Append(entry)
	}
	if err := e.Ledger.Save(); err != nil {
		return fmt.Errorf("save ledger: %w", err)
	}
	return nil
}

// marshalComposeOverride renders an override file deterministically.
func marshalComposeOverride(override composeOverride) ([]byte, error) {
	out, err := yaml.Marshal(override)
	if err != nil {
		return nil, fmt.Errorf("render compose override: %w", err)
	}
	return out, nil
}

// Baseline is the captured lab state a clean reproduce restores to:
// compose state, per-container detail, volumes, and the ledger
// entries active at capture time.
type Baseline struct {
	CapturedAt    string              `json:"captured_at"`
	Project       string              `json:"project"`
	NetworkMode   string              `json:"network_mode"`
	Variant       string              `json:"variant"`
	ComposeState  string              `json:"compose_state,omitempty"`
	Containers    []ContainerSnapshot `json:"containers"`
	Volumes       []string            `json:"volumes,omitempty"`
	LedgerEntries []runstate.Entry    `json:"ledger_entries"`
}

// ContainerSnapshot is one container's baseline configuration.
type ContainerSnapshot struct {
	Name        string `json:"name"`
	ImageDigest string `json:"image_digest,omitempty"`
	// ImageID is the content-addressed image id, catching tampered
	// locally built images that carry no repo digest.
	ImageID  string            `json:"image_id,omitempty"`
	Env      []string          `json:"env,omitempty"`
	Mounts   []MountSnapshot   `json:"mounts,omitempty"`
	Networks map[string]string `json:"networks,omitempty"`
}

// MountSnapshot is one container mount.
type MountSnapshot struct {
	Type        string `json:"type,omitempty"`
	Source      string `json:"source,omitempty"`
	Destination string `json:"destination,omitempty"`
}

// SaveBaseline writes baseline.json into the run directory, 0600
// because container env can hold secrets.
func SaveBaseline(dir string, b Baseline) error {
	data, err := json.MarshalIndent(b, "", "  ")
	if err != nil {
		return fmt.Errorf("render baseline: %w", err)
	}
	return util.WriteFileAtomic(filepath.Join(dir, runstate.BaselineName), append(data, '\n'), 0o600)
}

// LoadBaseline reads baseline.json from the run directory.
func LoadBaseline(dir string) (Baseline, error) {
	var b Baseline
	data, err := os.ReadFile(filepath.Join(dir, runstate.BaselineName))
	if err != nil {
		return b, err
	}
	if err := json.Unmarshal(data, &b); err != nil {
		return b, fmt.Errorf("load baseline: %w", err)
	}
	return b, nil
}

// captureBaseline collects the state that defines a green bring-up.
func (e *Executor) captureBaseline(ctx context.Context, log *stepLog) (Baseline, error) {
	baseline := Baseline{
		Project:     e.Def.Start.Project,
		NetworkMode: string(e.Policy.Mode),
		Variant:     e.Ledger.VariantHash(),
	}

	res, err := e.runSudo(ctx, log, e.composeCmd("ps --format json"))
	if err != nil {
		return baseline, err
	}
	baseline.ComposeState = res.Stdout

	names, err := e.projectContainers(ctx, log)
	if err != nil {
		return baseline, err
	}
	for _, name := range names {
		snapshot, err := e.inspectContainer(ctx, log, name)
		if err != nil {
			return baseline, err
		}
		baseline.Containers = append(baseline.Containers, snapshot)
	}

	volRes, err := e.runSudo(ctx, log, fmt.Sprintf(
		"docker volume ls --filter label=com.docker.compose.project=%s --format '{{.Name}}'",
		shellx.Quote(e.Def.Start.Project)))
	if err != nil {
		return baseline, err
	}
	for _, line := range strings.Split(volRes.Stdout, "\n") {
		if name := strings.TrimSpace(line); name != "" {
			baseline.Volumes = append(baseline.Volumes, name)
		}
	}
	slices.Sort(baseline.Volumes)

	baseline.LedgerEntries = e.Ledger.Active()
	return baseline, nil
}

func (e *Executor) projectContainers(ctx context.Context, log *stepLog) ([]string, error) {
	res, err := e.runSudo(ctx, log, fmt.Sprintf(
		"docker ps --filter label=com.docker.compose.project=%s --format '{{.Names}}'",
		shellx.Quote(e.Def.Start.Project)))
	if err != nil {
		return nil, err
	}
	var names []string
	for _, line := range strings.Split(res.Stdout, "\n") {
		if name := strings.TrimSpace(line); name != "" {
			names = append(names, name)
		}
	}
	slices.Sort(names)
	return names, nil
}

// dockerInspectEntry is the subset of docker inspect output the
// baseline snapshot keeps (env, mounts, networks, image digest).
type dockerInspectEntry struct {
	Name        string   `json:"Name"`
	RepoDigests []string `json:"RepoDigests"`
	Image       string   `json:"Image"`
	Config      struct {
		Image string   `json:"Image"`
		Env   []string `json:"Env"`
	} `json:"Config"`
	Mounts []struct {
		Type        string `json:"Type"`
		Source      string `json:"Source"`
		Destination string `json:"Destination"`
	} `json:"Mounts"`
	NetworkSettings struct {
		Networks map[string]struct {
			IPAddress string `json:"IPAddress"`
		} `json:"Networks"`
	} `json:"NetworkSettings"`
}

func (e *Executor) inspectContainer(ctx context.Context, log *stepLog, name string) (ContainerSnapshot, error) {
	res, err := e.runSudo(ctx, log, "docker inspect "+shellx.Quote(name))
	if err != nil {
		return ContainerSnapshot{}, err
	}
	var entries []dockerInspectEntry
	if err := json.Unmarshal([]byte(res.Stdout), &entries); err != nil {
		return ContainerSnapshot{}, fmt.Errorf("parse inspect %s: %w", name, err)
	}
	if len(entries) == 0 {
		return ContainerSnapshot{}, fmt.Errorf("inspect %s: empty output", name)
	}
	inspected := entries[0]

	snapshot := ContainerSnapshot{
		Name: name,
		Env:  inspected.Config.Env,
	}
	if len(inspected.RepoDigests) > 0 {
		snapshot.ImageDigest = inspected.RepoDigests[0]
	} else {
		snapshot.ImageDigest = inspected.Config.Image
	}
	snapshot.ImageID = inspected.Image
	for _, m := range inspected.Mounts {
		snapshot.Mounts = append(snapshot.Mounts, MountSnapshot{
			Type: m.Type, Source: m.Source, Destination: m.Destination,
		})
	}
	slices.SortFunc(snapshot.Mounts, func(a, b MountSnapshot) int {
		return strings.Compare(a.Destination, b.Destination)
	})
	snapshot.Networks = make(map[string]string, len(inspected.NetworkSettings.Networks))
	for net, settings := range inspected.NetworkSettings.Networks {
		snapshot.Networks[net] = settings.IPAddress
	}
	return snapshot, nil
}
