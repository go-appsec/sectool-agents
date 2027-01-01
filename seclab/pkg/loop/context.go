package loop

import (
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/go-appsec/sectool-agents/secagent/util"
	"github.com/go-appsec/sectool-agents/seclab/pkg/bringup"
	"github.com/go-appsec/sectool-agents/seclab/pkg/labdef"
	"github.com/go-appsec/sectool-agents/seclab/pkg/runstate"
)

// ContextInput is everything the lab context blocks render from. Workers
// see the static block once at spawn and the iteration block every
// iteration, the verifier prompt adds the pending candidates' variant,
// the director prompt adds per-worker status.
type ContextInput struct {
	Def            *labdef.Definition
	Run            *runstate.Run
	Ledger         *runstate.Ledger
	Published      []runstate.PublishedMapping
	MutationsSince []runstate.Entry
	// RecreateEvents counts recreates since the last iteration.
	RecreateEvents int
}

// BuildStaticContext renders the run-stable part of the lab context:
// lab name and description, network mode, endpoints per vantage, and
// personas with credentials. The recon summary is omitted: the worker
// system prompt anchors it instead.
func BuildStaticContext(in ContextInput) string {
	var b strings.Builder
	fmt.Fprintf(&b, "## Lab: %s\n\n%s\n\n", in.Def.Name, util.OrDefault(util.FirstLine(in.Def.Description), "no output"))
	fmt.Fprintf(&b, "Network mode: %s. These conditions are deliberate and are never findings.\n\n", in.Run.NetworkMode)

	b.WriteString("### Endpoints reachable from each vantage\n\n")
	if len(in.Published) == 0 {
		b.WriteString("(no published endpoints)\n")
	}
	for _, p := range in.Published {
		fmt.Fprintf(&b, "- http://%s:%d (service %s, host port %d)\n",
			p.Service, p.ContainerPort, p.Service, p.HostPort)
	}
	for _, name := range sortedKeys(in.Def.Vantages) {
		fmt.Fprintf(&b, "- vantage %s runs in container %s\n", name, bringup.VantageContainer(name))
	}

	b.WriteString("\n### Personas with credentials\n\n")
	if len(in.Run.Credentials) == 0 {
		b.WriteString("(none provisioned)\n")
	}
	for _, account := range sortedKeys(in.Run.Credentials) {
		creds := in.Run.Credentials[account]
		keys := sortedKeys(creds)
		parts := make([]string, 0, len(keys))
		for _, k := range keys {
			parts = append(parts, k+"="+creds[k])
		}
		fmt.Fprintf(&b, "- %s: %s\n", account, strings.Join(parts, ", "))
	}
	return b.String()
}

// BuildIterationContext renders the per-iteration part of the lab
// context: active intentional entries, mutations since the last
// iteration, and recreate events.
func BuildIterationContext(in ContextInput) string {
	var b strings.Builder
	b.WriteString("### Active intentional entries\n\n")
	active := in.Ledger.Active()
	if len(active) == 0 {
		b.WriteString("(none; the lab is at baseline)\n")
	}
	for _, e := range active {
		fmt.Fprintf(&b, "- %s (%s): %s\n", e.ID, e.Tier, e.Description)
	}
	b.WriteString("\nThese are deliberate and are never findings.\n")

	if len(in.MutationsSince) > 0 {
		b.WriteString("\n### Mutations since last iteration\n\n")
		for _, e := range in.MutationsSince {
			fmt.Fprintf(&b, "- %s (%s)\n", e.ID, e.Tier)
		}
	}
	if in.RecreateEvents > 0 {
		fmt.Fprintf(&b, "\n### Recreate events\n\n%d recreate(s) since the last iteration. "+
			"Anything a worker left inside its vantage container is gone; chronicles live on the host and survive.\n",
			in.RecreateEvents)
	}
	return b.String()
}

// ReconSection renders the recon summary block of a context, empty when
// the run has none.
func ReconSection(md string) string {
	if strings.TrimSpace(md) == "" {
		return ""
	}
	return "\n### Recon summary\n\n" + md + "\n"
}

func sortedKeys[V any](m map[string]V) []string {
	return slices.Sorted(maps.Keys(m))
}
