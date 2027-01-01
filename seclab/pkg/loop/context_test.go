package loop

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/go-appsec/sectool-agents/seclab/pkg/labdef"
	"github.com/go-appsec/sectool-agents/seclab/pkg/runstate"
)

const contextTestLabdef = `apiVersion: seclab/v1
name: sample
description: sample app for the context block
source:
  kind: images
start:
  compose: compose.yaml
  project: sample
health:
  - name: http-up
    from: vantage:client
    http: { url: "http://app:8080/healthz", status: 200, timeout: 30s }
vantages:
  client:
    image: curlimages/curl
    networks: [edge]
networks:
  edge: {}
network:
  mode: isolate
oast:
  mode: in-box
`

func contextTestDef(t *testing.T) *labdef.Definition {
	t.Helper()
	def, err := labdef.Parse([]byte(contextTestLabdef))
	require.NoError(t, err)
	return def
}

func contextTestRun(t *testing.T) *runstate.Run {
	t.Helper()
	run := runstate.NewRun(t.TempDir())
	run.NetworkMode = "isolate"
	run.Published = []runstate.PublishedMapping{{
		Service: "app", ContainerPort: 8080, GuestPort: 8080, HostPort: 34567,
	}}
	return run
}

func TestStaticContextShape(t *testing.T) {
	t.Parallel()

	run := contextTestRun(t)
	run.SetCredentials("admin", map[string]string{"password": "hunter2"})

	out := BuildStaticContext(ContextInput{
		Def:       contextTestDef(t),
		Run:       run,
		Published: run.Published,
	})

	var headings []string
	for _, line := range strings.Split(out, "\n") {
		if strings.HasPrefix(line, "### ") || strings.HasPrefix(line, "## ") {
			headings = append(headings, line)
		}
	}
	expected := []string{
		"## Lab: sample",
		"### Endpoints reachable from each vantage",
		"### Personas with credentials",
	}
	require.Len(t, headings, len(expected))
	for i, want := range expected {
		assert.Equal(t, want, headings[i], "heading %d", i)
	}
	assert.Contains(t, out, "Network mode: isolate")
	assert.Contains(t, out, "admin: password=hunter2")
	assert.Contains(t, out, "http://app:8080")
	// The recon summary and iteration state never ride the static block.
	assert.NotContains(t, out, "### Recon summary")
	assert.NotContains(t, out, "### Active intentional entries")
}

func TestIterationContextShape(t *testing.T) {
	t.Parallel()

	ledger := runstate.NewLedger(t.TempDir())
	ledger.Append(runstate.Entry{
		ID: "debug-flag", Tier: "weakening", Description: "APP_DEBUG=true", Active: true,
	})

	out := BuildIterationContext(ContextInput{
		Run:            contextTestRun(t),
		Ledger:         ledger,
		MutationsSince: []runstate.Entry{{ID: "new-mut", Tier: "weakening"}},
		RecreateEvents: 2,
	})
	assert.Contains(t, out, "### Active intentional entries")
	assert.Contains(t, out, "debug-flag (weakening): APP_DEBUG=true")
	assert.Contains(t, out, "never findings")
	assert.Contains(t, out, "### Mutations since last iteration")
	assert.Contains(t, out, "new-mut")
	assert.Contains(t, out, "2 recreate(s)")
	assert.Contains(t, out, "gone")
	assert.Contains(t, out, "survive")

	// A baseline lab and no deltas render the empty shapes.
	bare := BuildIterationContext(ContextInput{
		Run:    contextTestRun(t),
		Ledger: runstate.NewLedger(t.TempDir()),
	})
	assert.Contains(t, bare, "(none; the lab is at baseline)")
	assert.NotContains(t, bare, "### Mutations since last iteration")
	assert.NotContains(t, bare, "### Recreate events")
}

func TestContextBlockDeterministicOrder(t *testing.T) {
	t.Parallel()

	def, err := labdef.Parse([]byte(contextTestLabdef))
	require.NoError(t, err)
	def.Vantages["alpha"] = def.Vantages["client"]
	def.Vantages["zulu"] = def.Vantages["client"]

	run := contextTestRun(t)
	run.SetCredentials("zeta", map[string]string{"password": "p1"})
	run.SetCredentials("beta", map[string]string{"password": "p2"})

	render := func() string {
		return BuildStaticContext(ContextInput{Def: def, Run: run, Published: run.Published}) +
			"\n" + BuildIterationContext(ContextInput{Run: run, Ledger: runstate.NewLedger(t.TempDir())})
	}
	first := render()
	for i := 0; i < 20; i++ {
		assert.Equal(t, first, render(), "context blocks must not depend on map iteration order")
	}

	alpha := strings.Index(first, "vantage alpha")
	client := strings.Index(first, "vantage client")
	zulu := strings.Index(first, "vantage zulu")
	require.Greater(t, alpha, -1)
	require.Greater(t, client, -1)
	require.Greater(t, zulu, -1)
	assert.Less(t, alpha, client)
	assert.Less(t, client, zulu)

	beta := strings.Index(first, "- beta: ")
	zeta := strings.Index(first, "- zeta: ")
	require.Greater(t, beta, -1)
	require.Greater(t, zeta, -1)
	assert.Less(t, beta, zeta)
}

func TestReconSection(t *testing.T) {
	t.Parallel()

	assert.Empty(t, ReconSection("  "))
	out := ReconSection("## Crawl surface\n\n/api/*")
	assert.True(t, strings.HasPrefix(out, "\n### Recon summary\n\n"), out)
	assert.Contains(t, out, "/api/*")
}
