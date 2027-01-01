package cli

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/go-appsec/sectool-agents/secagent/agent"
	"github.com/go-appsec/sectool-agents/seclab/pkg/author"
	"github.com/go-appsec/sectool-agents/seclab/pkg/box/kvmtest"
)

func TestIntegrationInitSmoke(t *testing.T) {
	if !kvmtest.KVMCacheEnabled() {
		t.Skipf("set %s=1", kvmtest.KVMTestEnv)
	}

	dir := t.TempDir()
	outPath := filepath.Join(dir, "seclab.yaml")
	substrate := &smokeSubstrate{
		dir:      dir,
		outPath:  outPath,
		cacheDir: kvmtest.KVMCache(t),
	}

	ag := &scriptedAuthor{results: &[]string{}}
	ag.Turns = make([]agent.TurnSummary, 4)

	var out, errW strings.Builder
	err := author.Run(context.Background(), author.Config{
		Dir:        dir,
		OutPath:    outPath,
		Agent:      ag,
		In:         strings.NewReader("go\n/smoke\n/quit\n"),
		Out:        &out,
		Err:        &errW,
		TurnBudget: 4,
		NewRunner:  substrate.runner,
	})
	teardownCtx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	substrate.teardown(teardownCtx)
	require.NoError(t, err)

	// The scripted author's write reached the output file and /smoke
	// replayed it green through the real executor.
	written, readErr := os.ReadFile(outPath)
	require.NoError(t, readErr)
	assert.Equal(t, composeOnlyLabdef, string(written))
	assert.Contains(t, out.String(), "smoke: green on attempt 1")
}

// composeOnlyLabdef is the authored definition for the compose-only sample
// app, images source so nothing is resolved host-side.
const composeOnlyLabdef = `apiVersion: seclab/v1
name: sample-compose
description: |
  Compose-only sample app: nginx serving a static page behind the edge
  network. Authored by the seclab init integration test.
source:
  kind: images
start:
  compose: compose.yaml
health:
  - name: http-up
    from: vantage:client
    http: { url: "http://app:80/", status: 200, timeout: 120s }
    timeout: 120s
vantages:
  client:
    image: curlimages/curl:latest
    networks: [edge]
networks:
  edge: {}
publish:
  - app:80
artifacts:
  - "/var/log/nginx/**"
`

// scriptedAuthor answers its first drain by writing the labdef through
// the session's write_labdef tool.
type scriptedAuthor struct {
	agent.FakeAgent
	results *[]string
	once    bool
}

func (a *scriptedAuthor) DrainBounded(ctx context.Context, maxRounds int) (agent.TurnSummary, error) {
	summary, err := a.FakeAgent.DrainBounded(ctx, maxRounds)
	if err == nil && !a.once {
		a.once = true
		a.writeLabdef(ctx)
	}
	return summary, err
}

func (a *scriptedAuthor) writeLabdef(ctx context.Context) {
	data, err := json.Marshal(map[string]string{"yaml": composeOnlyLabdef})
	if err != nil {
		*a.results = append(*a.results, err.Error())
		return
	}
	for _, def := range a.Tools {
		if def.Name != "write_labdef" {
			continue
		}
		res := def.Handler(ctx, data)
		*a.results = append(*a.results, res.Text)
	}
}
