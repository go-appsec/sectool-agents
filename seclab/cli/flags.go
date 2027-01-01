package cli

import (
	"fmt"
	"os"
	"time"

	"github.com/go-appsec/sectool-agents/secagent/agent"
	"github.com/go-appsec/sectool-agents/seclab/pkg/box"
	"github.com/go-appsec/sectool-agents/seclab/pkg/logx"
)

// chatHeaderTimeout bounds the first response byte of every model request.
const chatHeaderTimeout = 10 * time.Minute

var osStderr = os.Stderr

// stderrLogger is the run-wide structured logger, one line per entry.
func stderrLogger() logx.Logger { return logx.WriterLogger{Writer: osStderr} }

// newChatClient builds the shared chat client every LLM role rides.
// Provider warnings go to stderr as they surface.
func newChatClient(model, baseURL, apiKey string) (agent.ChatClient, error) {
	return agent.NewChatClientOptions(agent.ChatClientOptions{
		BaseURL: baseURL, APIKey: apiKey, Model: model, Timeout: chatHeaderTimeout,
		OnWarning: func(w agent.Warning) {
			_, _ = fmt.Fprintf(osStderr, "model: %s\n", w.String())
		},
	})
}

// resolveCacheDir resolves the cache directory: an explicit flag wins,
// otherwise box.DefaultCacheDir applies.
func resolveCacheDir(explicit string) (string, error) {
	if explicit != "" {
		return explicit, nil
	}
	return box.DefaultCacheDir()
}
