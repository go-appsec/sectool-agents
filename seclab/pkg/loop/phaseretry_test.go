package loop

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// recordLogger collects emitted entries and signals the first progress line.
type recordLogger struct {
	mu      sync.Mutex
	entries []string
	seen    chan struct{}
	once    sync.Once
}

func (l *recordLogger) Log(tag, msg string, _ map[string]any) {
	l.mu.Lock()
	l.entries = append(l.entries, tag+" "+msg)
	l.mu.Unlock()
	if msg == "turn in progress" {
		l.once.Do(func() { close(l.seen) })
	}
}

func (l *recordLogger) all() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]string(nil), l.entries...)
}

func TestRunPhaseAttemptHeartbeat(t *testing.T) {
	// Overrides the package interval, so not parallel.
	turnHeartbeat = 5 * time.Millisecond
	t.Cleanup(func() { turnHeartbeat = 2 * time.Minute })

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	log := &recordLogger{seen: make(chan struct{})}
	out, err := RunPhaseAttempt(ctx, func(ctx context.Context) (string, error) {
		// Hold the turn open until the heartbeat has been observed.
		select {
		case <-log.seen:
			return "done", nil
		case <-ctx.Done():
			return "", ctx.Err()
		}
	}, PhaseRecover{}, log, "worker")
	require.NoError(t, err)
	assert.Equal(t, "done", out)
	assert.Equal(t, []string{"worker turn in progress"}, log.all(), "a long turn announces itself under its phase tag")
}

func TestRunPhaseAttemptShortTurnQuiet(t *testing.T) {
	turnHeartbeat = time.Hour
	t.Cleanup(func() { turnHeartbeat = 2 * time.Minute })

	log := &recordLogger{seen: make(chan struct{})}
	out, err := RunPhaseAttempt(t.Context(), func(context.Context) (int, error) { return 7, nil }, PhaseRecover{}, log, "recon")
	require.NoError(t, err)
	assert.Equal(t, 7, out)
	assert.Empty(t, log.all(), "a fast turn emits nothing")
}
