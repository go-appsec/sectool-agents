package box

import (
	"bytes"
	"context"
	"io"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// endlessReader yields bytes forever, standing in for a large transfer.
type endlessReader struct{}

func (endlessReader) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = 'x'
	}
	return len(p), nil
}

type nopWriteCloser struct{ io.Writer }

func (nopWriteCloser) Close() error { return nil }

// lockedBuffer is a progress sink safe for the copy goroutine.
type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func TestCopyWithProgress(t *testing.T) {
	// Overrides the package interval, so not parallel.
	pushProgressEvery = time.Millisecond
	t.Cleanup(func() { pushProgressEvery = 30 * time.Second })

	ctx, cancel := context.WithCancel(t.Context())
	var progress lockedBuffer
	errCh := make(chan error, 1)
	go func() {
		errCh <- copyWithProgress(ctx, &progress, endlessReader{}, nopWriteCloser{io.Discard}, "push big.tar.gz", 1<<30)
	}()

	// A long transfer reports bytes against the total.
	require.Eventually(t, func() bool {
		line := progress.String()
		return strings.HasPrefix(line, "push big.tar.gz: ") && strings.HasSuffix(line, " / 1.0 GiB\n")
	}, 5*time.Second, time.Millisecond)

	// Cancellation ends the copy instead of letting it run on.
	cancel()
	select {
	case err := <-errCh:
		require.ErrorIs(t, err, context.Canceled)
	case <-time.After(5 * time.Second):
		t.Fatal("copy ignored cancellation")
	}
}

func TestCopyWithProgressShort(t *testing.T) {
	t.Parallel()

	var progress lockedBuffer
	err := copyWithProgress(t.Context(), &progress, strings.NewReader("small"), nopWriteCloser{io.Discard}, "push tiny", 5)
	require.NoError(t, err)
	assert.Empty(t, progress.String(), "a transfer shorter than the interval logs nothing")
}

func TestHumanBytes(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		in   int64
		want string
	}{
		{"unknown", -1, "?"},
		{"kib", 2048, "2 KiB"},
		{"mib", 5 << 20, "5.0 MiB"},
		{"gib", 3 * 1 << 30 / 2, "1.5 GiB"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, humanBytes(tc.in))
		})
	}
}
