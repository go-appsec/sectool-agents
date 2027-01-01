package box

import (
	"net"
	"strconv"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// tryListen reports whether a fresh listener can bind the port right
// now.
func tryListen(t *testing.T, port int) bool {
	t.Helper()
	listenerConfig := net.ListenConfig{}
	listener, err := listenerConfig.Listen(t.Context(), "tcp4", "127.0.0.1:"+strconv.Itoa(port))
	if err != nil {
		return false
	}
	_ = listener.Close()
	return true
}

func TestPortAllocator(t *testing.T) {
	// Not parallel: the socket subtest re-binds a released port and a
	// parallel allocator could win the race.

	t.Run("allocates distinct ports", func(t *testing.T) {
		alloc := NewPortAllocator()
		first, err := alloc.Allocate(t.Context())
		require.NoError(t, err)
		second, err := alloc.Allocate(t.Context())
		require.NoError(t, err)
		assert.NotEqual(t, first, second)
	})

	t.Run("socket held until closed", func(t *testing.T) {
		alloc := NewPortAllocator()
		port, err := alloc.Allocate(t.Context())
		require.NoError(t, err)
		// Another bind of the same port fails while the allocator holds
		// the socket open.
		assert.False(t, tryListen(t, port))
		alloc.ClosePort(port)
		assert.True(t, tryListen(t, port))
	})

	t.Run("close unknown port is noop", func(t *testing.T) {
		alloc := NewPortAllocator()
		assert.NotPanics(t, func() { alloc.ClosePort(1) })
	})

	t.Run("release all drops everything", func(t *testing.T) {
		alloc := NewPortAllocator()
		port, err := alloc.Allocate(t.Context())
		require.NoError(t, err)
		alloc.ReleaseAll()
		assert.True(t, tryListen(t, port))
	})

	t.Run("concurrent allocation is safe", func(t *testing.T) {
		alloc := NewPortAllocator()
		const workers = 16
		const perWorker = 8
		var mu sync.Mutex
		var all []int
		var wg sync.WaitGroup
		for range workers {
			wg.Add(1)
			go func() {
				defer wg.Done()
				var local []int
				for range perWorker {
					port, err := alloc.Allocate(t.Context())
					if err == nil {
						local = append(local, port)
					}
				}
				mu.Lock()
				all = append(all, local...)
				mu.Unlock()
			}()
		}
		wg.Wait()
		seen := make(map[int]struct{}, len(all))
		for _, port := range all {
			_, dup := seen[port]
			assert.False(t, dup)
			seen[port] = struct{}{}
		}
		assert.Len(t, all, workers*perWorker)
	})
}
