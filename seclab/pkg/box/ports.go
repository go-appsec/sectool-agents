package box

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync"
)

// PortAllocator hands out loopback TCP ports and holds them for the
// lifetime of a run. Allocation binds 127.0.0.1:0 to let the kernel
// pick a free port and keeps that socket open until ClosePort, so
// another process cannot claim the port during the seconds between
// allocation and QEMU launch. Two seclab processes can still collide
// in the milliseconds between ClosePort and the QEMU bind.
type PortAllocator struct {
	mu   sync.Mutex
	held map[int]net.Listener
	// listenFn is swappable so tests can force allocation failures.
	listenFn func(ctx context.Context, network, addr string) (net.Listener, error)
}

// NewPortAllocator returns an empty allocator.
func NewPortAllocator() *PortAllocator {
	return &PortAllocator{held: make(map[int]net.Listener)}
}

// Allocate reserves a free loopback port and holds its socket open.
func (a *PortAllocator) Allocate(ctx context.Context) (int, error) {
	a.mu.Lock()
	defer a.mu.Unlock()

	for range 100 {
		listener, err := a.listen(ctx)
		if err != nil {
			return 0, fmt.Errorf("allocate loopback port: %w", err)
		}
		port := listener.Addr().(*net.TCPAddr).Port
		if _, ok := a.held[port]; ok {
			_ = listener.Close()
			continue
		}
		a.held[port] = listener
		return port, nil
	}
	return 0, errors.New("allocate loopback port: no free port found after 100 attempts")
}

// listen binds one loopback socket, via the injected hook when set.
func (a *PortAllocator) listen(ctx context.Context) (net.Listener, error) {
	if a.listenFn != nil {
		return a.listenFn(ctx, "tcp4", "127.0.0.1:0")
	}
	var listenerConfig net.ListenConfig
	return listenerConfig.Listen(ctx, "tcp4", "127.0.0.1:0")
}

// ClosePort closes the held socket for a port that is about to be
// bound by QEMU. The port stays accounted for the run. Unknown ports
// are ignored so callers can close unconditionally.
func (a *PortAllocator) ClosePort(port int) {
	a.mu.Lock()
	defer a.mu.Unlock()

	if listener, ok := a.held[port]; ok {
		_ = listener.Close()
		delete(a.held, port)
	}
}

// ReleaseAll closes every held socket and drops the accounting.
func (a *PortAllocator) ReleaseAll() {
	a.mu.Lock()
	defer a.mu.Unlock()

	for port, listener := range a.held {
		_ = listener.Close()
		delete(a.held, port)
	}
}
