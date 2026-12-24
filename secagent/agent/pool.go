package agent

import (
	"context"
	"errors"
	"sync"

	"github.com/jentfoo/ajent/llm"
)

// ClientPool is a bounded-concurrency gate handing out one shared ChatClient
// up to n times concurrently.
type ClientPool struct {
	client  ChatClient
	clients chan ChatClient
	size    int
}

// NewClientPool returns a pool that hands out client up to n times concurrently.
func NewClientPool(client ChatClient, n int) *ClientPool {
	if n < 1 {
		n = 1
	}
	p := &ClientPool{client: client, clients: make(chan ChatClient, n), size: n}
	for i := 0; i < n; i++ {
		p.clients <- client
	}
	return p
}

// Size returns the pool capacity.
func (p *ClientPool) Size() int { return p.size }

// Acquire returns a client, blocking until one is available or ctx is done.
func (p *ClientPool) Acquire(ctx context.Context) (ChatClient, error) {
	if p == nil {
		return nil, errors.New("nil pool")
	}
	select {
	case c := <-p.clients:
		return c, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// Release returns c to the pool. Must match a prior Acquire.
func (p *ClientPool) Release(c ChatClient) {
	if p == nil || c == nil {
		return
	}
	p.clients <- c
}

// Binding returns the pooled client's provider and model. ok is false without a binding.
func (p *ClientPool) Binding() (provider llm.Provider, model llm.Model, ok bool) {
	if p == nil {
		return nil, llm.Model{}, false
	}
	src, isSource := p.client.(ProviderSource)
	if !isSource {
		return nil, llm.Model{}, false
	}
	provider, model = src.Provider()
	return provider, model, true
}

// Provider holds a pool slot until each returned stream closes. Slot release is idempotent.
func (p *ClientPool) Provider(inner llm.Provider) llm.Provider {
	return pooledProvider{Provider: inner, pool: p}
}

// pooledProvider acquires pool slots for streams.
type pooledProvider struct {
	llm.Provider
	pool *ClientPool
}

// Stream holds a pool slot for the lifetime of the stream it opens.
func (p pooledProvider) Stream(ctx context.Context, req llm.Request) (llm.Stream, error) {
	c, err := p.pool.Acquire(ctx)
	if err != nil {
		return nil, err
	}
	st, err := p.Provider.Stream(ctx, req)
	if err != nil {
		p.pool.Release(c)
		return nil, err
	}
	return &releasingStream{Stream: st, pool: p.pool, client: c}, nil
}

// releasingStream returns its pool slot on the first Close.
type releasingStream struct {
	llm.Stream
	pool    *ClientPool
	client  ChatClient
	release sync.Once
}

// Close closes the stream and releases the pool slot.
func (s *releasingStream) Close() error {
	err := s.Stream.Close()
	s.release.Do(func() { s.pool.Release(s.client) })
	return err
}
