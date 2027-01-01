package loop

import (
	"slices"
	"sync"

	"github.com/go-analyze/bulk"
)

// workerSet owns every worker for the whole run. The controller passes
// the set through the iteration loop, so spawned workers survive the
// call that created them and CloseAll releases every agent.
type workerSet struct {
	mu      sync.Mutex
	workers []*workerState
}

// Add registers a newly spawned worker.
func (s *workerSet) Add(w *workerState) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.workers = append(s.workers, w)
}

// Get returns the worker with the id, or nil.
func (s *workerSet) Get(id int) *workerState {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, w := range s.workers {
		if w.ID == id {
			return w
		}
	}
	return nil
}

// Alive returns the workers still running, in spawn order.
func (s *workerSet) Alive() []*workerState {
	s.mu.Lock()
	defer s.mu.Unlock()
	return bulk.SliceFilter(func(w *workerState) bool { return w.Alive }, s.workers)
}

// All returns every worker ever spawned, in spawn order.
func (s *workerSet) All() []*workerState {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.workers)
}

// NextID returns the smallest positive worker id not yet in the set,
// so a refilled pool never reuses a retired id.
func (s *workerSet) NextID() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	used := bulk.SliceToSetBy(func(w *workerState) int { return w.ID }, s.workers)
	for id := 1; ; id++ {
		if _, ok := used[id]; !ok {
			return id
		}
	}
}

// Retire marks a worker dead and closes its agent.
func (s *workerSet) Retire(w *workerState) {
	s.mu.Lock()
	if w != nil {
		w.Alive = false
	}
	s.mu.Unlock()
	if w != nil {
		_ = w.Agent.Close()
	}
}

// CloseAll closes every agent, alive or not.
func (s *workerSet) CloseAll() {
	s.mu.Lock()
	all := slices.Clone(s.workers)
	s.mu.Unlock()
	for _, w := range all {
		_ = w.Agent.Close()
	}
}
