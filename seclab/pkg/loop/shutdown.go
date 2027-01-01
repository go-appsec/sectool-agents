package loop

import (
	"context"
	"sync/atomic"
)

// Shutdown phases: first signal finishes the substep, second finishes the
// phase, third dumps and exits.
const (
	// ShutdownRunning is the normal state.
	ShutdownRunning int32 = 0
	// ShutdownFinishSubstep cancels the current agent drain only.
	ShutdownFinishSubstep int32 = 1
	// ShutdownFinishPhase cancels the whole phase.
	ShutdownFinishPhase int32 = 2
	// ShutdownKill is the final stage: dump state and exit.
	ShutdownKill int32 = 3
)

// Shutdown coordinates the graceful-shutdown ladder.
type Shutdown struct {
	phase atomic.Int32
	// substepCancel cancels the in-flight agent drain.
	substepCancel atomic.Value // context.CancelFunc
	// phaseCancel cancels the current phase's context.
	phaseCancel atomic.Value // context.CancelFunc
}

// Phase returns the current shutdown stage.
func (s *Shutdown) Phase() int32 {
	if s == nil {
		return ShutdownRunning
	}
	return s.phase.Load()
}

// BindSubstep registers the cancel for the in-flight drain. A cancel bound
// after stage 1 has already fired is cancelled immediately.
func (s *Shutdown) BindSubstep(cancel context.CancelFunc) {
	if s == nil {
		return
	}
	s.substepCancel.Store(cancel)
	if s.Phase() >= ShutdownFinishSubstep {
		cancel()
	}
}

// BindPhase registers the cancel for the current phase. A cancel bound after
// stage 2 has already fired is cancelled immediately.
func (s *Shutdown) BindPhase(cancel context.CancelFunc) {
	if s == nil {
		return
	}
	s.phaseCancel.Store(cancel)
	if s.Phase() >= ShutdownFinishPhase {
		cancel()
	}
}

// RequestFinishSubstep advances to stage 1: finish the substep only.
func (s *Shutdown) RequestFinishSubstep() {
	s.advance(ShutdownFinishSubstep)
}

// RequestFinishPhase advances to stage 2: finish the phase.
func (s *Shutdown) RequestFinishPhase() {
	s.advance(ShutdownFinishPhase)
}

// RequestKill advances to stage 3. The signal wiring owns the dump and
// exit that follow.
func (s *Shutdown) RequestKill() {
	s.advance(ShutdownKill)
}

// advance moves the ladder forward, cancelling whatever the reached stage
// covers.
func (s *Shutdown) advance(target int32) {
	if s == nil {
		return
	}
	for {
		cur := s.phase.Load()
		if cur >= target {
			return
		}
		if s.phase.CompareAndSwap(cur, target) {
			if target >= ShutdownFinishSubstep {
				if cancel, ok := s.substepCancel.Load().(context.CancelFunc); ok && cancel != nil {
					cancel()
				}
			}
			if target >= ShutdownFinishPhase {
				if cancel, ok := s.phaseCancel.Load().(context.CancelFunc); ok && cancel != nil {
					cancel()
				}
			}
			return
		}
	}
}
