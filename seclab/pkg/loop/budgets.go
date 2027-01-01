package loop

import (
	"time"
)

// Budgets bounds one run.
type Budgets struct {
	// ReconTurns bounds the recon role's turns (once per run).
	ReconTurns int
	// AutonomousBudget bounds one worker activation's turns (1-20).
	AutonomousBudget int
	// VerificationSubsteps bounds one verification pass.
	VerificationSubsteps int
	// DirectionSubsteps bounds one direction pass.
	DirectionSubsteps int
	// MaxWorkers caps alive workers (also the parallelism cap).
	MaxWorkers int
	// WallClock is the outer bound for the whole run.
	WallClock time.Duration
	// MaxMutations caps operator ops per run.
	MaxMutations int
	// MaxRestores caps baseline restores per run.
	MaxRestores int
	// MaxTurns caps one agent drain's tool-dispatch rounds.
	MaxTurns int
	// MaxIterations caps testing iterations.
	MaxIterations int
	// StallWarnAfter / StallStopAfter are the silent-escalation thresholds.
	StallWarnAfter int
	StallStopAfter int
	// MinIterationsForDone is the premature-done guard: end_run with zero
	// findings before this iteration is rejected.
	MinIterationsForDone int
}

// DefaultBudgets returns the default budget values.
func DefaultBudgets() Budgets {
	return Budgets{
		ReconTurns:           20,
		AutonomousBudget:     8,
		VerificationSubsteps: 6,
		DirectionSubsteps:    4,
		MaxWorkers:           5,
		WallClock:            4 * time.Hour,
		MaxMutations:         50,
		MaxRestores:          10,
		MaxIterations:        20,
		MaxTurns:             100,
		StallWarnAfter:       3,
		StallStopAfter:       4,
		MinIterationsForDone: 5,
	}
}

// WithDefaults fills zero fields from DefaultBudgets before Clamp, so a
// partially specified budget behaves like the defaults. Zero is never a
// valid value for any budget.
func (b Budgets) WithDefaults() Budgets {
	def := DefaultBudgets()
	if b.ReconTurns <= 0 {
		b.ReconTurns = def.ReconTurns
	}
	if b.AutonomousBudget <= 0 {
		b.AutonomousBudget = def.AutonomousBudget
	}
	if b.VerificationSubsteps <= 0 {
		b.VerificationSubsteps = def.VerificationSubsteps
	}
	if b.DirectionSubsteps <= 0 {
		b.DirectionSubsteps = def.DirectionSubsteps
	}
	if b.MaxWorkers <= 0 {
		b.MaxWorkers = def.MaxWorkers
	}
	if b.WallClock <= 0 {
		b.WallClock = def.WallClock
	}
	if b.MaxMutations <= 0 {
		b.MaxMutations = def.MaxMutations
	}
	if b.MaxRestores <= 0 {
		b.MaxRestores = def.MaxRestores
	}
	if b.MaxIterations <= 0 {
		b.MaxIterations = def.MaxIterations
	}
	if b.MaxTurns <= 0 {
		b.MaxTurns = def.MaxTurns
	}
	if b.StallWarnAfter <= 0 {
		b.StallWarnAfter = def.StallWarnAfter
	}
	if b.StallStopAfter <= 0 {
		b.StallStopAfter = def.StallStopAfter
	}
	if b.MinIterationsForDone <= 0 {
		b.MinIterationsForDone = def.MinIterationsForDone
	}
	return b
}

// Clamp tightens the budget values into their valid ranges.
func (b Budgets) Clamp() Budgets {
	clampInt := func(v, lo, hi int) int {
		if v < lo {
			return lo
		}
		if v > hi {
			return hi
		}
		return v
	}
	b.AutonomousBudget = clampInt(b.AutonomousBudget, 1, 20)
	b.MaxWorkers = clampInt(b.MaxWorkers, 1, 5)
	b.ReconTurns = clampInt(b.ReconTurns, 1, 200)
	b.VerificationSubsteps = clampInt(b.VerificationSubsteps, 1, 20)
	b.DirectionSubsteps = clampInt(b.DirectionSubsteps, 1, 20)
	b.MaxIterations = clampInt(b.MaxIterations, 1, 1000)
	b.MaxTurns = clampInt(b.MaxTurns, 1, 10000)
	b.MaxMutations = clampInt(b.MaxMutations, 1, 100000)
	b.MaxRestores = clampInt(b.MaxRestores, 0, 1000)
	if b.StallWarnAfter < 1 {
		b.StallWarnAfter = 3
	}
	if b.StallStopAfter <= b.StallWarnAfter {
		b.StallStopAfter = b.StallWarnAfter + 1
	}
	if b.MinIterationsForDone < 1 {
		b.MinIterationsForDone = 5
	}
	return b
}
