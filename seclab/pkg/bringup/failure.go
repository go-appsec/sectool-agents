package bringup

import "errors"

// FailureKind classifies a bring-up failure by the step it came from.
// The ask_user gate keys on it: a failure the user cannot answer
// for never becomes a question.
type FailureKind string

// Failure kinds.
const (
	// FailureSubstrate covers infrastructure and controller-owned steps:
	// box, net policy, resolver and OAST, baseline capture.
	FailureSubstrate FailureKind = "substrate"
	// FailureWarmup covers the network-open phase: source copy and build.
	FailureWarmup FailureKind = "warmup"
	// FailureStart covers standing the definition up: networks, vantages,
	// compose up and post, publish.
	FailureStart FailureKind = "start"
	// FailureHealth covers app-facing checks: accounts and health gates.
	FailureHealth FailureKind = "health"
	// FailureUnknown covers errors that carry no step: wiring, state saves.
	FailureUnknown FailureKind = "unknown"
)

// stepKinds maps every replay step to its failure kind.
var stepKinds = map[string]FailureKind{
	"substrate":     FailureSubstrate,
	"reset":         FailureSubstrate,
	"policy-warm":   FailureSubstrate,
	"policy-cut":    FailureSubstrate,
	"resolver-oast": FailureSubstrate,
	"baseline-env":  FailureSubstrate,
	"baseline":      FailureSubstrate,
	"source":        FailureWarmup,
	"build":         FailureWarmup,
	"pull-images":   FailureWarmup,
	"networks":      FailureStart,
	"vantages":      FailureStart,
	"start":         FailureStart,
	"publish":       FailureStart,
	"health-pre":    FailureHealth,
	"accounts":      FailureHealth,
	"health":        FailureHealth,
}

// StepError is a failed replay step. The text keeps the
// "bring-up step <name>: <cause>" shape the CLI prints.
type StepError struct {
	Step string
	Err  error
}

// Error returns the step-prefixed message.
func (e *StepError) Error() string {
	return "bring-up step " + e.Step + ": " + e.Err.Error()
}

// Unwrap exposes the step's cause.
func (e *StepError) Unwrap() error {
	return e.Err
}

// ClassifyFailure returns the kind of a bring-up error. An error that
// is not a StepError, or names a step outside the replay, classifies as
// FailureUnknown.
func ClassifyFailure(err error) FailureKind {
	var stepErr *StepError
	if !errors.As(err, &stepErr) {
		return FailureUnknown
	}
	kind, ok := stepKinds[stepErr.Step]
	if !ok {
		return FailureUnknown
	}
	return kind
}

// AskAllowed reports whether user input can plausibly fix the failure.
// Warmup, start, and health are allowed, but the prompt must confirm a
// missing secret or external dependency before it asks.
func (k FailureKind) AskAllowed() bool {
	switch k {
	case FailureWarmup, FailureStart, FailureHealth:
		return true
	default:
		return false
	}
}
