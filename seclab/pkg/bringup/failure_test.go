package bringup

import (
	"errors"
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestClassifyFailure(t *testing.T) {
	t.Parallel()

	cause := errors.New("boom")
	buildErr := &StepError{Step: "build", Err: cause}

	t.Run("error text and unwrap", func(t *testing.T) {
		assert.Equal(t, "bring-up step build: boom", buildErr.Error())
		assert.ErrorIs(t, fmt.Errorf("replay: %w", buildErr), cause)
	})

	cases := map[string]struct {
		err  error
		want FailureKind
	}{
		"nil error":        {err: nil, want: FailureUnknown},
		"plain error":      {err: cause, want: FailureUnknown},
		"build step":       {err: buildErr, want: FailureWarmup},
		"wrapped step":     {err: fmt.Errorf("replay: %w", buildErr), want: FailureWarmup},
		"step outside map": {err: &StepError{Step: "nope", Err: cause}, want: FailureUnknown},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			assert.Equal(t, tc.want, ClassifyFailure(tc.err))
		})
	}
}

func TestClassifyFailureEveryStep(t *testing.T) {
	t.Parallel()

	for _, s := range new(Executor).steps() {
		kind := ClassifyFailure(&StepError{Step: s.name})
		assert.NotEqual(t, FailureUnknown, kind, s.name)
	}
}

func TestFailureKindAskAllowed(t *testing.T) {
	t.Parallel()

	allowed := []FailureKind{FailureWarmup, FailureStart, FailureHealth}
	for _, kind := range allowed {
		assert.True(t, kind.AskAllowed(), string(kind))
	}
	refused := []FailureKind{FailureSubstrate, FailureUnknown, FailureKind("bogus")}
	for _, kind := range refused {
		assert.False(t, kind.AskAllowed(), string(kind))
	}
}
