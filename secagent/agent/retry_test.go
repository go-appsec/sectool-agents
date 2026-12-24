package agent

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"syscall"
	"testing"
	"time"

	"github.com/jentfoo/ajent/llm"
	"github.com/jentfoo/ajent/llm/httputil"
	"github.com/jentfoo/ajent/llm/loop"
	"github.com/stretchr/testify/assert"
)

// llmOverflowErr builds a provider error the SDK adapter classified as overflow.
func llmOverflowErr(status int, message string) error {
	return (&llm.APIError{Status: status, Message: message}).Overflow()
}

// transportErr wraps err in net/http error types.
func transportErr(op string, err error) error {
	return &url.Error{Op: op, URL: "http://x/v1/chat/completions", Err: &net.OpError{Op: op, Err: err}}
}

// ErrCategory is the test retry taxonomy.
type ErrCategory int

const (
	// unknown or ambiguous error
	ErrOther ErrCategory = iota
	// caller cancellation or deadline
	ErrDeadline
	// context-length rejection
	ErrContextOverflow
	// HTTP 429
	ErrRateLimit
	// transient transport or server failure
	ErrTransientNet
	// non-retryable model or request error
	ErrModelError
)

// Classify returns err's test retry category.
func Classify(err error) ErrCategory {
	if err == nil {
		return ErrOther
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return ErrDeadline
	}
	// refusals are model errors
	if errors.Is(err, ErrModelRefusal) || errors.Is(err, loop.ErrIncomplete) {
		return ErrModelError
	}
	// stop errors are contract violations
	if errors.Is(err, llm.ErrStopError) {
		return ErrModelError
	}
	// empty choices and stream failures are transient
	if errors.Is(err, ErrEmptyChoices) || llm.AfterFirstByte(err) {
		return ErrTransientNet
	}

	var apiErr *llm.APIError
	if errors.As(err, &apiErr) {
		// SDK marks overflow on APIError
		if llm.IsOverflow(err) {
			return ErrContextOverflow
		}
		return classifyHTTPStatus(apiErr.Status)
	}

	// transport errors implement net.Error
	var netErr net.Error
	if errors.As(err, &netErr) {
		return ErrTransientNet
	}
	return ErrOther
}

func classifyHTTPStatus(status int) ErrCategory {
	switch {
	case status == 429:
		return ErrRateLimit
	case status >= 500:
		return ErrTransientNet
	case status >= 400:
		return ErrModelError
	}
	return ErrOther
}

func TestClassify(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name    string
		err     error
		wantCat ErrCategory
	}{
		{name: "nil", wantCat: ErrOther},
		{name: "canceled", err: context.Canceled, wantCat: ErrDeadline},
		{name: "deadline_exceeded", err: context.DeadlineExceeded, wantCat: ErrDeadline},
		{name: "wrapped_canceled", err: fmt.Errorf("op: %w", context.Canceled), wantCat: ErrDeadline},
		// overflow requires SDK classification
		{name: "overflow_400_marked", err: llmOverflowErr(400, "This model's maximum context length is 8192 tokens"), wantCat: ErrContextOverflow},
		{name: "overflow_400_anthropic_wording", err: llmOverflowErr(400, "prompt is too long"), wantCat: ErrContextOverflow},
		{name: "overflow_500_llamacpp", err: llmOverflowErr(500, "the request exceeds the available context size, n_ctx = 8192"), wantCat: ErrContextOverflow},
		{name: "statusless_wording_no_longer_overflow", err: errors.New("context_length_exceeded"), wantCat: ErrOther},
		{name: "unmarked_400_wording_stays_model_error", err: &llm.APIError{Status: 400, Message: `body: {"error":"context_length_exceeded"}`}, wantCat: ErrModelError},
		{name: "context_window_mention_statusless", err: errors.New("request exceeds context window"), wantCat: ErrOther},
		{name: "context_window_mention_400", err: &llm.APIError{Status: 400, Message: "invalid parameter near context window"}, wantCat: ErrModelError},
		{name: "auth_401_verbose_not_overflow", err: &llm.APIError{Status: 401, Message: "gateway rejected: your context window is exhausted"}, wantCat: ErrModelError},
		{name: "rate_limit_apierr", err: &llm.APIError{Status: 429, Message: "rate limited"}, wantCat: ErrRateLimit},
		// Retry-After does not change category
		{name: "rate_limit_retry_after_header", err: &llm.APIError{Status: 429, RetryAfter: 7 * time.Second}, wantCat: ErrRateLimit},
		{name: "wrapped_apierror", err: fmt.Errorf("call: %w", &llm.APIError{Status: 429}), wantCat: ErrRateLimit},
		{name: "server_5xx", err: &llm.APIError{Status: 503, Message: "upstream"}, wantCat: ErrTransientNet},
		{name: "server_500_exact", err: &llm.APIError{Status: 500}, wantCat: ErrTransientNet},
		{name: "model_error_400", err: &llm.APIError{Status: 400, Message: "bad request"}, wantCat: ErrModelError},
		{name: "auth_error_401", err: &llm.APIError{Status: 401, Message: "unauthorized"}, wantCat: ErrModelError},
		{name: "stream_truncated", err: llm.ErrStreamTruncated, wantCat: ErrTransientNet},
		{name: "wrapped_stream_truncated", err: fmt.Errorf("call: %w", llm.ErrStreamTruncated), wantCat: ErrTransientNet},
		// idle timeout is transient
		{name: "idle_timeout", err: httputil.ErrIdleTimeout, wantCat: ErrTransientNet},
		{name: "wrapped_idle_timeout", err: fmt.Errorf("call: %w", httputil.ErrIdleTimeout), wantCat: ErrTransientNet},
		{name: "empty_choices", err: ErrEmptyChoices, wantCat: ErrTransientNet},
		{name: "wrapped_empty_choices", err: fmt.Errorf("call: %w", ErrEmptyChoices), wantCat: ErrTransientNet},
		// refusals are model errors
		{name: "model_refusal", err: ErrModelRefusal, wantCat: ErrModelError},
		{name: "wrapped_model_refusal", err: fmt.Errorf("call: %w", ErrModelRefusal), wantCat: ErrModelError},
		// kernel incomplete stop is a model error
		{name: "kernel_incomplete_stop", err: loop.ErrIncomplete, wantCat: ErrModelError},
		{name: "wrapped_kernel_incomplete_stop", err: fmt.Errorf("call: %w", loop.ErrIncomplete), wantCat: ErrModelError},
		// stop error is a model error
		{name: "stop_error_sentinel", err: llm.ErrStopError, wantCat: ErrModelError},
		{name: "wrapped_stop_error", err: fmt.Errorf("call: %w", llm.ErrStopError), wantCat: ErrModelError},
		// wrapped transport errors are transient
		{name: "connection_reset", err: transportErr("read", syscall.ECONNRESET), wantCat: ErrTransientNet},
		{name: "connection_refused", err: transportErr("dial", syscall.ECONNREFUSED), wantCat: ErrTransientNet},
		{name: "net_timeout", err: &fakeNetErr{timeout: true}, wantCat: ErrTransientNet},
		// any net.Error is transient
		{name: "net_error_no_timeout", err: &fakeNetErr{}, wantCat: ErrTransientNet},
		{name: "wrapped_net_error", err: fmt.Errorf("send: %w", &fakeNetErr{timeout: true}), wantCat: ErrTransientNet},
		// error wording alone is not transport
		{name: "wording_only_not_transport", err: errors.New("connection reset by peer"), wantCat: ErrOther},
		{name: "unknown_error", err: errors.New("something surprising"), wantCat: ErrOther},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.wantCat, Classify(tc.err))
		})
	}
}

func TestClassify_RecoverableParity(t *testing.T) {
	t.Parallel()

	// expected llm.Recoverable outcomes
	cases := []struct {
		name        string
		err         error
		recoverable bool
	}{
		{name: "stream_truncated", err: llm.ErrStreamTruncated, recoverable: true},
		{name: "idle_timeout", err: httputil.ErrIdleTimeout, recoverable: true},
		{name: "unexpected_eof", err: fmt.Errorf("body: %w", io.ErrUnexpectedEOF), recoverable: true},
		{name: "dial_failure", err: transportErr("dial", syscall.ECONNREFUSED), recoverable: true},
		{name: "server_5xx_marked", err: &llm.APIError{Status: 503, Retryable: true}, recoverable: true},
		{name: "canceled", err: context.Canceled, recoverable: false},
		{name: "deadline", err: context.DeadlineExceeded, recoverable: false},
		{name: "model_error", err: &llm.APIError{Status: 400}, recoverable: false},
		{name: "spent_rate_limit", err: &llm.APIError{Status: 429, RetryAfter: time.Second}, recoverable: false},
		{name: "model_refusal", err: ErrModelRefusal, recoverable: false},
		{name: "kernel_incomplete_stop", err: loop.ErrIncomplete, recoverable: false},
		{name: "stop_error", err: llm.ErrStopError, recoverable: false},
		{name: "empty_choices", err: ErrEmptyChoices, recoverable: false},
		{name: "overflow", err: llmOverflowErr(400, "too long"), recoverable: false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ok, _ := llm.Recoverable(tc.err)
			assert.Equal(t, tc.recoverable, ok)
		})
	}
}

// fakeNetErr exercises the net.Error branch.
type fakeNetErr struct {
	timeout bool
}

func (e *fakeNetErr) Error() string   { return "fake net error" }
func (e *fakeNetErr) Timeout() bool   { return e.timeout }
func (e *fakeNetErr) Temporary() bool { return false }

var _ net.Error = (*fakeNetErr)(nil)
