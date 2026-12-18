package traffic

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestGlobalBudget(t *testing.T) {
	b := NewGlobalBudget(3)
	for i := 0; i < 3; i++ {
		if !b.TryConsume(1) {
			t.Fatalf("consume %d should succeed", i)
		}
	}
	if b.TryConsume(1) {
		t.Fatal("budget should be exhausted")
	}
	if b.Consumed() != 3 || b.Remaining() != 0 {
		t.Fatalf("consumed %d remaining %d", b.Consumed(), b.Remaining())
	}
}

func TestCircuitBreakerOpensAndRecovers(t *testing.T) {
	now := time.Unix(1000, 0)
	cb := NewCircuitBreaker(3, 30*time.Second)
	for i := 0; i < 3; i++ {
		if !cb.CanRequest(now) {
			t.Fatalf("should allow before threshold (i=%d)", i)
		}
		cb.OnFailure(now)
	}
	if cb.CanRequest(now) {
		t.Fatal("breaker should be open after threshold failures")
	}
	// Still open before cooldown elapses.
	if cb.CanRequest(now.Add(29 * time.Second)) {
		t.Fatal("breaker should stay open during cooldown")
	}
	// Half-open probe allowed after cooldown.
	if !cb.CanRequest(now.Add(31 * time.Second)) {
		t.Fatal("breaker should half-open after cooldown")
	}
	// A failure in half-open re-opens immediately.
	cb.OnFailure(now.Add(31 * time.Second))
	if cb.CanRequest(now.Add(31 * time.Second)) {
		t.Fatal("half-open failure should re-open")
	}
	// A success closes it.
	cb2 := NewCircuitBreaker(1, time.Second)
	cb2.OnFailure(now)
	cb2.OnSuccess()
	if !cb2.CanRequest(now) {
		t.Fatal("success should close the breaker")
	}
}

func TestAimdLimiter(t *testing.T) {
	a := NewAimdLimiter(4, 10)
	a.OnThrottle()
	if a.Value() != 2 {
		t.Fatalf("throttle should halve: %d", a.Value())
	}
	a.OnThrottle()
	a.OnThrottle()
	if a.Value() != 1 {
		t.Fatalf("limiter floors at 1: %d", a.Value())
	}
	a.OnSuccess()
	if a.Value() != 2 {
		t.Fatalf("success should increment: %d", a.Value())
	}
}

func TestTokenBucket(t *testing.T) {
	now := time.Unix(0, 0)
	b := NewTokenBucket(2, 2, now) // 2 rps, cap 2
	if !b.Take(now, 1) || !b.Take(now, 1) {
		t.Fatal("two tokens available at start")
	}
	if b.Take(now, 1) {
		t.Fatal("bucket should be empty")
	}
	// After 1s, 2 tokens refilled (capped at 2).
	if !b.Take(now.Add(time.Second), 1) {
		t.Fatal("token should refill after 1s")
	}
}

func TestClassifyAndRetryPolicy(t *testing.T) {
	if ClassifyReplayError(context.DeadlineExceeded) != ErrKindTimeout {
		t.Fatal("deadline should classify as timeout")
	}
	if ClassifyReplayError(errors.New("dial tcp: connection refused")) != ErrKindConnRefused {
		t.Fatal("connection refused")
	}
	if ClassifyReplayError(errors.New("read: connection reset by peer")) != ErrKindReset {
		t.Fatal("reset")
	}
	// Timeout is never retryable; reset is retryable for idempotent methods only.
	if isRetryable(ErrKindTimeout, "GET", false) {
		t.Fatal("timeout must not be retryable")
	}
	if !isRetryable(ErrKindReset, "GET", false) {
		t.Fatal("reset+GET should retry")
	}
	if isRetryable(ErrKindReset, "POST", false) {
		t.Fatal("reset+POST should not retry without safeToRetry")
	}
	if !isRetryable(ErrKindReset, "POST", true) {
		t.Fatal("reset+POST+safeToRetry should retry")
	}
}

func TestGovernedSendBudgetSkip(t *testing.T) {
	gov := Governors{Budget: NewGlobalBudget(0 + 1)} // allow exactly 1
	calls := 0
	send := func() (ReplayResult, error) { calls++; return ReplayResult{Status: 200}, nil }
	first := GovernedSend(send, "GET", gov, SendOptions{})
	if first.Result.Status != 200 || first.Skipped != "" {
		t.Fatalf("first send: %+v", first)
	}
	second := GovernedSend(send, "GET", gov, SendOptions{})
	if second.Skipped != "budget" {
		t.Fatalf("second send should be budget-skipped: %+v", second)
	}
	if calls != 1 {
		t.Fatalf("budget-skipped send should not call send: calls=%d", calls)
	}
}

func TestGovernedSendRetriesTransient(t *testing.T) {
	gov := Governors{Budget: NewGlobalBudget(100), Breaker: NewCircuitBreaker(10, time.Second), Limiter: NewAimdLimiter(2, 10)}
	calls := 0
	send := func() (ReplayResult, error) {
		calls++
		if calls < 2 {
			return ReplayResult{}, errors.New("read: connection reset by peer")
		}
		return ReplayResult{Status: 200}, nil
	}
	r := GovernedSend(send, "GET", gov, SendOptions{MaxRetries: 2, Sleep: func(time.Duration) {}})
	if r.Err != nil || r.Result.Status != 200 {
		t.Fatalf("should recover after retry: %+v", r)
	}
	if r.Attempts != 2 || !r.Retried {
		t.Fatalf("attempts=%d retried=%v", r.Attempts, r.Retried)
	}
}

func TestGovernedSendThrottleFeedsLimiter(t *testing.T) {
	limiter := NewAimdLimiter(4, 10)
	gov := Governors{Budget: NewGlobalBudget(100), Breaker: NewCircuitBreaker(10, time.Second), Limiter: limiter}
	send := func() (ReplayResult, error) {
		return ReplayResult{Status: 429, Headers: []ReplayHeader{{Name: "Retry-After", Value: "1"}}}, nil
	}
	GovernedSend(send, "GET", gov, SendOptions{MaxRetries: 1, Sleep: func(time.Duration) {}})
	if limiter.Value() >= 4 {
		t.Fatalf("429 should throttle the limiter, got %d", limiter.Value())
	}
}

func TestGovernedSendTimeoutNotRetried(t *testing.T) {
	gov := Governors{Budget: NewGlobalBudget(100), Breaker: NewCircuitBreaker(10, time.Second), Limiter: NewAimdLimiter(2, 10)}
	calls := 0
	send := func() (ReplayResult, error) { calls++; return ReplayResult{}, context.DeadlineExceeded }
	r := GovernedSend(send, "GET", gov, SendOptions{MaxRetries: 3, Sleep: func(time.Duration) {}})
	if calls != 1 {
		t.Fatalf("timeout must not be retried, calls=%d", calls)
	}
	if r.Err == nil {
		t.Fatal("timeout should surface an error")
	}
}
