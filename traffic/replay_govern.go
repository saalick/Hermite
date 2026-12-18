package traffic

// Concurrency & rate governance plus the governed-send orchestration. Pure,
// deterministic state machines protect the three things a fast replay engine can
// overwhelm — the target server, the AI model, and Hermite itself — and the
// orchestration wraps Hermite's Replay() with budget, per-host circuit breaker,
// retry (transient + idempotent only), and AIMD feedback. Time is injectable so
// these are unit-testable with no real clock. Unlike the single-threaded
// TypeScript original, the batch runner calls these from many goroutines, so the
// primitives are mutex-guarded.
//
// Ported from CyberStrike (AGPL-3.0-only, Copyright (C) 2026 Cyberstrike,
// https://cyberstrike.io/), itself a fork of OpenCode (https://opencode.ai).
// CyberStrike source: packages/cyberstrike/src/replay/{governor,errors,send,govern}.ts.
// Modified by the Hermite project, 2026-12-19: ported to Go; the send thunk is
// Hermite's governed proxy Replay() rather than a fetch/socket backend. Part of
// Hermite, licensed under AGPL-3.0-only. See LICENSE and NOTICE.

import (
	"context"
	"errors"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

// GovernorDefaults are safe starting points (all overridable). Mirrors the
// CyberStrike design defaults.
var GovernorDefaults = struct {
	TotalTimeout            time.Duration
	MaxRetries              int
	RetryBackoff            []time.Duration
	PerHostConcurrencyStart int
	PerHostConcurrencyMax   int
	RateLimitStartRPS       float64
	CircuitBreakerThreshold int
	CircuitBreakerCooldown  time.Duration
	GlobalRequestBudget     int
}{
	TotalTimeout:            30 * time.Second,
	MaxRetries:              2,
	RetryBackoff:            []time.Duration{time.Second, 2 * time.Second},
	PerHostConcurrencyStart: 2,
	PerHostConcurrencyMax:   20,
	RateLimitStartRPS:       5,
	CircuitBreakerThreshold: 5,
	CircuitBreakerCooldown:  30 * time.Second,
	GlobalRequestBudget:     5000,
}

// ── Error taxonomy (errors.ts) ───────────────────────────────────────────────

// ReplayErrorKind classifies a transport failure. A timeout is deliberately a
// distinct kind (it may be time-based-injection EVIDENCE, not a mere fault).
type ReplayErrorKind string

const (
	ErrKindDNS         ReplayErrorKind = "dns"
	ErrKindConnRefused ReplayErrorKind = "conn_refused"
	ErrKindTLS         ReplayErrorKind = "tls"
	ErrKindTimeout     ReplayErrorKind = "timeout"
	ErrKindReset       ReplayErrorKind = "reset"
	ErrKindUnreachable ReplayErrorKind = "unreachable"
	ErrKindUnknown     ReplayErrorKind = "unknown"
)

// ClassifyReplayError maps a Go send error into a Kind. It never guesses
// "timeout" unless an actual deadline/timeout is present (which would mask a real
// time-based finding).
func ClassifyReplayError(err error) ReplayErrorKind {
	if err == nil {
		return ErrKindUnknown
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return ErrKindTimeout
	}
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		return ErrKindDNS
	}
	msg := strings.ToUpper(err.Error())
	switch {
	case strings.Contains(msg, "CONNECTION REFUSED"):
		return ErrKindConnRefused
	case strings.Contains(msg, "CERTIFICATE"), strings.Contains(msg, "X509"), strings.Contains(msg, "TLS"):
		return ErrKindTLS
	case strings.Contains(msg, "TIMEOUT"), strings.Contains(msg, "TIMED OUT"), strings.Contains(msg, "DEADLINE"):
		return ErrKindTimeout
	case strings.Contains(msg, "CONNECTION RESET"), strings.Contains(msg, "BROKEN PIPE"):
		return ErrKindReset
	case strings.Contains(msg, "NO ROUTE"), strings.Contains(msg, "UNREACHABLE"):
		return ErrKindUnreachable
	case strings.Contains(msg, "NO SUCH HOST"), strings.Contains(msg, "SERVER MISBEHAVING"):
		return ErrKindDNS
	}
	return ErrKindUnknown
}

var retryableKinds = map[ReplayErrorKind]bool{ErrKindDNS: true, ErrKindReset: true, ErrKindUnreachable: true}

var idempotentMethods = map[string]bool{"GET": true, "HEAD": true, "OPTIONS": true, "TRACE": true}

// isRetryable requires BOTH a transient kind AND an idempotent method (or an
// explicit safeToRetry override). A state-changing request is never auto-retried.
func isRetryable(kind ReplayErrorKind, method string, safeToRetry bool) bool {
	if !retryableKinds[kind] {
		return false
	}
	return safeToRetry || idempotentMethods[strings.ToUpper(method)]
}

// ── Governor primitives (governor.ts), mutex-guarded ─────────────────────────

type circuitState string

const (
	circuitClosed   circuitState = "closed"
	circuitOpen     circuitState = "open"
	circuitHalfOpen circuitState = "half-open"
)

// CircuitBreaker opens after threshold consecutive failures and refuses requests
// until cooldown elapses, then allows a half-open probe.
type CircuitBreaker struct {
	mu        sync.Mutex
	threshold int
	cooldown  time.Duration
	failures  int
	state     circuitState
	openedAt  time.Time
}

func NewCircuitBreaker(threshold int, cooldown time.Duration) *CircuitBreaker {
	if threshold <= 0 {
		threshold = GovernorDefaults.CircuitBreakerThreshold
	}
	if cooldown <= 0 {
		cooldown = GovernorDefaults.CircuitBreakerCooldown
	}
	return &CircuitBreaker{threshold: threshold, cooldown: cooldown, state: circuitClosed}
}

func (c *CircuitBreaker) CanRequest(now time.Time) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.state == circuitOpen {
		if now.Sub(c.openedAt) >= c.cooldown {
			c.state = circuitHalfOpen
			return true
		}
		return false
	}
	return true
}

func (c *CircuitBreaker) OnSuccess() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.failures = 0
	c.state = circuitClosed
}

func (c *CircuitBreaker) OnFailure(now time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.failures++
	if c.state == circuitHalfOpen || c.failures >= c.threshold {
		c.state = circuitOpen
		c.openedAt = now
	}
}

func (c *CircuitBreaker) State() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return string(c.state)
}

// AimdLimiter is an additive-increase / multiplicative-decrease concurrency limit.
type AimdLimiter struct {
	mu    sync.Mutex
	limit int
	max   int
}

func NewAimdLimiter(start, max int) *AimdLimiter {
	if start < 1 {
		start = 1
	}
	if max < 1 {
		max = GovernorDefaults.PerHostConcurrencyMax
	}
	return &AimdLimiter{limit: start, max: max}
}

func (a *AimdLimiter) Value() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.limit
}

func (a *AimdLimiter) OnSuccess() {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.limit < a.max {
		a.limit++
	}
}

func (a *AimdLimiter) OnThrottle() {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.limit = a.limit / 2
	if a.limit < 1 {
		a.limit = 1
	}
}

// TokenBucket caps requests per second, refilling continuously.
type TokenBucket struct {
	mu       sync.Mutex
	rate     float64
	capacity float64
	tokens   float64
	last     time.Time
}

func NewTokenBucket(ratePerSec, capacity float64, now time.Time) *TokenBucket {
	return &TokenBucket{rate: ratePerSec, capacity: capacity, tokens: capacity, last: now}
}

func (b *TokenBucket) refill(now time.Time) {
	if !now.After(b.last) {
		return
	}
	elapsed := now.Sub(b.last).Seconds()
	b.tokens += elapsed * b.rate
	if b.tokens > b.capacity {
		b.tokens = b.capacity
	}
	b.last = now
}

func (b *TokenBucket) Take(now time.Time, n float64) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.refill(now)
	if b.tokens >= n {
		b.tokens -= n
		return true
	}
	return false
}

func (b *TokenBucket) Available(now time.Time) float64 {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.refill(now)
	return b.tokens
}

// GlobalBudget is the hard cap on total requests for a run — the anti-self-DoS
// backstop.
type GlobalBudget struct {
	mu   sync.Mutex
	cap  int
	used int
}

func NewGlobalBudget(cap int) *GlobalBudget {
	if cap <= 0 {
		cap = GovernorDefaults.GlobalRequestBudget
	}
	return &GlobalBudget{cap: cap}
}

func (g *GlobalBudget) TryConsume(n int) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.used+n > g.cap {
		return false
	}
	g.used += n
	return true
}

func (g *GlobalBudget) Remaining() int {
	g.mu.Lock()
	defer g.mu.Unlock()
	if r := g.cap - g.used; r > 0 {
		return r
	}
	return 0
}

func (g *GlobalBudget) Consumed() int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.used
}

// ── Governed send orchestration (send.ts) ────────────────────────────────────

// Governors bundles the per-run governor state a governed send consults.
type Governors struct {
	Budget  *GlobalBudget
	Breaker *CircuitBreaker
	Limiter *AimdLimiter
}

// SendOptions tunes the governed send; Now/Sleep are injectable for tests.
type SendOptions struct {
	MaxRetries  int
	SafeToRetry bool
	Now         func() time.Time
	Sleep       func(time.Duration)
}

// GovernedResult is the outcome of a governed send.
type GovernedResult struct {
	Result   ReplayResult
	Err      error
	Attempts int
	// Skipped is set when no send happened: "budget" or "circuit".
	Skipped string
	Retried bool
}

func isThrottleResult(res ReplayResult) bool {
	if res.Status == 429 {
		return true
	}
	if res.Status == 503 {
		for _, h := range res.Headers {
			if strings.EqualFold(h.Name, "Retry-After") {
				return true
			}
		}
	}
	return false
}

// GovernedSend performs a governed send: budget check -> circuit check -> send ->
// feed governors -> decide retry. Budget is consumed per attempt (a retry hits
// the server). A timeout feeds the AIMD limiter but is never retried. A
// safety-blocked send (ErrReplayUnsafe) returns immediately, unretried.
func GovernedSend(send func() (ReplayResult, error), method string, gov Governors, opts SendOptions) GovernedResult {
	now := opts.Now
	if now == nil {
		now = time.Now
	}
	sleep := opts.Sleep
	if sleep == nil {
		sleep = time.Sleep
	}
	maxRetries := opts.MaxRetries
	if maxRetries == 0 {
		maxRetries = GovernorDefaults.MaxRetries
	}
	backoff := GovernorDefaults.RetryBackoff

	attempts := 0
	var last GovernedResult
	haveLast := false

	for attempt := 0; attempt <= maxRetries; attempt++ {
		if gov.Budget != nil && !gov.Budget.TryConsume(1) {
			if haveLast {
				last.Attempts = attempts
				return last
			}
			return GovernedResult{Skipped: "budget", Attempts: attempts}
		}
		if gov.Breaker != nil && !gov.Breaker.CanRequest(now()) {
			if haveLast {
				last.Attempts = attempts
				return last
			}
			return GovernedResult{Skipped: "circuit", Attempts: attempts}
		}

		attempts++
		res, err := send()
		last = GovernedResult{Result: res, Err: err}
		haveLast = true

		if err == nil && res.Status > 0 {
			if isThrottleResult(res) {
				if gov.Limiter != nil {
					gov.Limiter.OnThrottle()
				}
				if gov.Breaker != nil {
					gov.Breaker.OnFailure(now())
				}
				if attempt < maxRetries {
					sleep(backoff[min(attempt, len(backoff)-1)])
					continue
				}
			} else {
				if gov.Limiter != nil {
					gov.Limiter.OnSuccess()
				}
				if gov.Breaker != nil {
					gov.Breaker.OnSuccess()
				}
			}
			return GovernedResult{Result: res, Attempts: attempts, Retried: attempts > 1}
		}

		// A safety-gate refusal is a local decision, not a send: return at once,
		// unretried, without feeding the breaker.
		if errors.Is(err, ErrReplayUnsafe) {
			return GovernedResult{Result: res, Err: err, Attempts: attempts}
		}
		// Transport-level failure.
		kind := ClassifyReplayError(err)
		if kind == ErrKindTimeout && gov.Limiter != nil {
			gov.Limiter.OnThrottle()
		}
		if gov.Breaker != nil {
			gov.Breaker.OnFailure(now())
		}
		if attempt < maxRetries && isRetryable(kind, method, opts.SafeToRetry) {
			sleep(backoff[min(attempt, len(backoff)-1)])
			continue
		}
		return GovernedResult{Result: res, Err: err, Attempts: attempts, Retried: attempts > 1}
	}
	last.Attempts = attempts
	return last
}

// ── Env-driven defaults + Traffic integration ────────────────────────────────

// ReplayBudgetFromEnv returns the configured global request budget
// (HERMITE_REPLAY_MAX_BUDGET) or the default.
func ReplayBudgetFromEnv() int {
	if v := strings.TrimSpace(os.Getenv("HERMITE_REPLAY_MAX_BUDGET")); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			return n
		}
	}
	return GovernorDefaults.GlobalRequestBudget
}

// ReplayRateFromEnv returns the configured requests-per-second ceiling
// (HERMITE_REPLAY_RATE) or the default.
func ReplayRateFromEnv() float64 {
	if v := strings.TrimSpace(os.Getenv("HERMITE_REPLAY_RATE")); v != "" {
		if f, err := strconv.ParseFloat(v, 64); err == nil && f > 0 {
			return f
		}
	}
	return GovernorDefaults.RateLimitStartRPS
}

// NewGovernors builds a fresh governor set from the env-driven defaults, for a
// single send or one batch run.
func NewGovernors() Governors {
	return Governors{
		Budget:  NewGlobalBudget(ReplayBudgetFromEnv()),
		Breaker: NewCircuitBreaker(0, 0),
		Limiter: NewAimdLimiter(GovernorDefaults.PerHostConcurrencyStart, GovernorDefaults.PerHostConcurrencyMax),
	}
}

// GovernedReplay sends req through Hermite's governed proxy Replay() path with the
// given governor set — the single governed-send primitive every caller shares.
// Safety-gate (AssessReplaySafety) and egress enforcement live inside Replay().
func (t *Traffic) GovernedReplay(ctx context.Context, req ReplayRequest, gov Governors, opts SendOptions) GovernedResult {
	return GovernedSend(func() (ReplayResult, error) { return t.Replay(ctx, req) }, req.Method, gov, opts)
}
