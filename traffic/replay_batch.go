package traffic

// Bounded-concurrency batch runner — Intruder-style iteration. Runs many
// governed sends at once, capped so it never overwhelms the target, the model,
// or Hermite. The cap can be a fixed number or a live thunk (an AimdLimiter's
// value), so the pool grows and shrinks with the target's real capacity; an
// optional TokenBucket paces requests-per-second. Worker-agnostic and pure: the
// caller supplies the worker (typically one GovernedReplay), so this layer is
// testable with mock workers and no network. Results come back in input order.
//
// Ported from CyberStrike (AGPL-3.0-only, Copyright (C) 2026 Cyberstrike,
// https://cyberstrike.io/), itself a fork of OpenCode (https://opencode.ai).
// CyberStrike source: packages/cyberstrike/src/replay/batch.ts.
// Modified by the Hermite project, 2026-12-19: ported to Go; the JS event-loop
// scheduler becomes a goroutine scheduler. Part of Hermite, licensed under
// AGPL-3.0-only. See LICENSE and NOTICE.

import (
	"context"
	"fmt"
	"time"
)

// BatchOptions configures a batch run.
type BatchOptions struct {
	// Concurrency is the max in-flight workers, read each scheduling pass. Pass
	// an AimdLimiter's Value for adaptive concurrency. nil means 1.
	Concurrency func() int
	// Bucket optionally paces req/s: a worker slot is taken only when a token is free.
	Bucket *TokenBucket
	Now    func() time.Time
	Sleep  func(time.Duration)
	// RateWait is how long to wait when the rate bucket is dry before re-checking.
	RateWait time.Duration
}

// BatchRun runs worker over every item with bounded concurrency, returning
// results in input order. Stops launching new work once ctx is cancelled;
// already-running workers finish before it returns, so every result slot is
// safely written before the caller reads it.
func BatchRun[T any, R any](ctx context.Context, items []T, worker func(context.Context, T, int) R, opts BatchOptions) []R {
	now := opts.Now
	if now == nil {
		now = time.Now
	}
	sleep := opts.Sleep
	if sleep == nil {
		sleep = time.Sleep
	}
	rateWait := opts.RateWait
	if rateWait <= 0 {
		rateWait = 20 * time.Millisecond
	}
	capFn := opts.Concurrency
	if capFn == nil {
		capFn = func() int { return 1 }
	}

	results := make([]R, len(items))
	done := make(chan int, len(items))
	active := 0
	next := 0
	cancelled := false

	launch := func(i int) {
		active++
		go func() {
			defer func() { done <- i }()
			results[i] = worker(ctx, items[i], i)
		}()
	}

	for next < len(items) || active > 0 {
		if !cancelled {
			select {
			case <-ctx.Done():
				cancelled = true
			default:
			}
		}

		if !cancelled {
			// Fill free slots, subject to the (possibly dynamic) cap and rate bucket.
			for next < len(items) {
				c := capFn()
				if c < 1 {
					c = 1
				}
				if active >= c {
					break
				}
				if opts.Bucket != nil && !opts.Bucket.Take(now(), 1) {
					break // no token right now
				}
				launch(next)
				next++
			}
		}

		if active > 0 {
			<-done
			active--
			continue
		}
		if cancelled {
			break
		}
		if next < len(items) {
			// Nothing in flight but items remain → the rate bucket is dry; wait.
			sleep(rateWait)
		}
	}
	return results
}

// ReplayBatchSpec describes an Intruder-style batch derived from one base
// request by substituting each payload at a single tamper point. It is the input
// POST /api/traffic/replay/batch decodes into.
type ReplayBatchSpec struct {
	Method      string         `json:"method"`
	URL         string         `json:"url"`
	Headers     []ReplayHeader `json:"headers"`
	Body        []byte         `json:"-"`
	AllowUnsafe bool           `json:"allow_unsafe"`
	// Op is the Mutation op applied per payload (e.g. "set-query", "set-header",
	// "set-path-param", "body-set-field", "set-body"); Name is its target.
	Op       string   `json:"op"`
	Name     string   `json:"name"`
	Encode   []Codec  `json:"encode"`
	Payloads []string `json:"payloads"`
}

// ReplayBatchItem is the outcome for one payload.
type ReplayBatchItem struct {
	Payload    string `json:"payload"`
	Status     int    `json:"status"`
	DurationMS int64  `json:"duration_ms"`
	Length     int    `json:"length"`
	Attempts   int    `json:"attempts"`
	Skipped    string `json:"skipped,omitempty"`
	Error      string `json:"error,omitempty"`
}

// ReplayBatchSummary carries the governor accounting for a batch run.
type ReplayBatchSummary struct {
	Count           int `json:"count"`
	BudgetConsumed  int `json:"budget_consumed"`
	BudgetRemaining int `json:"budget_remaining"`
}

// maxBatchPayloads caps one batch so a single call cannot exhaust the budget.
const maxBatchPayloads = 2000

// RunReplayBatch expands a base request over spec.Payloads at one tamper point
// and runs the variants through the governed proxy path with bounded concurrency
// and env-configured rate/budget. Results come back in payload order.
func (t *Traffic) RunReplayBatch(ctx context.Context, spec ReplayBatchSpec) ([]ReplayBatchItem, ReplayBatchSummary, error) {
	if len(spec.Payloads) == 0 {
		return nil, ReplayBatchSummary{}, fmt.Errorf("batch needs at least one payload")
	}
	if len(spec.Payloads) > maxBatchPayloads {
		return nil, ReplayBatchSummary{}, fmt.Errorf("batch too large: %d payloads (max %d)", len(spec.Payloads), maxBatchPayloads)
	}
	base, origin, err := baseFromURL(spec.URL, spec.Method, spec.Headers, spec.Body)
	if err != nil {
		return nil, ReplayBatchSummary{}, err
	}
	reqs := make([]ReplayRequest, len(spec.Payloads))
	for i, p := range spec.Payloads {
		mutated := base
		if spec.Op != "" {
			mutated, err = ApplyMutations(base, []Mutation{{Op: spec.Op, Name: spec.Name, Value: p, Encode: spec.Encode}})
			if err != nil {
				return nil, ReplayBatchSummary{}, fmt.Errorf("payload %d: %w", i, err)
			}
		}
		reqs[i] = rawToReplay(mutated, origin, spec.AllowUnsafe)
	}

	gov := NewGovernors()
	bucket := NewTokenBucket(ReplayRateFromEnv(), ReplayRateFromEnv(), time.Now())
	results := t.ReplayBatch(ctx, reqs, gov, gov.Limiter, bucket)

	items := make([]ReplayBatchItem, len(results))
	for i, gr := range results {
		item := ReplayBatchItem{Payload: spec.Payloads[i], Attempts: gr.Attempts, Skipped: gr.Skipped}
		switch {
		case gr.Skipped != "":
		case gr.Err != nil:
			item.Error = gr.Err.Error()
		default:
			item.Status = gr.Result.Status
			item.DurationMS = gr.Result.DurationMS
			item.Length = len(gr.Result.Body)
		}
		items[i] = item
	}
	summary := ReplayBatchSummary{Count: len(items), BudgetConsumed: gov.Budget.Consumed(), BudgetRemaining: gov.Budget.Remaining()}
	return items, summary, nil
}

// rawToReplay is defined in replay_tools.go.

// ReplayBatch runs a list of prepared replay requests through the governed proxy
// path with shared governors, returning results in input order. This is the
// engine behind the agent sweep tool and POST /api/traffic/replay/batch.
func (t *Traffic) ReplayBatch(ctx context.Context, reqs []ReplayRequest, gov Governors, limiter *AimdLimiter, bucket *TokenBucket) []GovernedResult {
	var concurrency func() int
	if limiter != nil {
		concurrency = limiter.Value
	}
	opts := BatchOptions{Concurrency: concurrency, Bucket: bucket}
	return BatchRun(ctx, reqs, func(ctx context.Context, req ReplayRequest, _ int) GovernedResult {
		return t.GovernedReplay(ctx, req, gov, SendOptions{})
	}, opts)
}
