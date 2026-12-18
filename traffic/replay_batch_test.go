package traffic

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestBatchRunPreservesOrder(t *testing.T) {
	items := []int{0, 1, 2, 3, 4, 5, 6, 7}
	got := BatchRun(context.Background(), items, func(_ context.Context, n int, _ int) int {
		return n * 10
	}, BatchOptions{Concurrency: func() int { return 3 }})
	for i, v := range got {
		if v != i*10 {
			t.Fatalf("result %d = %d, want %d (order not preserved)", i, v, i*10)
		}
	}
}

func TestBatchRunConcurrencyCap(t *testing.T) {
	var inFlight, maxSeen int64
	var mu sync.Mutex
	items := make([]int, 30)
	BatchRun(context.Background(), items, func(_ context.Context, _ int, _ int) int {
		n := atomic.AddInt64(&inFlight, 1)
		mu.Lock()
		if n > maxSeen {
			maxSeen = n
		}
		mu.Unlock()
		time.Sleep(2 * time.Millisecond)
		atomic.AddInt64(&inFlight, -1)
		return 0
	}, BatchOptions{Concurrency: func() int { return 4 }})
	if maxSeen > 4 {
		t.Fatalf("concurrency exceeded cap: sawmax=%d want<=4", maxSeen)
	}
	if maxSeen < 2 {
		t.Fatalf("expected real concurrency, sawmax=%d", maxSeen)
	}
}

func TestBatchRunRateLimited(t *testing.T) {
	start := time.Unix(0, 0)
	clock := start
	var cmu sync.Mutex
	now := func() time.Time { cmu.Lock(); defer cmu.Unlock(); return clock }
	// 5 tokens/s, cap 5: 10 items need the bucket to refill at least once.
	bucket := NewTokenBucket(5, 5, start)
	items := make([]int, 10)
	done := make(chan []int, 1)
	go func() {
		done <- BatchRun(context.Background(), items, func(_ context.Context, _ int, i int) int { return i }, BatchOptions{
			Concurrency: func() int { return 10 },
			Bucket:      bucket,
			Now:         now,
			Sleep:       func(time.Duration) { cmu.Lock(); clock = clock.Add(time.Second); cmu.Unlock() },
			RateWait:    time.Millisecond,
		})
	}()
	select {
	case got := <-done:
		if len(got) != 10 {
			t.Fatalf("got %d results", len(got))
		}
	case <-time.After(2 * time.Second):
		t.Fatal("rate-limited batch did not complete")
	}
}

func TestBatchRunCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	items := make([]int, 100)
	var ran int64
	go func() { time.Sleep(5 * time.Millisecond); cancel() }()
	BatchRun(ctx, items, func(c context.Context, _ int, _ int) int {
		atomic.AddInt64(&ran, 1)
		time.Sleep(time.Millisecond)
		return 0
	}, BatchOptions{Concurrency: func() int { return 2 }})
	if n := atomic.LoadInt64(&ran); n >= 100 {
		t.Fatalf("cancellation should stop launching new work, ran=%d", n)
	}
}
