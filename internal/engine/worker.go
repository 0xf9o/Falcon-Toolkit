package engine

import (
	"context"
	"sync"
	"sync/atomic"
	"time"
)

// RateLimiter implements a deterministic token-bucket rate limiter.
// Essential for OT/ICS environments to prevent fieldbus/PLC controller saturation.
type RateLimiter struct {
	rate       float64 // tokens per second
	capacity   float64 // maximum burst capacity
	tokens     float64
	lastRefill time.Time
	mu         sync.Mutex
}

// NewRateLimiter creates a token-bucket rate limiter.
func NewRateLimiter(ratePerSec float64, burstCapacity int) *RateLimiter {
	if ratePerSec <= 0 {
		ratePerSec = 50
	}
	cap := float64(burstCapacity)
	if cap < ratePerSec {
		cap = ratePerSec
	}
	if cap < 1 {
		cap = 1
	}
	return &RateLimiter{
		rate:       ratePerSec,
		capacity:   cap,
		tokens:     cap,
		lastRefill: time.Now(),
	}
}

// Wait blocks until a token is available or the context is cancelled.
func (rl *RateLimiter) Wait(ctx context.Context) error {
	for {
		rl.mu.Lock()
		now := time.Now()
		elapsed := now.Sub(rl.lastRefill).Seconds()
		rl.lastRefill = now

		rl.tokens += elapsed * rl.rate
		if rl.tokens > rl.capacity {
			rl.tokens = rl.capacity
		}

		if rl.tokens >= 1.0 {
			rl.tokens -= 1.0
			rl.mu.Unlock()
			return nil
		}

		missing := 1.0 - rl.tokens
		sleepDur := time.Duration(missing / rl.rate * float64(time.Second))
		rl.mu.Unlock()

		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(sleepDur):
		}
	}
}

// Task represents a unit of execution for the worker pool.
type Task func(ctx context.Context)

// WorkerPool manages bounded concurrency with rate-limited dispatch.
type WorkerPool struct {
	concurrency int
	tasks       chan Task
	limiter     *RateLimiter
	wg          sync.WaitGroup
	ctx         context.Context
	cancel      context.CancelFunc
	running     int32
	completed   int64
	stopped     int32
}

// NewWorkerPool initializes a bounded pool with a rate limiter.
func NewWorkerPool(concurrency int, ratePerSec float64) *WorkerPool {
	if concurrency <= 0 {
		concurrency = 16
	}

	ctx, cancel := context.WithCancel(context.Background())
	wp := &WorkerPool{
		concurrency: concurrency,
		tasks:       make(chan Task, concurrency*4),
		limiter:     NewRateLimiter(ratePerSec, concurrency*2),
		ctx:         ctx,
		cancel:      cancel,
	}

	for i := 0; i < concurrency; i++ {
		wp.wg.Add(1)
		go wp.worker()
	}

	return wp
}

func (wp *WorkerPool) worker() {
	defer wp.wg.Done()

	for {
		select {
		case <-wp.ctx.Done():
			return
		case task, ok := <-wp.tasks:
			if !ok {
				return
			}

			if err := wp.limiter.Wait(wp.ctx); err != nil {
				return
			}

			atomic.AddInt32(&wp.running, 1)
			task(wp.ctx)
			atomic.AddInt32(&wp.running, -1)
			atomic.AddInt64(&wp.completed, 1)
		}
	}
}

// Submit queues a task for execution. Blocks if queue is full.
func (wp *WorkerPool) Submit(task Task) bool {
	if atomic.LoadInt32(&wp.stopped) == 1 {
		return false
	}

	select {
	case <-wp.ctx.Done():
		return false
	case wp.tasks <- task:
		return true
	}
}

// Stop closes the task queue and waits for pending tasks to finish.
func (wp *WorkerPool) Stop() {
	if atomic.CompareAndSwapInt32(&wp.stopped, 0, 1) {
		close(wp.tasks)
		wp.wg.Wait()
		wp.cancel()
	}
}

// Cancel immediately terminates all workers without waiting for queue drain.
func (wp *WorkerPool) Cancel() {
	wp.cancel()
	wp.wg.Wait()
}

// Stats returns current execution metrics.
func (wp *WorkerPool) Stats() (running int, completed int64) {
	return int(atomic.LoadInt32(&wp.running)), atomic.LoadInt64(&wp.completed)
}
