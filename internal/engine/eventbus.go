package engine

import (
	"fmt"
	"sync"
	"sync/atomic"
	"time"
)

// EventType enumerates real-time telemetry events emitted by the Falcon engine.
type EventType string

const (
	EventTargetDiscovered  EventType = "target.discovered"
	EventServiceIdentified EventType = "service.identified"
	EventGraphUpdated      EventType = "graph.updated"
	EventDriftDetected     EventType = "drift.detected"
	EventScanProgress      EventType = "scan.progress"
	EventScopeBlocked      EventType = "scope.blocked"
)

// Event represents a structured real-time engine notification for CLI, REPL, or Desktop UI consumers.
type Event struct {
	ID        string                 `json:"id"`
	Type      EventType              `json:"type"`
	Timestamp time.Time              `json:"timestamp"`
	Workspace string                 `json:"workspace,omitempty"`
	Target    string                 `json:"target,omitempty"`
	Message   string                 `json:"message"`
	Data      map[string]interface{} `json:"data,omitempty"`
}

// EventBus implements a thread-safe publish/subscribe message bus with non-blocking delivery.
type EventBus struct {
	mu          sync.RWMutex
	subscribers map[uint64]chan Event
	nextSubID   uint64
	seq         uint64
	closed      bool
}

// NewEventBus creates a new EventBus instance.
func NewEventBus() *EventBus {
	return &EventBus{
		subscribers: make(map[uint64]chan Event),
	}
}

// Subscribe registers a listener channel with the specified buffer size.
func (eb *EventBus) Subscribe(buffer int) (uint64, <-chan Event) {
	if buffer <= 0 {
		buffer = 64
	}
	eb.mu.Lock()
	defer eb.mu.Unlock()

	if eb.closed {
		ch := make(chan Event)
		close(ch)
		return 0, ch
	}

	eb.nextSubID++
	id := eb.nextSubID
	ch := make(chan Event, buffer)
	eb.subscribers[id] = ch
	return id, ch
}

// Unsubscribe removes a subscriber and closes its channel.
func (eb *EventBus) Unsubscribe(id uint64) {
	eb.mu.Lock()
	defer eb.mu.Unlock()
	if ch, ok := eb.subscribers[id]; ok {
		delete(eb.subscribers, id)
		close(ch)
	}
}

// Publish broadcasts an event to all active subscribers without blocking slow consumers.
func (eb *EventBus) Publish(ev Event) {
	if eb == nil {
		return
	}
	seq := atomic.AddUint64(&eb.seq, 1)
	if ev.ID == "" {
		ev.ID = fmt.Sprintf("evt-%d", seq)
	}
	if ev.Timestamp.IsZero() {
		ev.Timestamp = time.Now().UTC()
	}

	eb.mu.RLock()
	defer eb.mu.RUnlock()
	if eb.closed {
		return
	}

	for _, ch := range eb.subscribers {
		select {
		case ch <- ev:
		default:
			// Drop oldest buffered event if subscriber is saturated so engine never blocks.
			select {
			case <-ch:
			default:
			}
			select {
			case ch <- ev:
			default:
			}
		}
	}
}

// SubscriberCount returns the number of active subscribers.
func (eb *EventBus) SubscriberCount() int {
	eb.mu.RLock()
	defer eb.mu.RUnlock()
	return len(eb.subscribers)
}

// Close shuts down the EventBus and closes all subscriber channels.
func (eb *EventBus) Close() {
	eb.mu.Lock()
	defer eb.mu.Unlock()
	if eb.closed {
		return
	}
	eb.closed = true
	for id, ch := range eb.subscribers {
		delete(eb.subscribers, id)
		close(ch)
	}
}
