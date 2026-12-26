package smtptls

import (
	"context"
	"errors"
	"net"
	"sync"
	"syscall"
	"time"
)

const (
	// blockedAfter addresses must time out, seen by blockedSessions assessments.
	// The dead MX hosts of one domain must not look like a blocked port.
	blockedAfter    = 4
	blockedSessions = 3
	// blockedRetry lets a process notice that the port was opened later.
	blockedRetry = 10 * time.Minute
	// retryBudget bounds a background retry: the address lookup and the dial.
	retryBudget = 2 * dialTimeout
)

// processBlocks is shared by all sessions that dial the real network.
var processBlocks = NewBlockMemory(nil)

// BlockMemory remembers that outbound port 25 is blocked, so that a host that cannot
// dial it does not wait the full dial timeout for every MX. While blocked no scan
// waits for a dial: the port is tried again in the background. It is safe for
// concurrent use. A nil BlockMemory never blocks.
type BlockMemory struct {
	now func() time.Time

	mu       sync.Mutex
	open     bool // a dial reached a server once: the port is not blocked
	timedOut map[string]bool
	sessions map[uint64]bool // sessions that saw a timeout
	nextTry  time.Time
	retrying bool // one background retry at a time
}

// NewBlockMemory returns an empty memory. Nil now uses time.Now.
func NewBlockMemory(now func() time.Time) *BlockMemory {
	if now == nil {
		now = time.Now
	}
	return &BlockMemory{now: now, timedOut: map[string]bool{}, sessions: map[uint64]bool{}}
}

// blocked is called with mu held.
func (m *BlockMemory) blocked() bool {
	return !m.open && len(m.timedOut) >= blockedAfter && len(m.sessions) >= blockedSessions
}

// admit says whether the caller may dial. retry asks the caller to start the one
// background retry that is due; it must end it with retried.
func (m *BlockMemory) admit() (ok, retry bool) {
	if m == nil {
		return true, false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.blocked() {
		return true, false
	}
	if m.retrying || m.now().Before(m.nextTry) {
		return false, false
	}
	m.retrying = true
	return false, true
}

// retried ends a background retry. One that did not reach the dialer leaves its
// slot to the next caller.
func (m *BlockMemory) retried(dialed bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.retrying = false
	if dialed {
		m.nextTry = m.now().Add(blockedRetry)
	}
}

// record learns from one dial of session. ctx is the caller's context, and short
// says that its deadline left less than the dial timeout.
func (m *BlockMemory) record(ctx context.Context, session uint64, ip string, short bool, err error) {
	if m == nil {
		return
	}
	// A refusal is an answer from the far end, so packets to port 25 get through.
	reached := err == nil || errors.Is(err, syscall.ECONNREFUSED)
	// A timeout that the caller caused says nothing about the port.
	if !reached && (short || ctx.Err() != nil || !isTimeout(err)) {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	switch {
	case reached:
		m.open = true
		m.timedOut, m.sessions = nil, nil
	case !m.open && !m.blocked():
		if len(m.timedOut) < blockedAfter {
			m.timedOut[ip] = true
		}
		if len(m.sessions) < blockedSessions {
			m.sessions[session] = true
		}
		if m.blocked() {
			m.nextTry = m.now().Add(blockedRetry)
		}
	}
}

func isTimeout(err error) bool {
	var ne net.Error
	return errors.Is(err, context.DeadlineExceeded) || errors.As(err, &ne) && ne.Timeout()
}
