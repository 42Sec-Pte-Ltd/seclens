package smtptls

import (
	"context"
	"net"
	"os"
	"reflect"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

var (
	errDialTimeout = &net.OpError{Op: "dial", Net: "tcp", Err: os.ErrDeadlineExceeded}
	errDialRefused = &net.OpError{Op: "dial", Net: "tcp", Err: os.NewSyscallError("connect", syscall.ECONNREFUSED)}
)

// blockRig is a set of sessions that share one memory, one clock and one network.
type blockRig struct {
	mem     *BlockMemory
	elapsed atomic.Int64
	dials   atomic.Int32
	lookups atomic.Int32
	noIP    atomic.Bool
	dialErr error         // nil connects
	hang    chan struct{} // non-nil: the dialer waits until it is closed
}

func newBlockRig() *blockRig {
	r := &blockRig{dialErr: errDialTimeout}
	start := time.Now()
	r.mem = NewBlockMemory(func() time.Time { return start.Add(time.Duration(r.elapsed.Load())) })
	return r
}

func (r *blockRig) advance(d time.Duration) { r.elapsed.Add(int64(d)) }

// ResolveHostIPs gives each host the address named by its first label.
func (r *blockRig) ResolveHostIPs(_ context.Context, host string) ([]net.IP, error) {
	r.lookups.Add(1)
	if r.noIP.Load() {
		return nil, nil
	}
	return []net.IP{net.IPv4(1, 2, 3, host[0])}, nil
}

func (r *blockRig) session() *Session {
	return NewSession(Deps{
		DNS:     r,
		Gate:    shapeGate{},
		IPGuard: ipGuardStub{},
		Blocks:  r.mem,
		Dial: func(context.Context, string, string) (net.Conn, error) {
			r.dials.Add(1)
			if r.hang != nil {
				<-r.hang
			}
			if r.dialErr != nil {
				return nil, r.dialErr
			}
			client, server := net.Pipe()
			_ = server.Close()
			return client, nil
		},
	})
}

func (r *blockRig) probe(ctx context.Context, host string) Observation {
	return r.session().Probe(ctx, host)
}

// dialed reports whether a probe of host reached the dialer.
func (r *blockRig) dialed(host string) bool {
	before := r.dials.Load()
	r.probe(context.Background(), host)
	return r.dials.Load() > before
}

func (r *blockRig) block(t *testing.T) {
	t.Helper()
	for _, h := range []string{"a.example", "b.example", "c.example", "d.example"} {
		if !r.dialed(h) {
			t.Fatalf("%s: blocked too early", h)
		}
	}
}

func TestBlockedAfterTimeoutsOfFourAddresses(t *testing.T) {
	r := newBlockRig()
	r.block(t)
	lookups, dials := r.lookups.Load(), r.dials.Load()
	got := r.probe(context.Background(), "E.example.")
	if !reflect.DeepEqual(got, unreachable("e.example")) {
		t.Fatalf("got %+v", got)
	}
	if r.lookups.Load() != lookups || r.dials.Load() != dials {
		t.Fatalf("blocked probe made %d lookups and %d dials", r.lookups.Load()-lookups, r.dials.Load()-dials)
	}
}

// Four dead hosts of one domain or two do not block; a third assessment does.
func TestBlockedNeedsThreeSessions(t *testing.T) {
	r := newBlockRig()
	for _, hosts := range [][]string{{"a.example", "b.example"}, {"c.example", "d.example"}} {
		sess := r.session()
		for _, h := range hosts {
			sess.Probe(context.Background(), h)
		}
	}
	if !r.dialed("e.example") {
		t.Fatal("blocked by two sessions")
	}
	if r.dialed("f.example") {
		t.Fatal("not blocked after three sessions")
	}
}

// waitRetry waits for the background retry to end.
func (r *blockRig) waitRetry(t *testing.T) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for {
		r.mem.mu.Lock()
		busy := r.mem.retrying
		r.mem.mu.Unlock()
		if !busy {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("retry did not end")
		}
		time.Sleep(time.Millisecond)
	}
}

func TestNotBlockedByOneAddress(t *testing.T) {
	r := newBlockRig()
	for range 6 {
		if !r.dialed("a.example") {
			t.Fatal("blocked by one address")
		}
	}
}

func TestNotBlockedAfterSuccessOrRefusal(t *testing.T) {
	for name, answer := range map[string]error{"success": nil, "refusal": errDialRefused} {
		for _, before := range []int{0, 3} {
			r := newBlockRig()
			for _, h := range []string{"a.example", "b.example", "c.example"}[:before] {
				r.dialed(h)
			}
			r.dialErr = answer
			r.dialed("z.example")
			r.dialErr = errDialTimeout
			for _, h := range []string{"d.example", "e.example", "f.example", "g.example", "h.example"} {
				if !r.dialed(h) {
					t.Fatalf("%s after %d timeouts: %s was skipped", name, before, h)
				}
			}
		}
	}
}

func TestCallersOwnDeadlineDoesNotCount(t *testing.T) {
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	short, stop := context.WithTimeout(context.Background(), dialTimeout/2)
	defer stop()
	for name, ctx := range map[string]context.Context{"cancelled": cancelled, "short deadline": short} {
		r := newBlockRig()
		for _, h := range []string{"a.example", "b.example", "c.example", "d.example", "e.example"} {
			r.probe(ctx, h)
		}
		if !r.dialed("f.example") {
			t.Fatalf("%s: counted", name)
		}
	}
}

func TestBlockedPortIsTriedAgainBesideTheScan(t *testing.T) {
	r := newBlockRig()
	r.block(t)
	r.advance(blockedRetry - time.Second)
	before := r.dials.Load()
	r.probe(context.Background(), "e.example")
	r.waitRetry(t)
	if r.dials.Load() != before {
		t.Fatal("retried too early")
	}
	r.advance(time.Second)

	// A retry that never reaches the dialer leaves its slot to the next caller.
	r.noIP.Store(true)
	r.probe(context.Background(), "f.example")
	r.waitRetry(t)
	r.noIP.Store(false)

	// The dialer hangs: every probe returns at once, and only one retry dials.
	r.hang = make(chan struct{})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		for range 20 {
			if got := r.probe(ctx, "g.example"); got.Host.Reachable {
				t.Error("blocked probe reached a host")
			}
		}
		cancel() // the retry outlives its caller
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("probe waited for the retry")
	}
	close(r.hang)
	r.waitRetry(t)
	if n := r.dials.Load() - before; n != 1 {
		t.Fatalf("retry dials=%d, want 1", n)
	}
	r.hang = nil

	// That retry timed out, so the port stays blocked until the next one succeeds.
	r.probe(context.Background(), "h.example")
	r.waitRetry(t)
	if n := r.dials.Load() - before; n != 1 {
		t.Fatalf("retried again before its time: %d dials", n)
	}
	r.advance(blockedRetry)
	r.dialErr = nil
	r.probe(context.Background(), "i.example")
	r.waitRetry(t)
	r.dialErr = errDialTimeout
	for _, h := range []string{"j.example", "k.example", "l.example", "m.example", "n.example"} {
		if !r.dialed(h) {
			t.Fatalf("%s skipped after the port answered", h)
		}
	}
}

func TestReplacedDialerSkipsProcessMemory(t *testing.T) {
	dial := func(context.Context, string, string) (net.Conn, error) { return nil, errDialTimeout }
	if NewSession(Deps{Dial: dial}).memory() != nil {
		t.Fatal("a replaced dialer must not use the process-wide memory")
	}
	if NewSession(Deps{}).memory() != processBlocks {
		t.Fatal("production dials must share the process-wide memory")
	}
}
