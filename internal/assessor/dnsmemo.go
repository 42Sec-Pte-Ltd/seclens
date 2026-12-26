package assessor

import (
	"context"
	"strconv"
	"strings"
	"sync"
	"time"

	"seclens/internal/assessor/dnsask"
	"seclens/internal/report"
)

// dnsMemo answers a question that one assessment asks more than once, such as the
// apex TXT set for SPF and for the AD bit. It ends with the assessment, so the next
// one sees changed records. A failed lookup is not kept.
type dnsMemo struct {
	mu    sync.Mutex
	calls map[dnsQuestion]*dnsCall
}

type dnsQuestion struct {
	client any // *DoHClient or *stubClient
	name   string
	qtype  uint16
}

// dnsAnswer is one answered question. It is shared by all askers and read only.
type dnsAnswer struct {
	rcode int
	// DoH: the chosen response, the providers that sent one (bit = index in
	// baseURLs) and the trace entry when a collector was active.
	dr       *DoHResponse
	answered uint64
	trace    *report.DNSQueryTrace
	// seconded: the remaining providers were already asked in this assessment.
	seconded bool
	// Stub resolver: the answer records.
	rrs []wireRR
}

type dnsCall struct {
	done chan struct{}
	val  dnsAnswer
	err  error
	// cut: the context of the first asker ended, which says nothing to the others.
	cut bool
	// second is the running second opinion on this answer, guarded by dnsMemo.mu.
	second *dnsCall
}

type dnsMemoCtxKey struct{}

func withDNSMemo(ctx context.Context) context.Context {
	return context.WithValue(ctx, dnsMemoCtxKey{}, &dnsMemo{calls: map[dnsQuestion]*dnsCall{}})
}

func dnsMemoFrom(ctx context.Context) *dnsMemo {
	m, _ := ctx.Value(dnsMemoCtxKey{}).(*dnsMemo)
	return m
}

func newDNSQuestion(client any, name string, qtype uint16) dnsQuestion {
	return dnsQuestion{client: client, name: strings.ToLower(strings.TrimSuffix(name, ".")), qtype: qtype}
}

// do returns the answer to q, asking once however many callers want it.
// A nil memo asks every time.
func (m *dnsMemo) do(ctx context.Context, q dnsQuestion, ask func() (dnsAnswer, error)) (dnsAnswer, error) {
	if m == nil {
		return ask()
	}
	m.mu.Lock()
	if call, ok := m.calls[q]; ok {
		m.mu.Unlock()
		select {
		case <-call.done:
		case <-ctx.Done():
			return dnsAnswer{}, ctx.Err()
		}
		if call.cut {
			return ask()
		}
		return call.val, call.err
	}
	call := &dnsCall{done: make(chan struct{})}
	m.calls[q] = call
	m.mu.Unlock()

	call.val, call.err = ask()
	if call.err != nil || rcodeFailed(call.val.rcode) {
		call.cut = ctx.Err() != nil
		m.mu.Lock()
		delete(m.calls, q)
		m.mu.Unlock()
	}
	close(call.done)
	return call.val, call.err
}

// doQuery asks the providers, or shares the answer to the same question from this
// assessment when ctx comes from withDNSMemo. With dnsask.WithSecondOpinion the
// providers that have not answered yet are asked too, unless the answer is
// already DNSSEC-validated.
func (c *DoHClient) doQuery(ctx context.Context, name string, qtype uint16) (*DoHResponse, error) {
	q := newDNSQuestion(c, name, qtype)
	m := dnsMemoFrom(ctx)
	first, err := m.do(ctx, q, func() (dnsAnswer, error) { return c.lookup(ctx, q, name) })
	if err != nil {
		return nil, err
	}
	if !dnsask.SecondOpinion(ctx) || !c.wantsSecond(first) {
		return first.dr, nil
	}
	return c.secondOpinion(ctx, m, q, name, first).dr, nil
}

func (c *DoHClient) wantsSecond(a dnsAnswer) bool {
	return !a.seconded && !a.dr.AD && !rcodeFailed(a.rcode) && len(c.unanswered(a)) > 0
}

// unanswered lists the providers that sent no response to this question.
func (c *DoHClient) unanswered(a dnsAnswer) []int {
	var out []int
	for i := range c.baseURLs {
		if a.answered&(1<<i) == 0 {
			out = append(out, i)
		}
	}
	return out
}

// secondOpinion asks the remaining providers once per question and assessment.
// Without a usable answer from them the first answer stands.
func (c *DoHClient) secondOpinion(ctx context.Context, m *dnsMemo, q dnsQuestion, name string, first dnsAnswer) dnsAnswer {
	if m == nil {
		merged, _ := c.askOthers(ctx, q, name, first)
		return merged
	}
	for {
		m.mu.Lock()
		cur := m.calls[q]
		if cur == nil {
			m.mu.Unlock()
			merged, _ := c.askOthers(ctx, q, name, first)
			return merged
		}
		select {
		case <-cur.done:
		default:
			// Only after a cut first asker: somebody else is asking again.
			m.mu.Unlock()
			merged, _ := c.askOthers(ctx, q, name, first)
			return merged
		}
		if !c.wantsSecond(cur.val) {
			m.mu.Unlock()
			return cur.val
		}
		if running := cur.second; running != nil {
			m.mu.Unlock()
			select {
			case <-running.done:
			case <-ctx.Done():
				return first
			}
			if running.cut {
				continue
			}
			return running.val
		}
		call := &dnsCall{done: make(chan struct{})}
		cur.second = call
		m.mu.Unlock()

		merged, ok := c.askOthers(ctx, q, name, cur.val)
		call.val = merged
		m.mu.Lock()
		if !ok && ctx.Err() != nil {
			call.cut = true
			cur.second = nil
		} else {
			// Later askers of this question get the merged answer.
			m.calls[q] = &dnsCall{done: cur.done, val: merged}
		}
		m.mu.Unlock()
		close(call.done)
		return merged
	}
}

// askOthers merges first with what the other providers say. ok is false when
// none of them answered.
func (c *DoHClient) askOthers(ctx context.Context, q dnsQuestion, name string, first dnsAnswer) (merged dnsAnswer, ok bool) {
	first.seconded = true
	other, err := c.askProviders(ctx, name, q.qtype, c.unanswered(first))
	if err != nil {
		return first, false
	}
	merged = first
	if preferSecondOpinion(other.dr, first.dr, q.qtype) {
		merged.dr, merged.rcode = other.dr, other.rcode
	}
	merged.answered |= other.answered
	if first.trace != nil && other.trace != nil {
		e := *first.trace
		e.Providers = append(append([]report.DNSProviderTrace(nil), first.trace.Providers...), other.trace.Providers...)
		if merged.dr == other.dr {
			e.Chosen = other.trace.Chosen
		}
		merged.trace = &e
	}
	c.remember(ctx, q, merged)
	return merged, true
}

// preferSecondOpinion reports whether other replaces first. Between two answers
// that hold the queried type, the validated one wins.
func preferSecondOpinion(other, first *DoHResponse, qtype uint16) bool {
	if dohAnswerHasQType(other, qtype) && dohAnswerHasQType(first, qtype) && other.AD != first.AD {
		return other.AD
	}
	return preferDoHResponse(other, first, qtype)
}

// lookup answers q from the answers shared between assessments, or asks.
func (c *DoHClient) lookup(ctx context.Context, q dnsQuestion, name string) (dnsAnswer, error) {
	trace := dnsTraceFrom(ctx)
	// A traced report needs the trace entry too, so an entry without one (or without
	// the raw bodies it wants) is a miss.
	// An own name of the assessed domain may only come from the gate just before:
	// another assessment may have kept it for minutes.
	_, own := ownName(ctx, q.name)
	if a, gate, ok := c.cache.get(cacheKey{q.name, q.qtype}); ok && (gate || !own) && (trace == nil || trace.usable(a.trace)) {
		if trace != nil {
			e := *a.trace
			e.Cached = true
			trace.record(e)
		}
		return a, nil
	}
	all := make([]int, len(c.baseURLs))
	for i := range all {
		all[i] = i
	}
	a, err := c.askProviders(ctx, name, q.qtype, all)
	if err == nil {
		c.remember(ctx, q, a)
	}
	return a, err
}

const (
	// dnsCacheMaxEntries bounds the answers shared between assessments.
	dnsCacheMaxEntries = 4096
	// dnsCacheMaxTTL caps how long a shared answer is used.
	dnsCacheMaxTTL = 5 * time.Minute
	// dnsCacheGateTTL caps lookups made outside an assessment (the DNS gate), so
	// that only the assessment that follows reuses them.
	dnsCacheGateTTL = 15 * time.Second
	// dnsCacheMaxBody keeps unusually large answers out of the cache.
	dnsCacheMaxBody = 16 * 1024
)

type assessedDomainKey struct{}

// withAssessedDomain names the domain under assessment. Its own names are not
// shared, so a fixed record shows in the next scan.
func withAssessedDomain(ctx context.Context, domain string) context.Context {
	return context.WithValue(ctx, assessedDomainKey{}, strings.TrimSuffix(domain, "."))
}

// ownName returns the domain under assessment, "" outside one, and whether name is
// that domain or below it.
func ownName(ctx context.Context, name string) (domain string, own bool) {
	domain, _ = ctx.Value(assessedDomainKey{}).(string)
	return domain, domain != "" && (name == domain || strings.HasSuffix(name, "."+domain))
}

// remember shares a definitive answer for as long as its TTL allows.
func (c *DoHClient) remember(ctx context.Context, q dnsQuestion, a dnsAnswer) {
	if c.cache == nil || a.dr == nil || rcodeFailed(a.rcode) || a.dr.size > dnsCacheMaxBody {
		return
	}
	ttl := min(cacheTTL(a.dr, q.qtype), dnsCacheMaxTTL)
	domain, own := ownName(ctx, q.name)
	if own {
		return
	}
	gate := domain == ""
	if gate {
		ttl = min(ttl, dnsCacheGateTTL)
	}
	if ttl <= 0 {
		return
	}
	a.seconded = false
	c.cache.put(cacheKey{q.name, q.qtype}, a, ttl, gate)
}

// cacheTTL is the smallest TTL of the answer section. A negative answer also
// needs the SOA of the zone and lasts min(SOA TTL, SOA minimum) (RFC 2308 §5).
func cacheTTL(dr *DoHResponse, qtype uint16) time.Duration {
	seconds := -1
	lower := func(v int) {
		if seconds < 0 || v < seconds {
			seconds = max(v, 0)
		}
	}
	if dr.Status == rcodeNXDomain || !dohAnswerHasQType(dr, qtype) {
		for _, rr := range dr.Authority {
			fields := strings.Fields(rr.Data)
			if rr.Type != 6 || len(fields) != 7 {
				continue
			}
			if minimum, err := strconv.Atoi(fields[6]); err == nil {
				lower(min(rr.TTL, minimum))
			}
		}
		if seconds < 0 {
			return 0
		}
	}
	for _, rr := range dr.Answer {
		lower(rr.TTL)
	}
	if seconds < 0 {
		return 0
	}
	return time.Duration(min(seconds, int(dnsCacheMaxTTL/time.Second))) * time.Second
}

type cacheKey struct {
	name  string
	qtype uint16
}

type cacheEntry struct {
	answer  dnsAnswer
	expires time.Time
	// gate: written outside an assessment.
	gate bool
}

// dnsCache holds the answers shared between assessments. A nil cache holds nothing.
type dnsCache struct {
	mu      sync.Mutex
	entries map[cacheKey]cacheEntry
	// now overrides time.Now (tests).
	now func() time.Time
}

func newDNSCache() *dnsCache { return &dnsCache{entries: map[cacheKey]cacheEntry{}} }

func (d *dnsCache) time() time.Time {
	if d.now != nil {
		return d.now()
	}
	return time.Now()
}

func (d *dnsCache) get(k cacheKey) (a dnsAnswer, gate, ok bool) {
	if d == nil {
		return dnsAnswer{}, false, false
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	e, ok := d.entries[k]
	if !ok {
		return dnsAnswer{}, false, false
	}
	if !d.time().Before(e.expires) {
		delete(d.entries, k)
		return dnsAnswer{}, false, false
	}
	return e.answer, e.gate, true
}

func (d *dnsCache) put(k cacheKey, a dnsAnswer, ttl time.Duration, gate bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	now := d.time()
	if _, ok := d.entries[k]; !ok && len(d.entries) >= dnsCacheMaxEntries {
		for old, e := range d.entries {
			if !now.Before(e.expires) {
				delete(d.entries, old)
			}
		}
		if len(d.entries) >= dnsCacheMaxEntries {
			for old := range d.entries {
				if len(d.entries) <= dnsCacheMaxEntries*3/4 {
					break
				}
				delete(d.entries, old)
			}
		}
	}
	d.entries[k] = cacheEntry{answer: a, expires: now.Add(ttl), gate: gate}
}
