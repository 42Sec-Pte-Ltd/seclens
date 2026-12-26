package assessor

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"strings"
	"sync"
	"time"

	"seclens/internal/report"
)

const (
	// dohSidelineAfter queries lost or failed in a row move a provider to the end
	// of the order for dohSidelineFor.
	dohSidelineAfter = 3
	dohSidelineFor   = 30 * time.Second
)

// providerHealth remembers which providers did not answer lately.
type providerHealth struct {
	mu    sync.Mutex
	state map[string]*providerState
}

type providerState struct {
	failures int
	until    time.Time
}

// order returns idx with the sidelined providers moved to the end.
func (h *providerHealth) order(urls []string, idx []int) []int {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := make([]int, 0, len(idx))
	var last []int
	now := time.Now()
	for _, i := range idx {
		if s := h.state[urls[i]]; s != nil && now.Before(s.until) {
			last = append(last, i)
			continue
		}
		out = append(out, i)
	}
	return append(out, last...)
}

func (h *providerHealth) succeeded(url string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	delete(h.state, url)
}

func (h *providerHealth) failed(url string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.state == nil {
		h.state = map[string]*providerState{}
	}
	s := h.state[url]
	if s == nil {
		s = &providerState{}
		h.state[url] = s
	}
	s.failures++
	if s.failures >= dohSidelineAfter {
		s.until = time.Now().Add(dohSidelineFor)
	}
}

type dohOutcome struct {
	idx int
	dr  *DoHResponse
	raw []byte
	err error
}

// dohAsk is the state of one provider within one query.
type dohAsk struct {
	out      dohOutcome
	started  time.Time
	rtt      time.Duration
	seq      int // order of the first start, from 1; 0 = never asked
	attempts int
	failed   bool // a transport failure that was not caused by a cancel
}

// askProviders asks the providers idx one after the other, as far as needed.
// The first definitive answer (NOERROR or NXDOMAIN) ends the query. The next
// provider is asked when an attempt fails, when the answer is a failure RCODE,
// or when no answer came within dohHedgeDelay; a slow one keeps running. A
// provider with a transport failure is retried once all others were asked. A
// failure RCODE is an answer and is not retried. dohQueryBudget bounds the whole
// query. When the context carries a dnsTraceCollector (see withDNSTrace), the
// outcomes of the providers asked are recorded, with the raw JSON bodies.
func (c *DoHClient) askProviders(ctx context.Context, name string, qtype uint16, idx []int) (dnsAnswer, error) {
	if name == "" {
		return dnsAnswer{}, errors.New("empty name")
	}
	if len(idx) == 0 {
		return dnsAnswer{}, errors.New("no provider to ask")
	}
	if logDNSQueries {
		log.Printf("[dns] query name=%q type=%d", name, qtype)
	}

	budget := c.queryBudget
	if budget <= 0 {
		budget = dohQueryBudget
	}
	hedgeDelay := c.hedgeDelay
	if hedgeDelay <= 0 {
		hedgeDelay = dohHedgeDelay
	}
	trace := dnsTraceFrom(ctx)
	parent := ctx
	ctx, cancel := context.WithTimeout(ctx, budget)
	defer cancel()

	order := c.health.order(c.baseURLs, idx)
	asks := make([]dohAsk, len(c.baseURLs))
	ch := make(chan dohOutcome, len(c.baseURLs))
	inFlight, next, seq := 0, 0, 0
	var retry []int

	launch := func(i int, pause time.Duration) {
		asks[i].attempts++
		inFlight++
		base := c.baseURLs[i]
		go func() {
			if pause > 0 {
				select {
				case <-time.After(pause):
				case <-ctx.Done():
					ch <- dohOutcome{idx: i, err: ctx.Err()}
					return
				}
			}
			dr, raw, err := c.doOneQueryAttempt(ctx, base, name, qtype)
			ch <- dohOutcome{idx: i, dr: dr, raw: raw, err: err}
		}()
	}
	hedge := time.NewTimer(hedgeDelay)
	defer hedge.Stop()
	startNext := func() {
		if next >= len(order) {
			return
		}
		i := order[next]
		next++
		seq++
		asks[i].seq = seq
		asks[i].started = time.Now()
		launch(i, 0)
		hedge.Reset(hedgeDelay)
	}

	winner := -1
	startNext()
	for inFlight > 0 {
		select {
		case o := <-ch:
			inFlight--
			a := &asks[o.idx]
			a.out = o
			a.rtt = time.Since(a.started)
			if winner >= 0 {
				continue // a cancelled peer
			}
			if o.err == nil && !rcodeFailed(o.dr.Status) {
				winner = o.idx
				cancel()
				continue
			}
			if o.err != nil {
				a.failed = !errors.Is(o.err, context.Canceled)
				retry = append(retry, o.idx)
			}
			startNext()
		case <-hedge.C:
			if winner >= 0 {
				continue
			}
			startNext()
		}
		if winner < 0 && next >= len(order) && ctx.Err() == nil {
			for _, i := range retry {
				if asks[i].attempts <= c.retryCount {
					launch(i, dohRetryPause)
				}
			}
			retry = retry[:0]
		}
	}

	best := winner
	answer := dnsAnswer{}
	for i := range asks {
		a := &asks[i]
		if a.seq == 0 {
			continue
		}
		if a.out.dr != nil {
			answer.answered |= 1 << i
			c.health.succeeded(c.baseURLs[i])
			if winner < 0 && (best < 0 || preferDoHResponse(a.out.dr, asks[best].out.dr, qtype)) {
				best = i
			}
			continue
		}
		// Lost: still silent when a provider asked later had already answered.
		lost := winner >= 0 && a.seq < asks[winner].seq
		// A caller that gave up says nothing about the provider.
		if (a.failed || lost) && parent.Err() == nil {
			c.health.failed(c.baseURLs[i])
		}
	}

	if trace != nil {
		e := report.DNSQueryTrace{Name: strings.TrimSuffix(name, "."), Type: qtype}
		for i := range asks {
			a := &asks[i]
			if a.seq == 0 {
				continue
			}
			p := report.DNSProviderTrace{
				Provider: providerNameForURL(c.baseURLs[i]),
				RTTMs:    a.rtt.Milliseconds(),
			}
			if a.out.err != nil {
				p.Error = a.out.err.Error()
			}
			if dr := a.out.dr; dr != nil {
				p.Status = dr.Status
				p.AD = dr.AD
				p.Answers = len(dr.Answer)
				p.Raw = json.RawMessage(a.out.raw)
				p.RawOmitted = !trace.wantsRaw()
			}
			e.Providers = append(e.Providers, p)
		}
		if best >= 0 {
			e.Chosen = providerNameForURL(c.baseURLs[best])
		}
		trace.record(e)
		answer.trace = &e
	}

	if best >= 0 {
		answer.dr = asks[best].out.dr
		answer.rcode = answer.dr.Status
		return answer, nil
	}
	var errs []error
	for i := range asks {
		if err := asks[i].out.err; err != nil {
			errs = append(errs, err)
		}
	}
	return dnsAnswer{}, errors.Join(errs...)
}
