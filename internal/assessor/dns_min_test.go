package assessor

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"seclens/internal/report"
)

type dohReply struct {
	status  int
	ad      bool
	answers []map[string]any
}

// askLog records "name type" of every request a fake provider got.
type askLog struct {
	mu    sync.Mutex
	asked map[string]int
}

func (l *askLog) count(q string) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.asked[q]
}

func fakeProvider(t *testing.T, reply func(name, qtype string) dohReply) (*httptest.Server, *askLog) {
	t.Helper()
	log := &askLog{asked: map[string]int{}}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		name, qtype := r.URL.Query().Get("name"), r.URL.Query().Get("type")
		log.mu.Lock()
		log.asked[name+" "+qtype]++
		log.mu.Unlock()
		a := reply(name, qtype)
		writeDoH(w, a.status, a.ad, a.answers)
	}))
	t.Cleanup(srv.Close)
	return srv, log
}

func answer(name string, typ int, data string) []map[string]any {
	return []map[string]any{rrJSON(name, typ, data)}
}

func twoProviders(t *testing.T, first, second *httptest.Server) *DoHClient {
	t.Helper()
	installTestDoH(t, first)
	c := DefaultClient.(*DoHClient)
	c.baseURLs = []string{first.URL, second.URL}
	return c
}

// One definitive answer costs one request, whatever it says.
func TestOneRequestPerDefinitiveAnswer(t *testing.T) {
	for name, body := range map[string]string{
		"positive":   txtAnswerBody,
		"nodata":     `{"Status":0}`,
		"nxdomain":   `{"Status":3}`,
		"cname only": `{"Status":0,"Answer":[{"name":"example.com","type":5,"TTL":60,"data":"alias.example.net."}]}`,
	} {
		t.Run(name, func(t *testing.T) {
			var first, second atomic.Int32
			c := newTestPoolClient(countingDoH(t, &first, body).URL, countingDoH(t, &second, body).URL)
			if _, err := c.LookupTXT(context.Background(), "example.com"); err != nil {
				t.Fatal(err)
			}
			if first.Load() != 1 || second.Load() != 0 {
				t.Fatalf("requests first=%d second=%d", first.Load(), second.Load())
			}
		})
	}
}

func TestSecondProviderOnNeed(t *testing.T) {
	var hits atomic.Int32
	for name, first := range map[string]func(t *testing.T) string{
		"servfail": func(t *testing.T) string { return countingDoH(t, &hits, `{"Status":2}`).URL },
		"http 500": func(t *testing.T) string {
			srv := newFakeDoH(t, "oops", http.StatusInternalServerError)
			t.Cleanup(srv.Close)
			return srv.URL
		},
		"hang": func(t *testing.T) string { return hangingDoH(t).URL },
	} {
		t.Run(name, func(t *testing.T) {
			var second atomic.Int32
			c := newTestPoolClient(first(t), countingDoH(t, &second, txtAnswerBody).URL)
			c.retryCount = 2
			c.hedgeDelay = 30 * time.Millisecond
			txts, err := c.LookupTXT(context.Background(), "example.com")
			if err != nil || len(txts) != 1 || second.Load() != 1 {
				t.Fatalf("txts=%v err=%v second=%d", txts, err, second.Load())
			}
		})
	}
}

// A provider is retried only after the other one was asked.
func TestRetryComesAfterTheOtherProvider(t *testing.T) {
	var mu sync.Mutex
	var order []string
	provider := func(label string) string {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			mu.Lock()
			order = append(order, label)
			mu.Unlock()
			w.WriteHeader(http.StatusBadGateway)
		}))
		t.Cleanup(srv.Close)
		return srv.URL
	}
	c := newTestPoolClient(provider("a"), provider("b"))
	c.retryCount = 1
	if _, err := c.LookupTXT(context.Background(), "example.com"); err == nil {
		t.Fatal("want an error")
	}
	mu.Lock()
	defer mu.Unlock()
	if len(order) != 4 || order[0] != "a" || order[1] != "b" {
		t.Fatalf("order=%v", order)
	}
}

func TestProviderSidelinedAfterFailures(t *testing.T) {
	for name, hang := range map[string]bool{"hang": true, "http 500": false} {
		t.Run(name, func(t *testing.T) {
			var first, second atomic.Int32
			bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				first.Add(1)
				if hang {
					<-r.Context().Done()
					return
				}
				w.WriteHeader(http.StatusInternalServerError)
			}))
			t.Cleanup(bad.Close)
			c := newTestPoolClient(bad.URL, countingDoH(t, &second, txtAnswerBody).URL)
			c.hedgeDelay = 30 * time.Millisecond
			for i := range dohSidelineAfter + 2 {
				if _, err := c.LookupTXT(context.Background(), fmt.Sprintf("n%d.example.com", i)); err != nil {
					t.Fatal(err)
				}
			}
			if n := first.Load(); n != dohSidelineAfter {
				t.Fatalf("failing provider asked %d times, want %d", n, dohSidelineAfter)
			}
			c.health.succeeded(bad.URL)
			if got := c.health.order(c.baseURLs, []int{0, 1}); got[0] != 0 {
				t.Fatalf("order after a success=%v", got)
			}
		})
	}
}

// A mail domain: each question reaches one provider. The second one is asked only
// where an answer without AD would cost the result: DNSSEC and TLSA.
func TestAssessMailDomainAsksOneProvider(t *testing.T) {
	const domain, mx = "example.minone", "mx.example.minnet"
	const key = `"v=DKIM1; k=rsa; p=MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQC7"`
	reply := func(name, qtype string) dohReply {
		switch {
		case name == domain && qtype == "15":
			return dohReply{answers: answer(name, 15, "10 "+mx+".")}
		case name == domain && qtype == "2":
			return dohReply{answers: answer(name, 2, "ns1.example.minnet.")}
		case name == domain && qtype == "16":
			return dohReply{answers: answer(name, 16, `"v=spf1 -all"`)}
		case name == "_dmarc."+domain:
			return dohReply{answers: answer(name, 16, `"v=DMARC1; p=reject"`)}
		case name == "default._domainkey."+domain:
			return dohReply{answers: answer(name, 16, key)}
		case name == mx && qtype == "1":
			return dohReply{answers: answer(name, 1, "93.184.216.34")}
		case qtype == "43" && (name == domain || name == "minone"):
			return dohReply{answers: answer(name, 43, "2371 13 2 "+strings.Repeat("AB", 32))}
		case name == domain && qtype == "48":
			return dohReply{answers: answer(name, 48, "257 3 13 mdsswUyr3DPW132mOi8V9xESWE8jTo0dxCjjnopKl+GqJxpVXckHAeF+KkxLbxILfDLUT0rAK9iUzy1L53eKGQ==")}
		case name == "_25._tcp."+mx && qtype == "52":
			return dohReply{answers: answer(name, 52, scoreTLSA)}
		}
		return dohReply{status: 3}
	}
	first, a := fakeProvider(t, reply)
	second, b := fakeProvider(t, reply)
	twoProviders(t, first, second)

	r, err := Assess(context.Background(), domain, AssessmentOpts{Timeout: 20 * time.Second, NoMTASTSFetch: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Nameservers) != 1 || r.DKIM == nil || len(r.DKIM.SelectorsFound) != 1 {
		t.Fatalf("ns=%v dkim=%+v errors=%v", r.Nameservers, r.DKIM, r.Errors)
	}
	for q, n := range a.asked {
		if n != 1 {
			t.Errorf("first provider got %q %d times", q, n)
		}
		if strings.HasSuffix(q, " 28") {
			t.Errorf("AAAA asked although A is public: %q", q)
		}
	}
	var got []string
	for q := range b.asked {
		got = append(got, q)
	}
	slices.Sort(got)
	want := []string{"_25._tcp." + mx + " 52", domain + " 16"}
	if !slices.Equal(got, want) {
		t.Fatalf("second provider got %v, want %v", got, want)
	}
}

// "No MX" decides the profile, so the second provider may overrule it.
func TestAssessSecondOpinionOnMissingMX(t *testing.T) {
	for name, status := range map[string]int{"nodata": 0, "nxdomain": 3} {
		t.Run(name, func(t *testing.T) {
			const domain = "example.minmx"
			first, _ := fakeProvider(t, func(string, string) dohReply { return dohReply{status: status} })
			second, b := fakeProvider(t, func(name, qtype string) dohReply {
				if name == domain && qtype == "15" {
					return dohReply{answers: answer(name, 15, "10 mx.example.minnet.")}
				}
				return dohReply{}
			})
			twoProviders(t, first, second)
			r, err := Assess(context.Background(), domain, AssessmentOpts{Timeout: 20 * time.Second, NoMTASTSFetch: true})
			if err != nil {
				t.Fatal(err)
			}
			if r.Profile != ProfileMail || len(r.MXs) != 1 || b.count(domain+" 15") != 1 {
				t.Fatalf("profile=%s mxs=%v", r.Profile, r.MXs)
			}
		})
	}
}

// The assessed name without any TXT record: SPF and DMARC ask the peer, the
// parents of the DMARC walk do not.
func TestSecondOpinionOnMissingSPFAndDMARC(t *testing.T) {
	const domain = "sub.example.mintxt"
	first, _ := fakeProvider(t, func(string, string) dohReply { return dohReply{} })
	second, b := fakeProvider(t, func(name, _ string) dohReply {
		switch name {
		case domain:
			return dohReply{answers: answer(name, 16, `"v=spf1 -all"`)}
		case "_dmarc." + domain:
			return dohReply{answers: answer(name, 16, `"v=DMARC1; p=reject"`)}
		}
		return dohReply{}
	})
	twoProviders(t, first, second)
	ctx := withDNSMemo(context.Background())
	if spf := CheckSPF(ctx, domain); !spf.Present {
		t.Fatalf("spf=%+v", spf)
	}
	if dmarc := CheckDMARC(ctx, domain); !dmarc.Present || dmarc.Policy != "reject" {
		t.Fatalf("dmarc=%+v", dmarc)
	}
	if len(b.asked) != 2 {
		t.Fatalf("second provider got %v", b.asked)
	}
}

// Some signed zones (usp.br) get the AD bit from one provider only.
func TestSecondOpinionObservesDNSSEC(t *testing.T) {
	const domain = "usp.minbr"
	reply := func(ad bool) func(string, string) dohReply {
		return func(name, qtype string) dohReply {
			switch qtype {
			case "43":
				return dohReply{ad: ad, answers: answer(name, 43, "2371 13 2 "+strings.Repeat("AB", 32))}
			case "48":
				return dohReply{ad: ad, answers: answer(name, 48, "257 3 13 mdsswUyr3DPW132mOi8V9xESWE8jTo0dxCjjnopKl+GqJxpVXckHAeF+KkxLbxILfDLUT0rAK9iUzy1L53eKGQ==")}
			}
			return dohReply{ad: ad, answers: answer(name, 16, `"v=spf1 -all"`)}
		}
	}
	first, _ := fakeProvider(t, reply(false))
	second, b := fakeProvider(t, reply(true))
	twoProviders(t, first, second)
	res := CheckDNSSEC(withDNSMemo(context.Background()), domain)
	if !res.ResolverAD || res.ADCheck != report.ADCheckObserved {
		t.Fatalf("res=%+v", res)
	}
	if b.count(domain+" 16") != 1 || len(b.asked) != 1 {
		t.Fatalf("second provider got %v", b.asked)
	}
}

func TestSecondOpinionSecuresTLSA(t *testing.T) {
	const owner = "_25._tcp.mx.example.minnet"
	reply := func(ad bool) func(string, string) dohReply {
		return func(name, _ string) dohReply { return dohReply{ad: ad, answers: answer(name, 52, scoreTLSA)} }
	}
	first, _ := fakeProvider(t, reply(false))
	second, b := fakeProvider(t, reply(true))
	twoProviders(t, first, second)
	res := CheckDANE(withDNSMemo(context.Background()), "example.mintlsa", []string{"mx.example.minnet"})
	if len(res.SecureFor) != 1 || b.count(owner+" 52") != 1 {
		t.Fatalf("res=%+v asked=%v", res, b.asked)
	}
}

func cacheClient(t *testing.T, reply string, hits *atomic.Int32) (*DoHClient, *atomic.Int64) {
	t.Helper()
	c := NewDoHClient("cloudflare")
	c.baseURLs = []string{countingDoH(t, hits, reply).URL}
	var clock atomic.Int64
	start := time.Now()
	c.cache.now = func() time.Time { return start.Add(time.Duration(clock.Load())) }
	return c, &clock
}

func TestSharedAnswers(t *testing.T) {
	const positive = `{"Status":0,"Answer":[{"name":"n","type":16,"TTL":600,"data":"x"}]}`
	const negative = `{"Status":3,"Authority":[{"name":"com","type":6,"TTL":900,"data":"a.example. b.example. 1 1800 900 604800 60"}]}`
	during := withAssessedDomain(context.Background(), "me.example")
	for name, tc := range map[string]struct {
		body, name string
		ctx        context.Context
		lives      time.Duration // 0: not kept
	}{
		"positive capped":        {positive, "_spf.shared.example", during, dnsCacheMaxTTL},
		"gate lookup capped":     {positive, "me.example", context.Background(), dnsCacheGateTTL},
		"negative by SOA":        {negative, "_dmarc.com", during, time.Minute},
		"negative without SOA":   {`{"Status":3}`, "_dmarc.com", during, 0},
		"failure":                {`{"Status":2}`, "_dmarc.com", during, 0},
		"assessed name":          {positive, "me.example", during, 0},
		"below the assessed one": {positive, "_dmarc.me.example", during, 0},
	} {
		t.Run(name, func(t *testing.T) {
			var hits atomic.Int32
			c, clock := cacheClient(t, tc.body, &hits)
			ask := func() { _, _ = c.LookupTXT(tc.ctx, tc.name) }
			ask()
			if tc.lives > 0 {
				clock.Store(int64(tc.lives - time.Second))
				ask()
				if hits.Load() != 1 {
					t.Fatalf("asked %d times within %s", hits.Load(), tc.lives)
				}
				clock.Store(int64(tc.lives))
			}
			before := hits.Load()
			ask()
			if hits.Load() == before {
				t.Fatalf("answer still used (lives %s)", tc.lives)
			}
		})
	}
}

func TestSharedAnswersAreBounded(t *testing.T) {
	d := newDNSCache()
	for i := range dnsCacheMaxEntries + 1 {
		d.put(cacheKey{name: strconv.Itoa(i), qtype: 1}, dnsAnswer{}, time.Minute, false)
	}
	if n := len(d.entries); n != dnsCacheMaxEntries*3/4+1 {
		t.Fatalf("%d entries", n)
	}
}

func TestSharedAnswerKeepsItsTrace(t *testing.T) {
	var hits atomic.Int32
	c, _ := cacheClient(t, `{"Status":0,"Answer":[{"name":"n","type":16,"TTL":600,"data":"x"}]}`, &hits)
	lookup := func(traced bool) []report.DNSQueryTrace {
		ctx := context.Background()
		var trace *dnsTraceCollector
		if traced {
			ctx, trace = withDNSTrace(ctx)
		}
		if _, err := c.LookupTXT(ctx, "_spf.shared.example"); err != nil {
			t.Fatal(err)
		}
		return trace.snapshot()
	}
	lookup(false)
	// Kept without a trace: a traced report asks again.
	if got := lookup(true); hits.Load() != 2 || len(got) != 1 || got[0].Cached {
		t.Fatalf("hits=%d trace=%+v", hits.Load(), got)
	}
	got := lookup(true)
	if hits.Load() != 2 || len(got) != 1 || !got[0].Cached || len(got[0].Providers[0].Raw) == 0 {
		t.Fatalf("hits=%d trace=%+v", hits.Load(), got)
	}
}

// A fixed record shows in the next assessment of the same domain.
func TestNextAssessmentSeesFixedRecord(t *testing.T) {
	const domain = "example.minfix"
	var fixed atomic.Bool
	srv, _ := fakeProvider(t, func(name, qtype string) dohReply {
		if name == domain && qtype == "16" {
			record := `"v=spf1 +all"`
			if fixed.Load() {
				record = `"v=spf1 -all"`
			}
			return dohReply{ad: true, answers: answer(name, 16, record)}
		}
		return dohReply{}
	})
	installTestDoH(t, srv)
	for _, want := range []string{"+", "-"} {
		r, err := Assess(context.Background(), domain, AssessmentOpts{Timeout: 20 * time.Second, NoMTASTSFetch: true})
		if err != nil || r.SPF.AllQualifier != want {
			t.Fatalf("err=%v spf=%+v, want %sall", err, r.SPF, want)
		}
		fixed.Store(true)
	}
}

// TraceDNS alone records summaries, marked like a stripped trace; the raw bodies
// are kept only on request.
func TestTraceRawOnlyOnRequest(t *testing.T) {
	const domain = "example.minraw"
	srv, _ := fakeProvider(t, func(name, _ string) dohReply {
		return dohReply{ad: true, answers: answer(name, 16, `"v=spf1 -all"`)}
	})
	installTestDoH(t, srv)
	for _, raw := range []bool{false, true} {
		r, err := Assess(context.Background(), domain, AssessmentOpts{Timeout: 20 * time.Second, NoMTASTSFetch: true, TraceDNS: true, TraceDNSRaw: raw})
		if err != nil || len(r.DNSTrace) == 0 {
			t.Fatalf("err=%v trace=%v", err, r.DNSTrace)
		}
		for _, q := range r.DNSTrace {
			for _, p := range q.Providers {
				if (len(p.Raw) > 0) != raw || p.RawOmitted == raw {
					t.Fatalf("raw=%v %s: %+v", raw, q.Name, p)
				}
			}
		}
	}
}

// A shared entry without bodies does not serve a trace that wants them.
func TestSharedAnswerWithoutRawBody(t *testing.T) {
	var hits atomic.Int32
	c, _ := cacheClient(t, `{"Status":0,"Answer":[{"name":"n","type":16,"TTL":600,"data":"x"}]}`, &hits)
	for i, step := range []struct {
		summary  bool
		wantHits int32
	}{{true, 1}, {false, 2}, {true, 2}, {false, 2}} {
		ctx, trace := withDNSTrace(context.Background())
		trace.summaryOnly = step.summary
		if _, err := c.LookupTXT(ctx, "_spf.shared.example"); err != nil {
			t.Fatal(err)
		}
		p := trace.snapshot()[0].Providers[0]
		if hits.Load() != step.wantHits || (len(p.Raw) > 0) == step.summary || p.RawOmitted != step.summary {
			t.Fatalf("step %d: hits=%d %+v", i, hits.Load(), p)
		}
	}
}

// DS under a validating resolver, but one provider has no DNSKEY for the zone
// (cdc.gov): the other provider decides.
func TestSecondOpinionOnMissingDNSKEY(t *testing.T) {
	const ds = "2371 13 2 E9D6FAE1DAD409B0EE20831B6B70C03C773E41A8E9D6FAE1DAD409B0EE20831B"
	const dnskey = "257 3 13 mdsswUyr3DPW132mOi8V9xESWE8jTo0dxCjjnopKl+GqJxpVXckHAeF+KkxLbxILfDLUT0rAK9iUzy1L53eKGQ=="
	for name, tc := range map[string]struct {
		domain           string
		hasDS, secondKey bool
		observed         bool
	}{
		"second has the keys": {"cdc.minkeya", true, true, true},
		"neither has keys":    {"cdc.minkeyb", true, false, false},
		"no DS":               {"cdc.minkeyc", false, true, false},
	} {
		t.Run(name, func(t *testing.T) {
			reply := func(second bool) func(string, string) dohReply {
				return func(qname, qtype string) dohReply {
					switch {
					case qtype == "43" && (tc.hasDS || qname != tc.domain):
						return dohReply{ad: second, answers: answer(qname, 43, ds)}
					case qtype == "48" && second && tc.secondKey:
						return dohReply{ad: true, answers: answer(qname, 48, dnskey)}
					case qtype == "16":
						return dohReply{answers: answer(qname, 16, `"v=spf1 -all"`)}
					}
					return dohReply{ad: second && qtype != "48"}
				}
			}
			first, _ := fakeProvider(t, reply(false))
			// Without keys the second provider has no AD either: the result must
			// be the one of the first alone.
			peer := reply(true)
			if !tc.secondKey {
				peer = reply(false)
			}
			second, b := fakeProvider(t, peer)
			twoProviders(t, first, second)
			res := CheckDNSSEC(withDNSMemo(context.Background()), tc.domain)
			if res.DNSKEYPresent != tc.observed || res.ResolverAD != tc.observed {
				t.Fatalf("res=%+v", res)
			}
			if tc.observed && res.Status != "pass" {
				t.Fatalf("status=%s res=%+v", res.Status, res)
			}
			wantKeyAsks := 0
			if tc.hasDS {
				wantKeyAsks = 1
			}
			if n := b.count(tc.domain + " 48"); n != wantKeyAsks {
				t.Fatalf("second provider got %d DNSKEY questions, want %d", n, wantKeyAsks)
			}
		})
	}
}

// Without MX, the lookups every profile needs start while the second opinion on
// the MX answer is still out. No question is asked twice.
func TestNoMXStartsLookupsBesideSecondOpinion(t *testing.T) {
	const domain = "example.minwarm"
	early := []string{domain + " 2", domain + " 16", "_dmarc." + domain + " 16", "default._bimi." + domain + " 16"}
	// AD on the MX answer would end the question there, so MX comes without it.
	first, a := fakeProvider(t, func(_, qtype string) dohReply { return dohReply{ad: qtype != "15"} })
	var missed atomic.Bool
	second, _ := fakeProvider(t, func(name, qtype string) dohReply {
		if name == domain && qtype == "15" {
			deadline := time.Now().Add(2 * time.Second)
			for _, q := range early {
				for a.count(q) == 0 {
					if time.Now().After(deadline) {
						missed.Store(true)
						return dohReply{}
					}
					time.Sleep(5 * time.Millisecond)
				}
			}
		}
		return dohReply{ad: true}
	})
	twoProviders(t, first, second)
	if _, err := Assess(context.Background(), domain, AssessmentOpts{Timeout: 20 * time.Second}); err != nil {
		t.Fatal(err)
	}
	if missed.Load() {
		t.Fatal("lookups waited for the second MX answer")
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	for q, n := range a.asked {
		if n != 1 {
			t.Errorf("%q asked %d times", q, n)
		}
	}
}

// b.example is a shared name while a.example is assessed, and an own name in its
// own assessment: there the kept answer does not count.
func TestAssessmentIgnoresOthersAnswerForOwnName(t *testing.T) {
	const a, b = "a.minown", "b.minown"
	var changed atomic.Bool
	srv, _ := fakeProvider(t, func(name, qtype string) dohReply {
		switch {
		case name == a && qtype == "16":
			return dohReply{ad: true, answers: answer(name, 16, `"v=spf1 include:`+b+` -all"`)}
		case name == b && qtype == "16":
			record := `"v=spf1 +all"`
			if changed.Load() {
				record = `"v=spf1 -all"`
			}
			return dohReply{ad: true, answers: answer(name, 16, record)}
		}
		return dohReply{ad: true}
	})
	installTestDoH(t, srv)
	for _, step := range []struct{ domain, want string }{{a, "-"}, {b, "-"}} {
		r, err := Assess(context.Background(), step.domain, AssessmentOpts{Timeout: 20 * time.Second, NoMTASTSFetch: true})
		if err != nil || r.SPF.AllQualifier != step.want {
			t.Fatalf("%s: err=%v spf=%+v", step.domain, err, r.SPF)
		}
		changed.Store(true)
	}
}

// The gate's answer for an own name serves the assessment that follows.
func TestAssessmentUsesTheGatesAnswer(t *testing.T) {
	var hits atomic.Int32
	c, _ := cacheClient(t, `{"Status":0,"Answer":[{"name":"n","type":16,"TTL":600,"data":"x"}]}`, &hits)
	for _, ctx := range []context.Context{context.Background(), withAssessedDomain(context.Background(), "me.example")} {
		if _, err := c.LookupTXT(ctx, "me.example"); err != nil {
			t.Fatal(err)
		}
	}
	if hits.Load() != 1 {
		t.Fatalf("asked %d times", hits.Load())
	}
}

// A caller may trace every assessment, so the answer of the real gate must fit a
// traced report too.
func TestTracedAssessmentUsesTheGatesAnswer(t *testing.T) {
	var hits atomic.Int32
	c, _ := cacheClient(t, `{"Status":0,"Answer":[{"name":"n","type":2,"TTL":600,"data":"ns1.example.net."}]}`, &hits)
	defaultResolverMu.Lock()
	old := DefaultClient
	DefaultClient = c
	defaultResolverMu.Unlock()
	t.Cleanup(func() {
		defaultResolverMu.Lock()
		DefaultClient = old
		defaultResolverMu.Unlock()
	})
	if got := ResolvableStatus(context.Background(), "me.example"); got != Resolvable {
		t.Fatalf("gate=%v", got)
	}
	ctx, trace := withDNSTrace(withAssessedDomain(context.Background(), "me.example"))
	if ns, err := c.LookupNS(ctx, "me.example"); err != nil || len(ns) != 1 {
		t.Fatalf("ns=%v err=%v", ns, err)
	}
	if hits.Load() != 1 {
		t.Fatalf("asked %d times", hits.Load())
	}
	if e := trace.snapshot(); len(e) != 1 || !e[0].Cached || len(e[0].Providers) != 1 {
		t.Fatalf("trace=%+v", e)
	}
}

func TestNoProviderToAskIsAnError(t *testing.T) {
	if _, err := newTestPoolClient("http://127.0.0.1:0").askProviders(context.Background(), "example.com", 16, nil); err == nil {
		t.Fatal("want an error")
	}
}
