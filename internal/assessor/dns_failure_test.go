package assessor

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

// Answer shapes as the public JSON DoH services send them. Google puts one string
// in Comment, Cloudflare an array. Names and addresses are documentation values.
const (
	googleStyleTXT     = `{"Status":0,"TC":false,"RD":true,"RA":true,"AD":false,"CD":false,"Question":[{"name":"example.com.","type":16}],"Answer":[{"name":"example.com.","type":16,"TTL":300,"data":"v=spf1 -all"}],"Comment":"Response from 192.0.2.53."}`
	cloudflareStyleTXT = `{"Status":0,"TC":false,"RD":true,"RA":true,"AD":false,"CD":false,"Question":[{"name":"example.com","type":16}],"Answer":[{"name":"example.com","type":16,"TTL":300,"data":"\"v=spf1 -all\""}]}`
	cloudflareServfail = `{"Status":2,"TC":false,"RD":true,"RA":true,"AD":false,"CD":false,"Question":[{"name":"example.com","type":48}],"Comment":["EDE(9): DNSKEY Missing","EDE(22): No Reachable Authority"]}`
	googleServfail     = `{"Status":2,"TC":false,"RD":true,"RA":true,"AD":false,"CD":false,"Question":[{"name":"example.com.","type":48}],"Comment":"DNSSEC validation failure. Check the zone's keys."}`
)

func countingDoH(t *testing.T, hits *atomic.Int32, body string) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "application/dns-json")
		_, _ = io.WriteString(w, body)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func hangingDoH(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-r.Context().Done()
	}))
	t.Cleanup(srv.Close)
	return srv
}

func delayedDoH(t *testing.T, delay time.Duration, body string) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-time.After(delay):
		case <-r.Context().Done():
			return
		}
		w.Header().Set("Content-Type", "application/dns-json")
		_, _ = io.WriteString(w, body)
	}))
	t.Cleanup(srv.Close)
	return srv
}

// The Comment member differs by provider. Neither form may cost the answer or a retry.
func TestDoHCommentShapes(t *testing.T) {
	for name, body := range map[string]string{
		"string (Google)":        googleStyleTXT,
		"absent (Cloudflare)":    cloudflareStyleTXT,
		"array":                  `{"Status":0,"Answer":[{"name":"example.com","type":16,"TTL":300,"data":"\"v=spf1 -all\""}],"Comment":["one","two"]}`,
		"null":                   `{"Status":0,"Answer":[{"name":"example.com","type":16,"TTL":300,"data":"\"v=spf1 -all\""}],"Comment":null}`,
		"unexpected JSON object": `{"Status":0,"Answer":[{"name":"example.com","type":16,"TTL":300,"data":"\"v=spf1 -all\""}],"Comment":{"note":"x"}}`,
	} {
		t.Run(name, func(t *testing.T) {
			var hits atomic.Int32
			srv := countingDoH(t, &hits, body)
			c := NewDoHClient("cloudflare") // production retry count
			c.baseURLs = []string{srv.URL}

			txts, err := c.LookupTXT(context.Background(), "example.com")
			if err != nil {
				t.Fatalf("LookupTXT: %v", err)
			}
			if len(txts) != 1 || txts[0] != "v=spf1 -all" {
				t.Fatalf("txts=%v", txts)
			}
			if hits.Load() != 1 {
				t.Fatalf("a usable answer was retried: %d requests", hits.Load())
			}
		})
	}
}

// One provider fails, the other answers with a string Comment: the pool must return the record.
func TestDoHPoolKeepsAnswerWithStringComment(t *testing.T) {
	var hitsA, hitsB atomic.Int32
	a := countingDoH(t, &hitsA, `{"Status":2}`)
	b := countingDoH(t, &hitsB, googleStyleTXT)
	c := NewDoHClient("cloudflare")
	c.baseURLs = []string{a.URL, b.URL}

	txts, err := c.LookupTXT(context.Background(), "example.com")
	if err != nil || len(txts) != 1 {
		t.Fatalf("txts=%v err=%v", txts, err)
	}
	if hitsB.Load() != 1 {
		t.Fatalf("second provider asked %d times, want 1", hitsB.Load())
	}
}

// The resolver's own words on a failure reach the caller in both Comment forms.
func TestLookupRRWithMetaCarriesFailureDetail(t *testing.T) {
	for name, tc := range map[string]struct{ body, want string }{
		"array":  {cloudflareServfail, "EDE(9): DNSKEY Missing; EDE(22): No Reachable Authority"},
		"string": {googleServfail, "DNSSEC validation failure. Check the zone's keys."},
	} {
		t.Run(name, func(t *testing.T) {
			var hits atomic.Int32
			c := newTestPoolClient(countingDoH(t, &hits, tc.body).URL)
			qr, err := c.LookupRRWithMeta(context.Background(), "example.com", 48)
			if err != nil {
				t.Fatal(err)
			}
			if !qr.Failed() || qr.Status != 2 || qr.Detail != tc.want {
				t.Fatalf("qr=%+v", qr)
			}
		})
	}
}

// RFC 7208 §4.4: SERVFAIL and every RCODE other than 0 and 3 is an error, not an empty answer.
func TestLookupsReturnErrorOnFailureRCODE(t *testing.T) {
	for _, rcode := range []string{"2", "5"} {
		t.Run("rcode "+rcode, func(t *testing.T) {
			var hits atomic.Int32
			c := newTestPoolClient(countingDoH(t, &hits, `{"Status":`+rcode+`}`).URL)
			ctx := context.Background()

			_, err := c.LookupTXT(ctx, "example.com")
			var rc *RCodeError
			if !errors.As(err, &rc) || rc.QType != 16 || rc.Name != "example.com" {
				t.Fatalf("LookupTXT err=%v", err)
			}
			if _, code, err := c.LookupTXTMeta(ctx, "example.com"); err == nil || code == 0 || code == 3 {
				t.Fatalf("LookupTXTMeta code=%d err=%v", code, err)
			}
			if _, err := c.LookupRR(ctx, "example.com", 1); !errors.As(err, &rc) {
				t.Fatalf("LookupRR err=%v", err)
			}
			if _, err := c.LookupNS(ctx, "example.com"); !errors.As(err, &rc) {
				t.Fatalf("LookupNS err=%v", err)
			}
			if ips, err := c.resolveHostIPs(ctx, "mx.example.com"); err == nil || len(ips) != 0 {
				t.Fatalf("resolveHostIPs ips=%v err=%v", ips, err)
			}
			qr, err := c.LookupRRWithMeta(ctx, "example.com", 43)
			if err != nil || !qr.Failed() {
				t.Fatalf("LookupRRWithMeta qr=%+v err=%v", qr, err)
			}
		})
	}
}

// NXDOMAIN and NODATA are answers. They stay empty results without an error.
func TestLookupsTreatNegativeAnswersAsEmpty(t *testing.T) {
	for name, body := range map[string]string{"nxdomain": `{"Status":3}`, "nodata": `{"Status":0}`} {
		t.Run(name, func(t *testing.T) {
			var hits atomic.Int32
			c := newTestPoolClient(countingDoH(t, &hits, body).URL)
			ctx := context.Background()
			if txts, err := c.LookupTXT(ctx, "example.com"); err != nil || len(txts) != 0 {
				t.Fatalf("LookupTXT txts=%v err=%v", txts, err)
			}
			if rrs, err := c.LookupRR(ctx, "example.com", 1); err != nil || len(rrs) != 0 {
				t.Fatalf("LookupRR rrs=%v err=%v", rrs, err)
			}
			if ns, err := c.LookupNS(ctx, "example.com"); err != nil || len(ns) != 0 {
				t.Fatalf("LookupNS ns=%v err=%v", ns, err)
			}
			if ips, err := c.resolveHostIPs(ctx, "mx.example.com"); err != nil || len(ips) != 0 {
				t.Fatalf("resolveHostIPs ips=%v err=%v", ips, err)
			}
		})
	}
}

// One address family answering is enough. The failed one does not void the result.
func TestResolveHostIPsKeepsAddressWhenOneFamilyFails(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/dns-json")
		if r.URL.Query().Get("type") == "1" {
			_, _ = io.WriteString(w, `{"Status":0,"Answer":[{"name":"mx.example.com","type":1,"TTL":60,"data":"192.0.2.25"}]}`)
			return
		}
		_, _ = io.WriteString(w, `{"Status":2}`)
	}))
	defer srv.Close()
	c := newTestPoolClient(srv.URL)
	ips, err := c.resolveHostIPs(context.Background(), "mx.example.com")
	if err != nil || len(ips) != 1 {
		t.Fatalf("ips=%v err=%v", ips, err)
	}
}

// A negative answer is an answer: it ends the query and no peer is asked.
func TestDoQueryNegativeAnswerEndsTheQuery(t *testing.T) {
	for name, body := range map[string]string{"nxdomain": `{"Status":3}`, "nodata": `{"Status":0}`} {
		t.Run(name, func(t *testing.T) {
			var first, second atomic.Int32
			c := NewDoHClient("cloudflare") // production timeout and retry count
			c.baseURLs = []string{countingDoH(t, &first, body).URL, countingDoH(t, &second, txtAnswerBody).URL}

			txts, err := c.LookupTXT(context.Background(), "example.com")
			if err != nil || len(txts) != 0 {
				t.Fatalf("txts=%v err=%v", txts, err)
			}
			if first.Load() != 1 || second.Load() != 0 {
				t.Fatalf("requests first=%d second=%d, want 1 and 0", first.Load(), second.Load())
			}
		})
	}
}

// A failure is not an answer: after SERVFAIL the peer is asked at once, and the
// query waits for it even when it is slower than the hedge delay.
func TestDoQueryServfailWaitsForSlowPeer(t *testing.T) {
	var hits atomic.Int32
	c := newTestPoolClient(
		countingDoH(t, &hits, `{"Status":2}`).URL,
		delayedDoH(t, 200*time.Millisecond, txtAnswerBody).URL,
	)
	c.hedgeDelay = 50 * time.Millisecond
	txts, err := c.LookupTXT(context.Background(), "example.com")
	if err != nil || len(txts) != 1 {
		t.Fatalf("txts=%v err=%v", txts, err)
	}
}

// The budget bounds one logical query across retries, also with a single provider.
func TestDoQueryBudgetBoundsRetries(t *testing.T) {
	c := NewDoHClient("cloudflare") // 6 s HTTP timeout, two retries
	c.baseURLs = []string{hangingDoH(t).URL}
	c.queryBudget = 300 * time.Millisecond

	start := time.Now()
	_, err := c.LookupTXT(context.Background(), "example.com")
	elapsed := time.Since(start)
	if err == nil {
		t.Fatal("a query that never got an answer must be an error")
	}
	if elapsed > 2*time.Second {
		t.Fatalf("query ran %s past a %s budget", elapsed, c.queryBudget)
	}
}
