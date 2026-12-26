package assessor

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// One assessment asks each question once, and only one provider gets it. Every
// answer here carries AD or a record, so no check wants a second opinion.
func TestAssessAsksEachQuestionOnce(t *testing.T) {
	const domain = "example.org"
	var mu sync.Mutex
	asked := map[string]int{}
	provider := func(label string) *httptest.Server {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			name, qtype := r.URL.Query().Get("name"), r.URL.Query().Get("type")
			mu.Lock()
			asked[label+" "+name+" "+qtype]++
			mu.Unlock()
			switch {
			case name == domain && qtype == "15":
				writeDoH(w, 0, true, []map[string]any{rrJSON(name, 15, "10 mx1.example.net."), rrJSON(name, 15, "20 mx2.example.net.")})
			case strings.HasPrefix(name, "mx") && qtype == "1":
				writeDoH(w, 0, true, []map[string]any{rrJSON(name, 1, "93.184.216.34")})
			case name == domain && qtype == "16":
				writeDoH(w, 0, true, []map[string]any{rrJSON(name, 16, `"v=spf1 -all"`)})
			case qtype == "43":
				writeDoH(w, 0, true, []map[string]any{rrJSON(name, 43, "2371 13 2 "+strings.Repeat("AB", 32))})
			case qtype == "48":
				writeDoH(w, 0, false, []map[string]any{rrJSON(name, 48, "257 3 13 mdsswUyr3DPW132mOi8V9xESWE8jTo0dxCjjnopKl+GqJxpVXckHAeF+KkxLbxILfDLUT0rAK9iUzy1L53eKGQ==")})
			default:
				writeDoH(w, 3, true, nil)
			}
		}))
		t.Cleanup(srv.Close)
		return srv
	}
	first, second := provider("first"), provider("second")
	installTestDoH(t, first)
	DefaultClient.(*DoHClient).baseURLs = []string{first.URL, second.URL}

	r, err := Assess(context.Background(), domain, AssessmentOpts{Timeout: 20 * time.Second, NoMTASTSFetch: true})
	if err != nil {
		t.Fatal(err)
	}
	if r.SPF == nil || !r.SPF.Present || r.DNSSEC == nil || !r.DNSSEC.ResolverAD {
		t.Fatalf("SPF and the AD bit come from the same TXT answer: spf=%+v dnssec=%+v", r.SPF, r.DNSSEC)
	}
	mu.Lock()
	defer mu.Unlock()
	if asked["first _25._tcp.mx1.example.net 52"] != 1 {
		t.Fatal("no TLSA query was seen")
	}
	for q, n := range asked {
		if n > 1 {
			t.Errorf("%s: asked %d times", q, n)
		}
		if strings.HasPrefix(q, "second ") {
			t.Errorf("%s: the first provider had answered", q)
		}
		if strings.HasSuffix(q, " 28") {
			t.Errorf("%s: AAAA is not needed with a public A", q)
		}
		if strings.HasSuffix(q, " 5") {
			t.Errorf("%s: the empty TLSA answer already said that there is no alias", q)
		}
	}
}

func TestDNSMemoKeepsNoFailure(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if hits.Add(1) == 1 {
			writeDoH(w, rcodeServFail, false, nil)
			return
		}
		writeDoH(w, 0, false, []map[string]any{rrJSON("example.org", 16, `"v=spf1 -all"`)})
	}))
	defer srv.Close()
	c := newTestPoolClient(srv.URL)
	ctx := withDNSMemo(context.Background())
	if _, err := c.LookupTXT(ctx, "example.org"); err == nil {
		t.Fatal("SERVFAIL must be an error")
	}
	for range 2 {
		if txts, err := c.LookupTXT(ctx, "Example.org."); err != nil || len(txts) != 1 {
			t.Fatalf("after SERVFAIL: txts=%v err=%v", txts, err)
		}
	}
	if n := hits.Load(); n != 2 {
		t.Errorf("%d queries, want 2", n)
	}
	// Another assessment asks again.
	if _, err := c.LookupTXT(withDNSMemo(context.Background()), "example.org"); err != nil || hits.Load() != 3 {
		t.Errorf("hits=%d err=%v, want a new query", hits.Load(), err)
	}
}

// A check with a shorter deadline must not fail another check that asks the same.
func TestDNSMemoSurvivesCutOffAsker(t *testing.T) {
	var hits atomic.Int32
	arrived := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if hits.Add(1) == 1 {
			close(arrived)
			<-r.Context().Done()
			return
		}
		writeDoH(w, 0, false, []map[string]any{rrJSON("example.org", 16, `"v=spf1 -all"`)})
	}))
	defer srv.Close()
	c := newTestPoolClient(srv.URL)
	ctx := withDNSMemo(context.Background())
	short, cancel := context.WithCancel(ctx)
	defer cancel()
	go func() { _, _ = c.LookupTXT(short, "example.org") }()
	<-arrived
	time.AfterFunc(50*time.Millisecond, cancel)
	if txts, err := c.LookupTXT(ctx, "example.org"); err != nil || len(txts) != 1 {
		t.Fatalf("txts=%v err=%v", txts, err)
	}
}

// The alias of a TLSA owner counts for the AD rule, so an answer that carries one
// is still followed by the CNAME query.
func TestTLSAAliasInAnswerIsFollowed(t *testing.T) {
	const owner, target = "_25._tcp.mx.example.net", "_dane.provider.example"
	for name, tc := range map[string]struct {
		aliasAD bool
		secure  int
	}{"validated alias": {true, 1}, "unvalidated alias": {false, 0}} {
		t.Run(name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				qname, qtype := r.URL.Query().Get("name"), r.URL.Query().Get("type")
				switch qname + " " + qtype {
				case owner + " 52":
					writeDoH(w, 0, true, []map[string]any{rrJSON(owner, 5, target+".")})
				case owner + " 5":
					writeDoH(w, 0, tc.aliasAD, []map[string]any{rrJSON(owner, 5, target+".")})
				case target + " 52":
					writeDoH(w, 0, true, []map[string]any{rrJSON(target, 52, scoreTLSA)})
				default:
					t.Errorf("unexpected query %s %s", qname, qtype)
					writeDoH(w, 3, false, nil)
				}
			}))
			defer srv.Close()
			installTestDoH(t, srv)
			res := CheckDANE(context.Background(), "example.org", []string{"mx.example.net"})
			if len(res.AdvertisedFor) != 1 || len(res.SecureFor) != tc.secure {
				t.Fatalf("AdvertisedFor=%v SecureFor=%v, want %d secure", res.AdvertisedFor, res.SecureFor, tc.secure)
			}
		})
	}
}
