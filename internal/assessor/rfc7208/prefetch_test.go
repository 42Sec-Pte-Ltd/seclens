package rfc7208

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"seclens/internal/assessor/testutil"
)

type countTXT struct {
	mu      sync.Mutex
	records map[string]string
	calls   map[string]int
}

func (c *countTXT) LookupTXT(_ context.Context, name string) ([]string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.calls[name]++
	if r, ok := c.records[name]; ok {
		return []string{r}, nil
	}
	return []string{"v=spf1 -all"}, nil
}

func includeList(prefix string, n int) string {
	var b strings.Builder
	b.WriteString("v=spf1")
	for i := range n {
		fmt.Fprintf(&b, " include:%s%d.example.net", prefix, i)
	}
	b.WriteString(" -all")
	return b.String()
}

// A wide record must not let the prefetch ask more than the evaluation budget.
func TestPrefetchStaysWithinTheLookupBudget(t *testing.T) {
	nested := map[string]string{"example.com": includeList("n", 5)}
	for i := range 5 {
		nested[fmt.Sprintf("n%d.example.net", i)] = includeList(fmt.Sprintf("m%d-", i), 10)
	}
	for name, records := range map[string]map[string]string{
		"flat":   {"example.com": includeList("t", 40)},
		"nested": nested,
	} {
		t.Run(name, func(t *testing.T) {
			dns := &countTXT{records: records, calls: map[string]int{}}
			res := Check(context.Background(), Request{Domain: "example.com"}, Deps{DNS: dns, Gate: testutil.SPFGate{}})
			if !res.PermError {
				t.Fatalf("res=%+v", res)
			}
			total := 0
			for _, n := range dns.calls {
				total += n
			}
			// The record, at most maxSPFDNSLookups followed and as many prefetched.
			if total > 1+2*maxSPFDNSLookups {
				t.Fatalf("%d lookups", total)
			}
			if name == "flat" && len(dns.calls) != 1+maxSPFDNSLookups {
				t.Fatalf("%d names, want the record and the first %d includes", len(dns.calls), maxSPFDNSLookups)
			}
		})
	}
}

// hangTXT never answers for one name until the lookup is cancelled.
type hangTXT struct {
	*countTXT
	name string
}

func (h hangTXT) LookupTXT(ctx context.Context, name string) ([]string, error) {
	if name == h.name {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	return h.countTXT.LookupTXT(ctx, name)
}

// The first include uses up the lookup cap, so the second is never evaluated. Its
// prefetch hangs and must not hold the result.
func TestUnusedPrefetchDoesNotHoldTheResult(t *testing.T) {
	dns := hangTXT{name: "slow.example.net", countTXT: &countTXT{calls: map[string]int{}, records: map[string]string{
		"example.com":      "v=spf1 include:wide.example.net include:slow.example.net -all",
		"wide.example.net": includeList("t", 40),
	}}}
	done := make(chan bool)
	go func() {
		res := Check(context.Background(), Request{Domain: "example.com"}, Deps{DNS: dns, Gate: testutil.SPFGate{}})
		done <- res.PermError
	}()
	select {
	case permError := <-done:
		if !permError {
			t.Fatal("want PermError")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("result held by an unused prefetch")
	}
}
