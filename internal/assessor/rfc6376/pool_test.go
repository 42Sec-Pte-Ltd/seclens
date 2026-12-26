package rfc6376

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	"seclens/internal/assessor/testutil"
)

// countDNS answers from records and counts the names asked. Selector lookups
// take a moment, so the canary answers first.
type countDNS struct {
	mu      sync.Mutex
	records map[string]string
	asked   []string
	all     string // answer of every name below _domainkey (wildcard)
}

func (c *countDNS) LookupTXTMeta(_ context.Context, name string) ([]string, int, error) {
	c.mu.Lock()
	c.asked = append(c.asked, name)
	c.mu.Unlock()
	if !strings.HasPrefix(name, canarySelector) {
		time.Sleep(20 * time.Millisecond)
	}
	if r, ok := c.records[name]; ok {
		return []string{r}, 0, nil
	}
	if c.all != "" && strings.Contains(name, "._domainkey.") {
		return []string{c.all}, 0, nil
	}
	return nil, 3, nil
}

func (c *countDNS) LookupTXT(ctx context.Context, name string) ([]string, error) {
	txts, _, err := c.LookupTXTMeta(ctx, name)
	return txts, err
}

func (c *countDNS) bareAsked() bool {
	for _, n := range c.asked {
		if strings.HasPrefix(n, "_domainkey.") {
			return true
		}
	}
	return false
}

func TestWildcardStopsSelectorLookups(t *testing.T) {
	dns := &countDNS{all: matrixProdKey}
	res := Check(context.Background(), Request{Domain: "example.com"}, Deps{DNS: dns, Gate: testutil.AllowGate{}})
	if !res.WildcardDetected || res.DomainKeySubtree != SubtreeUnknown || len(res.SelectorsFound) != 0 {
		t.Fatalf("res=%+v", res)
	}
	if n := len(dns.asked); n > maxConcurrentSelectorLookups || dns.bareAsked() {
		t.Fatalf("%d lookups, bare=%v", n, dns.bareAsked())
	}
}

func TestBareNameOnlyWithoutKeysAndProbeOrder(t *testing.T) {
	dns := &countDNS{records: map[string]string{
		dkimTXTName("selector1", "example.com"): matrixProdKey,
		dkimTXTName("default", "example.com"):   matrixProdKey,
	}}
	res := Check(context.Background(), Request{Domain: "example.com"}, Deps{DNS: dns, Gate: testutil.AllowGate{}})
	if strings.Join(res.SelectorsFound, ",") != "default,selector1" || res.Keys[0].Selector != "default" {
		t.Fatalf("found=%v", res.SelectorsFound)
	}
	if res.DomainKeySubtree != SubtreePresent || dns.bareAsked() {
		t.Fatalf("subtree=%s bare=%v", res.DomainKeySubtree, dns.bareAsked())
	}
	none := &countDNS{}
	res = Check(context.Background(), Request{Domain: "example.com"}, Deps{DNS: none, Gate: testutil.AllowGate{}})
	if res.DomainKeySubtree != SubtreeAbsent || !none.bareAsked() {
		t.Fatalf("subtree=%s bare=%v", res.DomainKeySubtree, none.bareAsked())
	}
}
