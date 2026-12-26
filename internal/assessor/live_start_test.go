package assessor

import (
	"context"
	"net"
	"sync/atomic"
	"testing"

	"seclens/internal/assessor/smtptls"
	"seclens/internal/report"
)

// The probes started early are the ones applyDANELive reads: nothing is chosen or
// dialed a second time.
func TestDANEProbesStartedEarlyAreNotRepeated(t *testing.T) {
	names := []string{"a.example.com", "b.example.com", "c.example.com", "d.example.com", "e.example.com"}
	dns := daneDNSStub{}
	for _, n := range names {
		dns[n] = "1.2.3.4"
	}
	var dials atomic.Int32
	sess := smtptls.NewSession(smtptls.Deps{
		DNS: dns, Gate: stdGate{}, IPGuard: mtastsIPGuard{},
		Dial: func(context.Context, string, string) (net.Conn, error) {
			dials.Add(1)
			client, server := net.Pipe()
			go servePlaintextSMTP(server)
			return client, nil
		},
	})
	r := &report.Report{Domain: "example.com", DANE: &report.DANEResult{AdvertisedFor: names}}
	probes := startDANEProbes(context.Background(), r.DANE, sess)
	applyDANELive(context.Background(), r, sess, probes)
	if n := dials.Load(); n != maxExtraDANEProbes {
		t.Fatalf("%d dials, want %d", n, maxExtraDANEProbes)
	}
	if len(r.DANE.Hosts) != len(names) {
		t.Fatalf("hosts=%+v", r.DANE.Hosts)
	}
	for name, dane := range map[string]*report.DANEResult{"unmeasured": {Unmeasured: true, AdvertisedFor: names}, "none": {}} {
		if startDANEProbes(context.Background(), dane, sess) != nil {
			t.Fatalf("%s: probes started", name)
		}
	}
}
