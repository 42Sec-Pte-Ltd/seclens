package rfc8461

import (
	"context"
	"errors"
	"net"
	"strings"
	"testing"

	"seclens/internal/assessor/testutil"
	"seclens/internal/report"
)

type failingTXTDNS struct{}

func (failingTXTDNS) LookupTXT(context.Context, string) ([]string, error) {
	return nil, errors.New("dns rcode 2 (SERVFAIL)")
}

func (failingTXTDNS) ResolveHostIPs(context.Context, string) ([]net.IP, error) { return nil, nil }

// A failed _mta-sts lookup is not "no MTA-STS DNS advertisement".
func TestCheck_TXTLookupFailureIsUnmeasured(t *testing.T) {
	called := false
	res := Check(context.Background(), Request{Domain: matrixDomain, MXHosts: []string{"mx.example.com"}}, Deps{
		DNS:           failingTXTDNS{},
		Gate:          testutil.AllowGate{},
		IPGuard:       publicIPGuard{},
		PolicyFetcher: &failIfCalledFetcher{called: &called},
		MXProbe:       scriptedProbe{},
	})
	if !res.Unmeasured || res.Status != report.CheckStatusUnmeasured {
		t.Fatalf("status=%q Unmeasured=%v message=%q", res.Status, res.Unmeasured, res.Message)
	}
	if res.DNSAdvertised || strings.Contains(res.Message, "No MTA-STS") {
		t.Fatalf("a failed lookup must not read as absent: %+v", res)
	}
	if called {
		t.Fatal("no policy fetch without a DNS answer")
	}
}
