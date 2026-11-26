package rfc8461

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"strings"
	"testing"

	"seclens/internal/assessor/testutil"
)

const (
	notAdvertisedMessage = "No MTA-STS DNS advertisement (v=STSv1)"
	notAdvertisedIssue   = "MTA-STS not advertised in DNS (very low adoption ~1% in large scans)"
)

// errTXTDNS fails every TXT lookup. Host resolution is unused.
type errTXTDNS struct{ testutil.ErrTXT }

func (errTXTDNS) ResolveHostIPs(context.Context, string) ([]net.IP, error) { return nil, nil }

func hasIssue(issues []string, want string) bool {
	for _, i := range issues {
		if i == want {
			return true
		}
	}
	return false
}

// A failed _mta-sts lookup is not "not advertised": the check fails like a
// failed SPF or DMARC lookup, records the reason and fetches no policy.
// Before, the error was discarded and the result read "No MTA-STS DNS advertisement".
func TestCheck_LookupError(t *testing.T) {
	called := false
	err := errors.Join(errors.New("txt doh rcode 2"), errors.New("doh http: timeout"))
	res := Check(context.Background(), Request{Domain: matrixDomain, MXHosts: []string{"mx1.example.com"}}, Deps{
		DNS:           errTXTDNS{testutil.ErrTXT{Err: err}},
		Gate:          testutil.AllowGate{},
		IPGuard:       publicIPGuard{},
		PolicyFetcher: &failIfCalledFetcher{called: &called},
		MXProbe:       scriptedProbe{},
	})

	const reason = "txt doh rcode 2 doh http: timeout"
	if res.Status != "fail" || res.Message != "MTA-STS lookup error: "+reason {
		t.Fatalf("status=%q message=%q", res.Status, res.Message)
	}
	if res.LookupError != reason || res.DNSAdvertised || res.PolicyFetched || res.PolicyFetch != "" || res.MXTLS != nil {
		t.Fatalf("result=%+v", res)
	}
	if called {
		t.Fatal("policy fetched although the DNS advertisement is unknown")
	}
	if !hasIssue(res.Issues, lookupFailedIssue) || hasIssue(res.Issues, notAdvertisedIssue) {
		t.Fatalf("issues=%v", res.Issues)
	}
	if strings.Contains(res.Message, "No MTA-STS") {
		t.Fatalf("failed lookup presented as not advertised: %q", res.Message)
	}

	raw, mErr := json.Marshal(res)
	if mErr != nil {
		t.Fatal(mErr)
	}
	if !strings.Contains(string(raw), `"lookupError":"`+reason+`"`) {
		t.Fatalf("JSON lacks lookupError: %s", raw)
	}
}

// Unchanged: NXDOMAIN and NOERROR without a record mean MTA-STS is not advertised.
func TestCheck_CleanAbsenceUnchanged(t *testing.T) {
	for name, dns := range map[string]testutil.MockTXT{
		"NXDOMAIN": {},
		"NODATA":   {"_mta-sts." + matrixDomain: {}},
	} {
		res := Check(context.Background(), Request{Domain: matrixDomain}, Deps{
			DNS:     matrixDNS{MockTXT: dns},
			Gate:    testutil.AllowGate{},
			IPGuard: publicIPGuard{},
			MXProbe: scriptedProbe{},
		})
		if res.Status != "info" || res.Message != notAdvertisedMessage || res.LookupError != "" || res.DNSAdvertised {
			t.Fatalf("%s: result=%+v", name, res)
		}
		if !hasIssue(res.Issues, notAdvertisedIssue) || hasIssue(res.Issues, lookupFailedIssue) {
			t.Fatalf("%s: issues=%v", name, res.Issues)
		}
		raw, err := json.Marshal(res)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(raw), "lookupError") {
			t.Fatalf("%s: clean absence carries lookupError: %s", name, raw)
		}
	}
}
