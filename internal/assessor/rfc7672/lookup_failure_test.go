package rfc7672

import (
	"context"
	"strings"
	"testing"

	"seclens/internal/report"
)

const servfail = 2

func (m *mockDNS) set(name string, qtype uint16, qr QueryResult) *mockDNS {
	name = stringsTrimSuffixDot(name)
	if m.answers[name] == nil {
		m.answers[name] = map[uint16]QueryResult{}
	}
	m.answers[name][qtype] = qr
	return m
}

// RFC 7672 §2.2: a TLSA lookup error is not "no TLSA". For a host whose address
// records are DNSSEC-validated, TLSA presence stays unknown.
func TestCheck_TLSALookupFailureOnSignedHostIsUnmeasured(t *testing.T) {
	dns := newMockDNS().
		set("_25._tcp.mx.example.com", qtypeTLSA, QueryResult{Status: servfail}).
		set("mx.example.com", qtypeA, QueryResult{AD: true, RRs: []RR{{Data: "192.0.2.25"}}})
	res := Check(context.Background(), Request{Domain: "example.com", MXHosts: []string{"mx.example.com"}}, Deps{DNS: dns, Gate: allowGate{}})

	if !res.Unmeasured || res.Status != report.CheckStatusUnmeasured {
		t.Fatalf("status=%q Unmeasured=%v message=%q", res.Status, res.Unmeasured, res.Message)
	}
	if strings.Contains(res.Message, "No DANE TLSA records found") {
		t.Fatalf("a failed lookup must not read as absent: %q", res.Message)
	}
	if len(res.LookupFailedFor) != 1 || res.LookupFailedFor[0] != "mx.example.com" {
		t.Fatalf("LookupFailedFor=%v", res.LookupFailedFor)
	}
}

// RFC 7672 §2.2.2: when the address records are "insecure", a client does not search
// for TLSA at all, because some unsigned zones fail TLSA queries. For such a host a
// failed TLSA lookup is not a gap in the measurement.
func TestCheck_TLSALookupFailureOnUnsignedHostIsNoDANE(t *testing.T) {
	dns := newMockDNS().
		set("_25._tcp.mx.example.com", qtypeTLSA, QueryResult{Status: servfail}).
		set("mx.example.com", qtypeA, QueryResult{AD: false, RRs: []RR{{Data: "192.0.2.25"}}})
	res := Check(context.Background(), Request{Domain: "example.com", MXHosts: []string{"mx.example.com"}}, Deps{DNS: dns, Gate: allowGate{}})

	if res.Unmeasured {
		t.Fatalf("unsigned host: DANE does not apply, the check is measured: %+v", res)
	}
	if res.Status != "info" || len(res.AdvertisedFor) != 0 {
		t.Fatalf("status=%q advertised=%v", res.Status, res.AdvertisedFor)
	}
	found := false
	for _, iss := range res.Issues {
		if strings.Contains(iss, "TLSA lookup failed for mx.example.com") && strings.Contains(iss, "RFC 7672 §2.2.2") {
			found = true
		}
	}
	if !found {
		t.Fatalf("the failed lookup must stay visible: %v", res.Issues)
	}
}

// Without an AD-capable resolver or without an address answer the question stays open.
func TestCheck_TLSALookupFailureWithoutADKnowledgeIsUnmeasured(t *testing.T) {
	for name, a := range map[string]QueryResult{
		"resolver cannot report AD": {ADUnavailable: true, RRs: []RR{{Data: "192.0.2.25"}}},
		"address lookup failed too": {Status: servfail},
	} {
		t.Run(name, func(t *testing.T) {
			dns := newMockDNS().
				set("_25._tcp.mx.example.com", qtypeTLSA, QueryResult{Status: servfail}).
				set("mx.example.com", qtypeA, a)
			res := Check(context.Background(), Request{Domain: "example.com", MXHosts: []string{"mx.example.com"}}, Deps{DNS: dns, Gate: allowGate{}})
			if !res.Unmeasured {
				t.Fatalf("status=%q Unmeasured=%v", res.Status, res.Unmeasured)
			}
		})
	}
}

// The DNSSEC enrichment must not turn a not-measured DANE result into a verdict.
func TestEnrichWithDNSSEC_KeepsUnmeasured(t *testing.T) {
	dane := &report.DANEResult{
		Unmeasured:    true,
		Status:        report.CheckStatusUnmeasured,
		Message:       "DANE could not be measured (TLSA lookup failed)",
		AdvertisedFor: []string{"mx1.example.com"},
	}
	EnrichWithDNSSEC(dane, &report.DNSSECResult{DSPresent: true, DNSKEYPresent: true, ResolverAD: true})
	if dane.Status != report.CheckStatusUnmeasured || !strings.Contains(dane.Message, "could not be measured") {
		t.Fatalf("status=%q message=%q", dane.Status, dane.Message)
	}
}
