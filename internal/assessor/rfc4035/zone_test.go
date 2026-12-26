package rfc4035

import (
	"context"
	"errors"
	"strings"
	"testing"

	"seclens/internal/assessor/testutil"
	"seclens/internal/report"
)

const (
	zoneTestDS     = "2371 13 2 E9D6FAE1DAD409B0EE20831B6B70C03C773E41A8"
	zoneTestDNSKEY = "257 3 13 AwEAAc6h7Rfk3A1D0u1i0vYrK8mH3uG8o0o0o0o0o0o0o0o0o0o0o0o0o0o0"
)

// errDNS returns an error for the listed name/type pairs and answers the rest from mockDNS.
type errDNS struct {
	mockDNS
	fail map[string]map[uint16]bool
}

func (e *errDNS) LookupRRWithMeta(ctx context.Context, name string, qtype uint16) (QueryResult, error) {
	if e.fail[stringsTrimSuffixDot(name)][qtype] {
		return QueryResult{}, errors.New("doh http: timeout")
	}
	return e.mockDNS.LookupRRWithMeta(ctx, name, qtype)
}

func signedTLD() map[uint16]QueryResult {
	return map[uint16]QueryResult{qtypeDS: {AD: true, RRs: []RR{{Data: zoneTestDS}}}}
}

// RFC 4034 §5: DS exists only at a delegation point. A name inside a signed zone has no
// DS of its own and is still secured. The AD bit on its answers shows that.
func TestCheck_NameInsideSignedZone(t *testing.T) {
	dns := &mockDNS{answers: map[string]map[uint16]QueryResult{
		"org": signedTLD(),
		"lists.example.org": {
			qtypeDS:  {AD: true},
			qtypeTXT: {AD: true, RRs: []RR{{Data: "v=spf1 -all"}}},
		},
		"example.org": {
			qtypeDS:     {AD: true, RRs: []RR{{Data: zoneTestDS}}},
			qtypeDNSKEY: {AD: true, RRs: []RR{{Data: zoneTestDNSKEY}}},
		},
	}}
	res := Check(context.Background(), Request{Domain: "lists.example.org"}, Deps{DNS: dns, Gate: testutil.AllowGate{}})

	if res.Status != "pass" {
		t.Fatalf("status=%q message=%q issues=%v", res.Status, res.Message, res.Issues)
	}
	if res.ZoneApex != "example.org" {
		t.Fatalf("ZoneApex=%q, want example.org", res.ZoneApex)
	}
	if !res.DSPresent || !res.DNSKEYPresent || !res.ResolverAD || !res.FullyValidated() {
		t.Fatalf("result=%+v", res)
	}
	if !strings.Contains(res.Message, "inside signed zone example.org") {
		t.Fatalf("message must name the zone the evidence comes from: %q", res.Message)
	}
	for _, iss := range res.Issues {
		if strings.Contains(iss, "not DNSSEC-signed") {
			t.Fatalf("contradicting issue: %q", iss)
		}
	}
}

// A zone apex keeps the previous behaviour and carries no ZoneApex.
func TestCheck_ZoneApexUnchanged(t *testing.T) {
	counting := &countingDNS{answers: map[string]map[uint16]QueryResult{
		"org": signedTLD(),
		"example.org": {
			qtypeDS:     {AD: true, RRs: []RR{{Data: zoneTestDS}}},
			qtypeDNSKEY: {AD: true, RRs: []RR{{Data: zoneTestDNSKEY}}},
			qtypeTXT:    {AD: true, RRs: []RR{{Data: "v=spf1 -all"}}},
		},
	}}
	res := Check(context.Background(), Request{Domain: "example.org"}, Deps{DNS: counting, Gate: testutil.AllowGate{}})
	if res.Status != "pass" || res.ZoneApex != "" {
		t.Fatalf("status=%q ZoneApex=%q", res.Status, res.ZoneApex)
	}
}

// No DS and no AD: an unsigned name. The walk to the parent must not run, so an
// unsigned delegation below a signed TLD is not mistaken for a signed name.
func TestCheck_UnsignedNameDoesNotBorrowParentDS(t *testing.T) {
	dns := &mockDNS{answers: map[string]map[uint16]QueryResult{
		"org": signedTLD(),
		"unsigned.example.org": {
			qtypeDS:  {},
			qtypeTXT: {AD: false, RRs: []RR{{Data: "v=spf1 -all"}}},
		},
		"example.org": {
			qtypeDS:     {AD: true, RRs: []RR{{Data: zoneTestDS}}},
			qtypeDNSKEY: {AD: true, RRs: []RR{{Data: zoneTestDNSKEY}}},
		},
	}}
	res := Check(context.Background(), Request{Domain: "unsigned.example.org"}, Deps{DNS: dns, Gate: testutil.AllowGate{}})
	if res.DSPresent || res.ZoneApex != "" || res.Status != "info" {
		t.Fatalf("status=%q DSPresent=%v ZoneApex=%q", res.Status, res.DSPresent, res.ZoneApex)
	}
	if res.Message != "DNSSEC not detected (DS record absent)" {
		t.Fatalf("message=%q", res.Message)
	}
}

// RFC 4035 §5.5: with a DS in the parent and SERVFAIL for the zone's own data,
// validating resolvers cannot use the zone. That is a failure, not half a deployment.
func TestCheck_ValidationFailure(t *testing.T) {
	dns := &mockDNS{answers: map[string]map[uint16]QueryResult{
		"org": signedTLD(),
		"broken.example.org": {
			qtypeDS:     {AD: true, RRs: []RR{{Data: zoneTestDS}}},
			qtypeDNSKEY: {Status: rcodeSERVFAIL, Detail: "EDE(9): DNSKEY Missing"},
			qtypeTXT:    {Status: rcodeSERVFAIL},
		},
	}}
	res := Check(context.Background(), Request{Domain: "broken.example.org"}, Deps{DNS: dns, Gate: testutil.AllowGate{}})

	if res.Status != "fail" || !res.ValidationFailed {
		t.Fatalf("status=%q ValidationFailed=%v message=%q", res.Status, res.ValidationFailed, res.Message)
	}
	if strings.Contains(res.Message, "partially configured") {
		t.Fatalf("message=%q", res.Message)
	}
	if res.FullyValidated() {
		t.Fatal("a failing chain is not validated")
	}
	testutil.AssertIssuesContain(t, res.Issues, "DNSKEY lookup returns SERVFAIL", "resolver reported: EDE(9): DNSKEY Missing")
}

// SERVFAIL on DNSKEY alone, while the zone's answers still carry AD, is not a
// validation failure of the zone.
func TestCheck_DNSKEYServfailWithADIsNotValidationFailure(t *testing.T) {
	dns := &mockDNS{answers: map[string]map[uint16]QueryResult{
		"org": signedTLD(),
		"odd.example.org": {
			qtypeDS:     {AD: true, RRs: []RR{{Data: zoneTestDS}}},
			qtypeDNSKEY: {Status: rcodeSERVFAIL},
			qtypeTXT:    {AD: true, RRs: []RR{{Data: "v=spf1 -all"}}},
		},
	}}
	res := Check(context.Background(), Request{Domain: "odd.example.org"}, Deps{DNS: dns, Gate: testutil.AllowGate{}})
	if res.ValidationFailed || res.Status != "warn" {
		t.Fatalf("status=%q ValidationFailed=%v", res.Status, res.ValidationFailed)
	}
}

// A failed DS lookup says nothing about the DS record.
func TestCheck_DSLookupFailureIsUnmeasured(t *testing.T) {
	for name, dns := range map[string]DNS{
		"rcode": &mockDNS{answers: map[string]map[uint16]QueryResult{
			"org":         signedTLD(),
			"example.org": {qtypeDS: {Status: rcodeSERVFAIL}},
		}},
		"transport": &errDNS{
			mockDNS: mockDNS{answers: map[string]map[uint16]QueryResult{"org": signedTLD()}},
			fail:    map[string]map[uint16]bool{"example.org": {qtypeDS: true}},
		},
	} {
		t.Run(name, func(t *testing.T) {
			res := Check(context.Background(), Request{Domain: "example.org"}, Deps{DNS: dns, Gate: testutil.AllowGate{}})
			if !res.Unmeasured || res.Status != report.CheckStatusUnmeasured {
				t.Fatalf("status=%q Unmeasured=%v message=%q", res.Status, res.Unmeasured, res.Message)
			}
			if strings.Contains(res.Message, "not detected") {
				t.Fatalf("message=%q", res.Message)
			}
		})
	}
}

// With a DS published, a DNSKEY lookup that got no answer at all leaves the chain unknown.
func TestCheck_DNSKEYTransportFailureIsUnmeasured(t *testing.T) {
	dns := &errDNS{
		mockDNS: mockDNS{answers: map[string]map[uint16]QueryResult{
			"org": signedTLD(),
			"example.org": {
				qtypeDS:  {AD: true, RRs: []RR{{Data: zoneTestDS}}},
				qtypeTXT: {AD: false},
			},
		}},
		fail: map[string]map[uint16]bool{"example.org": {qtypeDNSKEY: true}},
	}
	res := Check(context.Background(), Request{Domain: "example.org"}, Deps{DNS: dns, Gate: testutil.AllowGate{}})
	if !res.Unmeasured || res.ValidationFailed {
		t.Fatalf("status=%q Unmeasured=%v ValidationFailed=%v", res.Status, res.Unmeasured, res.ValidationFailed)
	}
}

// A resolver that does not validate cannot report a validation failure. Its SERVFAIL
// on DNSKEY is a failed lookup.
func TestCheck_DNSKEYServfailOnNonValidatingResolverIsUnmeasured(t *testing.T) {
	dns := &mockDNS{answers: map[string]map[uint16]QueryResult{
		"org": {qtypeDS: {ADUnavailable: true, RRs: []RR{{Data: zoneTestDS}}}},
		"example.org": {
			qtypeDS:     {ADUnavailable: true, RRs: []RR{{Data: zoneTestDS}}},
			qtypeDNSKEY: {ADUnavailable: true, Status: rcodeSERVFAIL},
			qtypeTXT:    {ADUnavailable: true},
		},
	}}
	res := Check(context.Background(), Request{Domain: "example.org"}, Deps{DNS: dns, Gate: testutil.AllowGate{}})
	if res.ValidationFailed || !res.Unmeasured {
		t.Fatalf("status=%q ValidationFailed=%v Unmeasured=%v", res.Status, res.ValidationFailed, res.Unmeasured)
	}
}
