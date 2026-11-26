package rfc7672

import (
	"testing"

	"seclens/internal/report"
)

func hasDANEIssue(issues []string, want string) bool {
	for _, i := range issues {
		if i == want {
			return true
		}
	}
	return false
}

// TestEnrichWithDNSSEC_LookupFailure pins the DANE wording when the DNSSEC
// chain is not validated. A failed DS or DNSKEY lookup or AD probe leaves the
// state unknown: DANE says so and does not call the TLSA records unvalidated.
// A finding about the zone keeps the existing "incomplete" wording.
func TestEnrichWithDNSSEC_LookupFailure(t *testing.T) {
	cases := []struct {
		name        string
		dnssec      *report.DNSSECResult
		wantUnknown bool
	}{
		{
			name:        "DS lookup failed",
			dnssec:      &report.DNSSECResult{TLDSupported: true, DSLookupError: "SERVFAIL", DNSKEYPresent: true, ResolverAD: true, ADCheck: report.ADCheckObserved},
			wantUnknown: true,
		},
		{
			name:        "DS present and DNSKEY lookup failed",
			dnssec:      &report.DNSSECResult{TLDSupported: true, DSPresent: true, SyntaxOK: true, DNSKEYLookupError: "doh status 500", ResolverAD: true, ADCheck: report.ADCheckObserved},
			wantUnknown: true,
		},
		{
			name:        "DS and DNSKEY present and AD probe failed",
			dnssec:      &report.DNSSECResult{TLDSupported: true, DSPresent: true, DNSKEYPresent: true, SyntaxOK: true, ADCheck: report.ADCheckFailed, ADProbeError: "SERVFAIL"},
			wantUnknown: true,
		},
		{
			// The DNSKEY is cleanly missing, so the chain is incomplete whatever the probe would have said.
			name:   "DNSKEY cleanly missing and AD probe failed",
			dnssec: &report.DNSSECResult{TLDSupported: true, DSPresent: true, SyntaxOK: true, ADCheck: report.ADCheckFailed, ADProbeError: "SERVFAIL"},
		},
		{
			// The DS is cleanly absent, so the domain is unsigned at the parent whatever the apex publishes.
			name:   "DS cleanly absent and DNSKEY lookup failed",
			dnssec: &report.DNSSECResult{TLDSupported: true, DNSKEYLookupError: "SERVFAIL", ADCheck: report.ADCheckAbsent},
		},
		{
			name:   "unchanged: resolver answered without AD",
			dnssec: &report.DNSSECResult{TLDSupported: true, DSPresent: true, DNSKEYPresent: true, SyntaxOK: true, ADCheck: report.ADCheckAbsent},
		},
		{
			name:   "unchanged: DS only",
			dnssec: &report.DNSSECResult{TLDSupported: true, DSPresent: true, SyntaxOK: true},
		},
		{name: "unchanged: no DNSSEC result"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.dnssec.ValidationUnknown(); got != tc.wantUnknown {
				t.Fatalf("ValidationUnknown=%v want %v", got, tc.wantUnknown)
			}
			wantMessage, wantIssue, otherIssue := dnssecIncompleteMessage, dnssecIncompleteIssue, dnssecUnknownIssue
			if tc.wantUnknown {
				wantMessage, wantIssue, otherIssue = dnssecUnknownMessage, dnssecUnknownIssue, dnssecIncompleteIssue
			}

			// Full TLSA coverage: the message names the DNSSEC state.
			full := &report.DANEResult{
				AdvertisedFor: []string{"mx.example.com"},
				MXCovered:     true,
				SyntaxOK:      true,
				Status:        "warn",
				Message:       "DANE TLSA advertised for all MX hosts (pending DNSSEC validation)",
			}
			EnrichWithDNSSEC(full, tc.dnssec)
			if full.DNSSECValidated || full.Status != "warn" || full.Message != wantMessage {
				t.Fatalf("full coverage: validated=%v status=%q message=%q, want warn %q", full.DNSSECValidated, full.Status, full.Message, wantMessage)
			}
			if !hasDANEIssue(full.Issues, wantIssue) || hasDANEIssue(full.Issues, otherIssue) {
				t.Fatalf("full coverage: issues=%v", full.Issues)
			}

			// Partial coverage keeps its own message and gets the matching issue.
			const partialMessage = "DANE TLSA advertised for some but not all MX hosts"
			partial := &report.DANEResult{
				AdvertisedFor: []string{"mx1.example.com"},
				SyntaxOK:      true,
				Status:        "warn",
				Message:       partialMessage,
			}
			EnrichWithDNSSEC(partial, tc.dnssec)
			if partial.DNSSECValidated || partial.Status != "warn" || partial.Message != partialMessage {
				t.Fatalf("partial coverage: validated=%v status=%q message=%q", partial.DNSSECValidated, partial.Status, partial.Message)
			}
			if !hasDANEIssue(partial.Issues, wantIssue) || hasDANEIssue(partial.Issues, otherIssue) {
				t.Fatalf("partial coverage: issues=%v", partial.Issues)
			}

			// No TLSA advertised: nothing to say about DNSSEC.
			none := &report.DANEResult{Status: "info", Message: "No DANE TLSA records found for MX hosts"}
			EnrichWithDNSSEC(none, tc.dnssec)
			if none.Status != "info" || none.Message != "No DANE TLSA records found for MX hosts" || len(none.Issues) != 0 {
				t.Fatalf("no TLSA: status=%q message=%q issues=%v", none.Status, none.Message, none.Issues)
			}
		})
	}
}

// Unchanged: a validated chain passes and carries neither caveat.
func TestEnrichWithDNSSEC_ValidatedHasNoCaveat(t *testing.T) {
	dnssec := &report.DNSSECResult{TLDSupported: true, DSPresent: true, DNSKEYPresent: true, ResolverAD: true, ADCheck: report.ADCheckObserved}
	if dnssec.ValidationUnknown() {
		t.Fatal("validated chain must not be unknown")
	}
	dane := &report.DANEResult{AdvertisedFor: []string{"mx.example.com"}, MXCovered: true, SyntaxOK: true, Status: "warn"}
	EnrichWithDNSSEC(dane, dnssec)
	if !dane.DNSSECValidated || dane.Status != "pass" {
		t.Fatalf("validated=%v status=%q", dane.DNSSECValidated, dane.Status)
	}
	if hasDANEIssue(dane.Issues, dnssecIncompleteIssue) || hasDANEIssue(dane.Issues, dnssecUnknownIssue) {
		t.Fatalf("issues=%v", dane.Issues)
	}
}
