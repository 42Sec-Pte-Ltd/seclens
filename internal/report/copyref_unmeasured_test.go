package report

import "testing"

// Every sentence the not-measured, PermError, and DNSSEC-zone paths emit carries a
// stable code, so a caller can show it in the reader's language.
func TestCopyRefsForUnmeasuredAndEvaluationFindings(t *testing.T) {
	t.Parallel()
	cases := []struct {
		text   string
		code   string
		params map[string]any
	}{
		{"SPF could not be measured (DNS lookup failed)", "check.message.unmeasured-lookup", map[string]any{"check": "SPF"}},
		{"MTA-STS could not be measured (DNS lookup failed)", "check.message.unmeasured-lookup", map[string]any{"check": "MTA-STS"}},
		{"DNSSEC could not be measured (assessment timed out)", "check.message.unmeasured-timeout", map[string]any{"check": "DNSSEC"}},
		{"SPF evaluation ends in PermError (RFC 7208)", "spf.message.evaluation-permerror", nil},
		{"SPF present; an include could not be evaluated (DNS lookup failed)", "spf.message.include-not-evaluated", nil},
		{"DNSSEC validation fails (DS published; resolvers answer SERVFAIL for the zone)", "dnssec.message.validation-fails", nil},
		{"DNSSEC enabled (inside signed zone example.org: DS + DNSKEY published; resolver AD observed)", "dnssec.message.inside-signed-zone", map[string]any{"zone": "example.org"}},
		{"assessment incomplete", "report.message.incomplete", nil},
		{"include target gone.example.net publishes no SPF record — PermError per RFC 7208 §5.2", "spf.issue.target-no-record", map[string]any{"term": "include", "name": "gone.example.net", "section": "5.2"}},
		{"redirect target gone.example.net publishes no SPF record — PermError per RFC 7208 §6.1", "spf.issue.target-no-record", map[string]any{"term": "redirect", "name": "gone.example.net", "section": "6.1"}},
		{"include target flaky.example.net not evaluated: DNS lookup failed (TempError per RFC 7208 §5.2)", "spf.issue.target-lookup-failed", map[string]any{"term": "include", "name": "flaky.example.net", "section": "5.2"}},
		{"redirect target flaky.example.net not evaluated: DNS lookup failed (TempError per RFC 7208 §4.4)", "spf.issue.target-lookup-failed", map[string]any{"term": "redirect", "name": "flaky.example.net", "section": "4.4"}},
		{"113 of 113 selector lookups got no DNS answer; those selectors were not checked", "dkim.issue.selector-lookups-failed", map[string]any{"failed": 113, "probed": 113}},
		{"TLSA lookup failed for mx.example.com; its address records are not DNSSEC-validated, so DANE does not apply to this host (RFC 7672 §2.2.2)", "dane.issue.tlsa-lookup-insecure-host", map[string]any{"host": "mx.example.com"}},
		{"TLSA lookup failed for mx.example.com (DNS error); TLSA presence for this host is unknown", "dane.issue.tlsa-lookup-failed", map[string]any{"host": "mx.example.com"}},
		{"DS record published but the DNSKEY lookup returns SERVFAIL — validating resolvers cannot resolve this domain (broken DNSSEC chain or unreachable nameservers)", "dnssec.issue.dnskey-servfail", nil},
		{"resolver reported: EDE(9): DNSKEY Missing", "dnssec.issue.resolver-reported", map[string]any{"text": "EDE(9): DNSKEY Missing"}},
		{"DNS lookup failed: dns rcode 2 (SERVFAIL) for example.com type 16", "check.issue.dns-lookup-failed", map[string]any{"reason": "dns rcode 2 (SERVFAIL) for example.com type 16"}},
		{"assessment ended before this check finished", "check.issue.ended-before-finish", nil},
		{"DMARC not measured: assessment ended before this check finished", "report.error.check-not-measured", map[string]any{"check": "DMARC", "detail": "assessment ended before this check finished"}},
		{"assessment timed out or cancelled: context deadline exceeded", "report.error.timed-out", map[string]any{"reason": "context deadline exceeded"}},
		{"MX DNS lookup failed: mx doh rcode 2", "report.error.mx-lookup-failed", map[string]any{"reason": "mx doh rcode 2"}},
	}
	for _, tc := range cases {
		ref, ok := classifyFinding(tc.text)
		if !ok || ref.Code != tc.code {
			t.Errorf("%q: code=%q ok=%v, want %q", tc.text, ref.Code, ok, tc.code)
			continue
		}
		for k, want := range tc.params {
			if ref.Params[k] != want {
				t.Errorf("%q: param %s=%#v, want %#v", tc.text, k, ref.Params[k], want)
			}
		}
	}
	// The older include-issues pattern must not swallow the new include-target sentences.
	if ref, _ := classifyFinding("include spf.example.net issues: ?all (neutral) gives almost no protection"); ref.Code != "spf.issue.include" {
		t.Errorf("include issues code=%q", ref.Code)
	}
}

func TestCopyRefsForPostQuantumMessages(t *testing.T) {
	t.Parallel()
	want := map[string]string{
		"Post-quantum key exchange negotiated with every MX host reached (hybrid group)": "pq.message.hybrid",
		"Post-quantum key exchange negotiated with some of the MX hosts reached":         "pq.message.partial",
		"Classical key exchange negotiated with every MX host reached":                   "pq.message.classical",
		"Post-quantum key exchange not checked (no TLS session with an MX host)":         "pq.message.not-checked",
	}
	for text, code := range want {
		if ref, ok := classifyFinding(text); !ok || ref.Code != code {
			t.Errorf("%q: %+v ok=%v", text, ref, ok)
		}
	}
}
