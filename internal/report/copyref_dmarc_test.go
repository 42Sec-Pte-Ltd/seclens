package report

import "testing"

// The DMARC sentences written for RFC 9989 carry stable codes and their values as params.
func TestCopyRefsForDMARC9989(t *testing.T) {
	t.Parallel()
	cases := []struct {
		text   string
		code   string
		params map[string]any
	}{
		{"DMARC record is ignored by receivers (v= must be the first tag and exactly DMARC1)", "dmarc.message.record-ignored", nil},
		{"DMARC record has no usable policy (RFC 9989 §4.10.1)", "dmarc.message.no-usable-policy", nil},
		{"DMARC policy applies, but the record has tags that receivers ignore", "dmarc.message.tags-ignored", nil},
		{"DMARC TXT published but ignored by receivers (v= must be exactly DMARC1)", "dmarc.message.txt-ignored", nil},
		{`v= must be the first tag and exactly "DMARC1", case-sensitive (RFC 9989 §4.7): receivers ignore this record`, "dmarc.issue.version-ignored", nil},
		{"multiple _dmarc TXT records starting with v=DMARC1 — receivers discard all of them (RFC 9989 §4.10)", "dmarc.issue.multiple-records", nil},
		{"no p= tag — receivers act as if p=none was published, because rua= holds a valid address (RFC 9989 §4.10.1)", "dmarc.issue.no-p-report-only", nil},
		{"no p= tag — without a valid rua= address receivers apply no DMARC processing (RFC 9989 §4.10.1)", "dmarc.issue.no-p-unusable", nil},
		{"unknown sp= value: bogus — receivers act as if p=none was published, because rua= holds a valid address (RFC 9989 §4.10.1)", "dmarc.issue.policy-value-report-only", map[string]any{"tag": "sp", "value": "bogus"}},
		{"unknown p= value: block — without a valid rua= address receivers apply no DMARC processing (RFC 9989 §4.10.1)", "dmarc.issue.policy-value-unusable", map[string]any{"tag": "p", "value": "block"}},
		{"adkim=x is not valid (r or s): receivers ignore it and use the default r (RFC 9989 §4.8)", "dmarc.issue.alignment-discarded", map[string]any{"tag": "adkim", "value": "x"}},
		{"aspf=strict is not valid (r or s): receivers ignore it and use the default r (RFC 9989 §4.8)", "dmarc.issue.alignment-discarded", map[string]any{"tag": "aspf", "value": "strict"}},
		{"fo=0:1 is not valid (0 or 1, with d and s, colon-separated): receivers ignore it and use the default 0 (RFC 9989 §4.8)", "dmarc.issue.fo-discarded", map[string]any{"value": "0:1", "zero": 0, "one": 1}},
		{"t=maybe is not valid (y or n): receivers ignore it and use the default n (RFC 9989 §4.8)", "dmarc.issue.t-discarded", map[string]any{"value": "maybe"}},
		{"psd=x is not valid (y, n or u): receivers ignore it and use the default u (RFC 9989 §4.8)", "dmarc.issue.psd-discarded", map[string]any{"value": "x"}},
		{"pct=10 — RFC 9989 removed the pct tag: receivers that follow it apply the policy to all failing mail, receivers that still honor pct apply it to 10%", "dmarc.issue.pct-removed", map[string]any{"pct": 10, "covered": 0.1}},
		{"pct=150 is ignored: RFC 9989 removed the pct tag, and the value is not an integer from 0 to 100", "dmarc.issue.pct-ignored", map[string]any{"value": "150", "min": 0, "max": 100}},
		{"ri=0 is ignored: RFC 9989 removed the ri tag", "dmarc.issue.ri-ignored", map[string]any{"value": "0"}},
		{"t=y (test mode): receivers apply one level below the published policy, so p=reject is applied as quarantine (RFC 9989 §4.7)", "dmarc.issue.test-mode", map[string]any{"tag": "p", "published": "reject", "applied": "quarantine"}},
		{"t=y (test mode): receivers apply one level below the published policy, so sp=quarantine is applied as none (RFC 9989 §4.7)", "dmarc.issue.test-mode", map[string]any{"tag": "sp", "published": "quarantine", "applied": "none"}},
		{`TXT at _dmarc.example.com is ignored: a DMARC record must start with exactly "v=DMARC1" followed by ";" (case-sensitive, RFC 9989 §4.7)`, "dmarc.issue.txt-ignored", map[string]any{"name": "_dmarc.example.com"}},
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
	// Stored reports keep the RFC 7489 wording. Its code stays.
	if ref, _ := classifyFinding("pct=50 — only 50% of mail is subject to the policy (common during rollout)"); ref.Code != "dmarc.issue.pct" {
		t.Errorf("stored pct sentence code=%q", ref.Code)
	}
}

// The live findings for validated TLSA behind unvalidated MX records carry host and port.
func TestCopyRefsForDANELiveBehindUnvalidatedMX(t *testing.T) {
	t.Parallel()
	cases := map[string]string{
		"mx.example.net presents no certificate matching its DNSSEC-validated TLSA records on port 25: a sender that uses DANE with unvalidated MX records (RFC 7672 §2.2.1) refuses delivery to this host": "dane.issue.live-mismatch-insecure-mx",
		"mx.example.net offers no STARTTLS on port 25 although its TLSA records are DNSSEC-validated: a sender that uses DANE with unvalidated MX records (RFC 7672 §2.2.1) refuses delivery to this host":  "dane.issue.live-plaintext-insecure-mx",
	}
	for text, code := range cases {
		ref, ok := classifyFinding(text)
		if !ok || ref.Code != code || ref.Params["host"] != "mx.example.net" || ref.Params["port"] != 25 {
			t.Errorf("%q: %#v ok=%v, want %s", text, ref, ok, code)
		}
	}
}
