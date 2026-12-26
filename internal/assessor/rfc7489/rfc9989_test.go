package rfc7489

import (
	"context"
	"strings"
	"testing"

	"seclens/internal/assessor/testutil"
	"seclens/internal/report"
)

func check9989(t *testing.T, domain string, txt map[string][]string, nullMX bool) (status, policy, message string, syntaxOK, present bool, issues []string) {
	t.Helper()
	res := Check(context.Background(), Request{Domain: domain, NullMXProfile: nullMX}, Deps{DNS: &queryDNS{txt: txt}, Gate: testutil.AllowGate{}})
	return res.Status, res.Policy, res.Message, res.SyntaxOK, res.Present, res.Issues
}

// RFC 9989 §4.7: the version value is case-sensitive and v is the first tag.
// A record that misses this MUST be ignored, so the name publishes no DMARC policy.
func TestVersionRule(t *testing.T) {
	for name, raw := range map[string]string{
		"lower-case value":  "v=dmarc1; p=reject; rua=mailto:d@example.com",
		"mixed-case value":  "v=Dmarc1; p=reject",
		"missing separator": "v=DMARC1 p=reject",
	} {
		t.Run(name, func(t *testing.T) {
			_, policy, message, syntaxOK, present, issues := check9989(t, "example.com", map[string][]string{"_dmarc.example.com": {raw}}, false)
			if present || syntaxOK || policy != "" {
				t.Fatalf("receivers ignore %q: present=%v syntaxOK=%v policy=%q", raw, present, syntaxOK, policy)
			}
			if !strings.Contains(message, "published but ignored") {
				t.Fatalf("message must say the TXT is ignored, not that none is published: %q", message)
			}
			testutil.AssertIssuesContain(t, issues, "TXT at _dmarc.example.com is ignored", "RFC 9989 §4.7")
		})
	}

	for name, raw := range map[string]string{
		"exact":                    "v=DMARC1; p=reject; rua=mailto:d@example.com",
		"whitespace around equals": "v = DMARC1 ; p = reject ; rua = mailto:d@example.com",
		"upper-case tag name":      "V=DMARC1; p=reject; rua=mailto:d@example.com",
	} {
		t.Run(name, func(t *testing.T) {
			status, policy, _, syntaxOK, present, issues := check9989(t, "example.com", map[string][]string{"_dmarc.example.com": {raw}}, false)
			if status != "pass" || policy != "reject" || !syntaxOK || !present {
				t.Fatalf("status=%q policy=%q syntaxOK=%v present=%v issues=%v", status, policy, syntaxOK, present, issues)
			}
		})
	}
}

// An ignored record does not stop the tree walk (RFC 9989 §4.10 step 2 discards it).
func TestIgnoredRecordFallsThroughToParent(t *testing.T) {
	status, policy, _, syntaxOK, present, issues := check9989(t, "mail.example.com", map[string][]string{
		"_dmarc.mail.example.com": {"v=dmarc1; p=none"},
		"_dmarc.example.com":      {"v=DMARC1; p=reject; rua=mailto:d@example.com"},
	}, false)
	if !present || !syntaxOK || policy != "reject" {
		t.Fatalf("status=%q policy=%q syntaxOK=%v present=%v", status, policy, syntaxOK, present)
	}
	testutil.AssertIssuesContain(t, issues, "DMARC policy inherited from example.com", "TXT at _dmarc.mail.example.com is ignored")
}

// RFC 9989 §4.8 and Appendix C.5.2: a bad value in another tag, a removed tag, or an
// unknown tag does not take the policy away.
func TestSecondaryTagsDoNotInvalidateThePolicy(t *testing.T) {
	const base = "v=DMARC1; p=reject; rua=mailto:d@example.com"
	cases := []struct {
		name, extra, wantStatus, wantIssue string
	}{
		{"ri=0", "; ri=0", "pass", "ri=0 is ignored"},
		{"pct=150", "; pct=150", "pass", "pct=150 is ignored"},
		{"unknown tag", "; foo=bar", "pass", ""},
		{"rf", "; rf=afrf", "pass", ""},
		{"adkim=x", "; adkim=x", "warn", "adkim=x is not valid"},
		{"fo=2", "; fo=2", "warn", "fo=2 is not valid"},
		{"t=maybe", "; t=maybe", "warn", "t=maybe is not valid"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res := AnalyzeRaw(base+tc.extra, false)
			if res.Policy != "reject" || !res.SyntaxOK {
				t.Fatalf("p=reject still applies: policy=%q SyntaxOK=%v issues=%v", res.Policy, res.SyntaxOK, res.Issues)
			}
			if res.Status != tc.wantStatus {
				t.Fatalf("status=%q want %q issues=%v", res.Status, tc.wantStatus, res.Issues)
			}
			if tc.wantIssue != "" {
				testutil.AssertIssuesContain(t, res.Issues, tc.wantIssue)
			} else if len(res.Issues) != 0 {
				t.Fatalf("unexpected issues %v", res.Issues)
			}
		})
	}

	// The discarded value is replaced by the default, in the result too.
	if res := AnalyzeRaw(base+"; adkim=x; aspf=y", false); res.ADKIM != "r" || res.ASPF != "r" {
		t.Fatalf("adkim=%q aspf=%q, want the defaults", res.ADKIM, res.ASPF)
	}
	// A record whose only defect is a discarded tag says so, and does not claim weak enforcement.
	if res := AnalyzeRaw(base+"; adkim=x", false); strings.Contains(res.Message, "not fully enforcing") {
		t.Fatalf("message=%q", res.Message)
	}
	// An invalid t is the default n: no step down.
	if res := AnalyzeRaw(base+"; t=maybe", false); res.Policy != "reject" {
		t.Fatalf("policy=%q", res.Policy)
	}
}

// RFC 9989 §4.10.1: without a valid p, or with an invalid sp or np, the record is
// p=none when rua holds a valid URI, and nothing otherwise.
func TestPolicyFallback(t *testing.T) {
	reportOnly := []string{
		"v=DMARC1; rua=mailto:d@example.com",
		"v=DMARC1; p=block; rua=mailto:d@example.com",
		"v=DMARC1; p=reject; sp=bogus; rua=mailto:d@example.com",
		"v=DMARC1; p=reject; np=bogus; rua=mailto:d@example.com!10m",
		"v=DMARC1; rua=https://reports.example.com/dmarc",
	}
	for _, raw := range reportOnly {
		res := AnalyzeRaw(raw, false)
		if res.Policy != "none" || !res.SyntaxOK || res.Status != "warn" {
			t.Errorf("%q: policy=%q SyntaxOK=%v status=%q issues=%v", raw, res.Policy, res.SyntaxOK, res.Status, res.Issues)
		}
		if res.SubPolicy != "" {
			t.Errorf("%q: an invalid record must not carry a sub-policy, got %q", raw, res.SubPolicy)
		}
	}
	unusable := []string{
		"v=DMARC1",
		"v=DMARC1; p=block",
		"v=DMARC1; p=reject; sp=bogus",
		"v=DMARC1; rua=d@example.com",
		"v=DMARC1; rua=mailto:",
	}
	for _, raw := range unusable {
		res := AnalyzeRaw(raw, false)
		if res.Policy != "" || res.SyntaxOK || res.Status != "fail" {
			t.Errorf("%q: policy=%q SyntaxOK=%v status=%q", raw, res.Policy, res.SyntaxOK, res.Status)
		}
		if !strings.Contains(res.Message, "no usable policy") {
			t.Errorf("%q: message=%q", raw, res.Message)
		}
	}
}

// pct was removed in RFC 9989. It leaves a note and changes neither status nor policy.
func TestPctNote(t *testing.T) {
	res := AnalyzeRaw("v=DMARC1; p=reject; pct=10; rua=mailto:d@example.com", false)
	if res.Status != "pass" || res.Policy != "reject" || res.Pct != 10 {
		t.Fatalf("status=%q policy=%q pct=%d issues=%v", res.Status, res.Policy, res.Pct, res.Issues)
	}
	testutil.AssertIssuesContain(t, res.Issues, "pct=10 — RFC 9989 removed the pct tag", "apply it to 10%")

	if res := AnalyzeRaw("v=DMARC1; p=reject; pct=100; rua=mailto:d@example.com", false); len(res.Issues) != 0 {
		t.Fatalf("pct=100 needs no note: %v", res.Issues)
	}
	// The no-mail profile has no mail to sample.
	if res := AnalyzeRaw("v=DMARC1; p=reject; pct=10", true); res.Status != "pass" || len(res.Issues) != 0 {
		t.Fatalf("null MX: status=%q issues=%v", res.Status, res.Issues)
	}
}

// t=y steps the applied policy down once (RFC 9989 §4.7). The finding names t=y and
// the published policy, not a policy the owner never published.
func TestTestModeFinding(t *testing.T) {
	res := AnalyzeRaw("v=DMARC1; p=reject; t=y; rua=mailto:d@example.com", false)
	if res.Policy != "quarantine" || res.Status != "warn" {
		t.Fatalf("policy=%q status=%q", res.Policy, res.Status)
	}
	testutil.AssertIssuesContain(t, res.Issues, "t=y (test mode)", "p=reject is applied as quarantine")
	for _, iss := range res.Issues {
		if strings.Contains(iss, "p=quarantine is better than none") {
			t.Fatalf("the owner published p=reject, not p=quarantine: %q", iss)
		}
	}

	res = AnalyzeRaw("v=DMARC1; p=quarantine; t=y; rua=mailto:d@example.com", false)
	if res.Policy != "none" {
		t.Fatalf("policy=%q", res.Policy)
	}
	testutil.AssertIssuesContain(t, res.Issues, "p=quarantine is applied as none")

	// t has no effect on none.
	res = AnalyzeRaw("v=DMARC1; p=none; t=y; rua=mailto:d@example.com", false)
	testutil.AssertIssuesContain(t, res.Issues, "p=none (monitoring only)")

	// An inherited record steps down the sub-policy it applies.
	_, policy, _, _, _, issues := check9989(t, "mail.example.com", map[string][]string{
		"_dmarc.example.com": {"v=DMARC1; p=none; sp=reject; t=y; rua=mailto:d@example.com"},
	}, false)
	if policy != "quarantine" {
		t.Fatalf("inherited policy=%q", policy)
	}
	testutil.AssertIssuesContain(t, issues, "sp=reject is applied as quarantine")
}

// Every message and issue the check emits has a copy code, so a caller can
// show it in the reader's language. The sentences come from the check itself.
func TestEveryFindingHasACopyCode(t *testing.T) {
	type zone = map[string][]string
	at := func(raw ...string) zone { return zone{"_dmarc.example.com": raw} }
	cases := []struct {
		domain string
		txt    zone
		nullMX bool
	}{
		{"example.com", at("v=DMARC1; p=reject; rua=mailto:d@example.com"), false},
		{"example.com", at("v=DMARC1; p=quarantine; sp=none"), false},
		{"example.com", at("v=DMARC1; p=none; sp=reject; rua=mailto:d@example.com"), false},
		{"example.com", at("v=DMARC1; p=none; sp=quarantine; rua=mailto:d@example.com"), false},
		{"example.com", at("v=DMARC1; p=quarantine"), true},
		{"example.com", at("v=dmarc1; p=reject"), false},
		{"example.com", at("p=reject; v=DMARC1"), false},
		{"example.com", at("v=DMARC1; p=reject", "v=DMARC1; p=none"), false},
		{"example.com", at("v=DMARC1; rua=mailto:d@example.com"), false},
		{"example.com", at("v=DMARC1"), false},
		{"example.com", at("v=DMARC1; p=block; sp=bogus; np=nope; rua=mailto:d@example.com"), false},
		{"example.com", at("v=DMARC1; p=block; sp=bogus; np=nope"), false},
		{"example.com", at("v=DMARC1; p=reject; adkim=x; aspf=y; fo=2; t=maybe; psd=x; rua=mailto:d@example.com"), false},
		{"example.com", at("v=DMARC1; p=reject; pct=10; ri=0; rua=mailto:d@example.com"), false},
		{"example.com", at("v=DMARC1; p=reject; pct=150; ri=abc; rua=mailto:d@example.com"), false},
		{"example.com", at("v=DMARC1; p=reject; pct=abc; rua=mailto:d@example.com"), false},
		{"example.com", at("v=DMARC1; p=reject; t=y; rua=mailto:d@example.com"), false},
		{"example.com", at("v=DMARC1; p=quarantine; t=y; rua=mailto:d@example.com"), false},
		{"mail.example.com", at("v=DMARC1; p=none; sp=reject; t=y; rua=mailto:d@example.com"), false},
		{"mail.example.com", zone{"_dmarc.mail.example.com": {"v=dmarc1; p=none"}, "_dmarc.example.com": {"v=DMARC1; p=reject; rua=mailto:d@example.com"}}, false},
		{"example.com", zone{}, false},
	}
	// Two older sentences have no code yet. They are not part of the RFC 9989 change.
	uncoded := map[string]bool{
		"Invalid DMARC DNS publication":                                    true,
		"p=quarantine scores 0 on the no-mail profile (p=reject required)": true,
	}
	for _, tc := range cases {
		res := Check(context.Background(), Request{Domain: tc.domain, NullMXProfile: tc.nullMX}, Deps{DNS: &queryDNS{txt: tc.txt}, Gate: testutil.AllowGate{}})
		rep := report.Report{DMARC: &res}
		report.AttachCopyRefs(&rep)
		if (res.MessageRef == nil || res.MessageRef.Code == "") && !uncoded[res.Message] {
			t.Errorf("%v: message without a code: %q", tc.txt, res.Message)
		}
		for i, issue := range res.Issues {
			if res.IssueRefs[i].Code == "" && !uncoded[issue] {
				t.Errorf("%v: issue without a code: %q", tc.txt, issue)
			}
		}
	}
}
