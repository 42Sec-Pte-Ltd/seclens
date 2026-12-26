package rfc7208

import (
	"context"
	"errors"
	"strings"
	"testing"

	"seclens/internal/assessor/testutil"
	"seclens/internal/report"
)

// failingTXT answers from records and returns an error for the names in fail.
// A name in neither map is NXDOMAIN, like testutil.MockTXT.
type failingTXT struct {
	records testutil.MockTXT
	fail    map[string]bool
}

func (f failingTXT) LookupTXT(ctx context.Context, name string) ([]string, error) {
	if f.fail[name] {
		return nil, errors.New("dns rcode 2 (SERVFAIL)")
	}
	return f.records.LookupTXT(ctx, name)
}

// RFC 7208 §5.2: an include whose target has no SPF record evaluates to PermError.
func TestIncludeTargetWithoutSPFIsPermError(t *testing.T) {
	for name, dns := range map[string]testutil.MockTXT{
		"target does not exist": {
			"example.com": {"v=spf1 include:gone.example.net -all"},
		},
		"target exists without SPF": {
			"example.com":      {"v=spf1 include:gone.example.net -all"},
			"gone.example.net": {"some-site-verification=abc"},
		},
	} {
		t.Run(name, func(t *testing.T) {
			res := Check(context.Background(), Request{Domain: "example.com"}, matrixDeps(dns))
			if res.Status != "fail" || !res.PermError {
				t.Fatalf("status=%q PermError=%v, want fail with PermError: %+v", res.Status, res.PermError, res.Issues)
			}
			if res.Message != "SPF evaluation ends in PermError (RFC 7208)" {
				t.Fatalf("message contradicts the status: %q", res.Message)
			}
			testutil.AssertIssuesContain(t, res.Issues, "include target gone.example.net publishes no SPF record", "§5.2")
			if !res.Present || res.AllQualifier != "-" {
				t.Fatalf("the published record itself was read: Present=%v all=%q", res.Present, res.AllQualifier)
			}
		})
	}
}

// RFC 7208 §6.1: a redirect whose target has no SPF record evaluates to PermError.
func TestRedirectTargetWithoutSPFIsPermError(t *testing.T) {
	dns := testutil.MockTXT{"example.com": {"v=spf1 redirect=gone.example.net"}}
	res := Check(context.Background(), Request{Domain: "example.com"}, matrixDeps(dns))
	if res.Status != "fail" || !res.PermError {
		t.Fatalf("status=%q PermError=%v, want fail with PermError: %+v", res.Status, res.PermError, res.Issues)
	}
	testutil.AssertIssuesContain(t, res.Issues, "redirect target gone.example.net publishes no SPF record", "§6.1")
}

// A PermError deeper in the tree reaches the top (RFC 7208 §5.2 table: permerror → permerror).
func TestNestedIncludeWithoutSPFPropagates(t *testing.T) {
	dns := testutil.MockTXT{
		"example.com":      {"v=spf1 include:mid.example.net -all"},
		"mid.example.net":  {"v=spf1 include:gone.example.org -all"},
		"gone.example.org": nil,
	}
	res := Check(context.Background(), Request{Domain: "example.com"}, matrixDeps(dns))
	if res.Status != "fail" || !res.PermError {
		t.Fatalf("status=%q PermError=%v: %+v", res.Status, res.PermError, res.Issues)
	}
}

// RFC 7208 §4.4 and §5.2: a DNS error on an include target is a temperror. It must not
// read as "target has no record" and must not turn the published record into a fail.
func TestIncludeLookupFailureIsNotPermError(t *testing.T) {
	dns := failingTXT{
		records: testutil.MockTXT{"example.com": {"v=spf1 include:flaky.example.net -all"}},
		fail:    map[string]bool{"flaky.example.net": true},
	}
	res := Check(context.Background(), Request{Domain: "example.com"}, Deps{DNS: dns, Gate: testutil.SPFGate{}})
	if res.PermError || res.Status == "fail" || res.Unmeasured {
		t.Fatalf("status=%q PermError=%v Unmeasured=%v: %+v", res.Status, res.PermError, res.Unmeasured, res.Issues)
	}
	if res.Status != "warn" {
		t.Fatalf("status=%q, want warn (one include could not be evaluated)", res.Status)
	}
	testutil.AssertIssuesContain(t, res.Issues, "include target flaky.example.net not evaluated: DNS lookup failed")
}

// The effective policy of a redirect lives at the target. Without it the result is unknown.
func TestRedirectLookupFailureIsUnmeasured(t *testing.T) {
	dns := failingTXT{
		records: testutil.MockTXT{"example.com": {"v=spf1 redirect=flaky.example.net"}},
		fail:    map[string]bool{"flaky.example.net": true},
	}
	res := Check(context.Background(), Request{Domain: "example.com"}, Deps{DNS: dns, Gate: testutil.SPFGate{}})
	if !res.Unmeasured || res.Status != report.CheckStatusUnmeasured {
		t.Fatalf("status=%q Unmeasured=%v: %+v", res.Status, res.Unmeasured, res.Issues)
	}
	if res.PermError {
		t.Fatal("a temperror is not a PermError")
	}
}

// RFC 7208 §4.6.4 counts every DNS-querying term in the tree, including the redirect
// itself and the terms of the record that carries it.
func TestLookupLimitCountsRedirectAndOwnTerms(t *testing.T) {
	dns := testutil.MockTXT{
		"example.com":        {"v=spf1 " + includes("a", 9) + " redirect=target.example.net"},
		"target.example.net": {"v=spf1 " + includes("b", 2) + " -all"},
	}
	for i := 0; i < 9; i++ {
		dns[includeName("a", i)] = []string{"v=spf1 ip4:192.0.2.1 -all"}
	}
	for i := 0; i < 2; i++ {
		dns[includeName("b", i)] = []string{"v=spf1 ip4:192.0.2.2 -all"}
	}
	res := Check(context.Background(), Request{Domain: "example.com"}, matrixDeps(dns))
	if res.LookupCount != 12 {
		t.Fatalf("LookupCount=%d, want 12 (9 include + redirect + 2 include)", res.LookupCount)
	}
	if res.Status != "fail" || !res.PermError {
		t.Fatalf("status=%q PermError=%v, want fail with PermError", res.Status, res.PermError)
	}
	n := 0
	for _, iss := range res.Issues {
		if strings.HasPrefix(iss, "too many DNS lookups (") {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("want exactly one lookup-limit issue with the tree total, got %d: %v", n, res.Issues)
	}
}

func includeName(prefix string, i int) string {
	return prefix + string(rune('0'+i)) + ".example.org"
}

func includes(prefix string, n int) string {
	parts := make([]string, n)
	for i := range parts {
		parts[i] = "include:" + includeName(prefix, i)
	}
	return strings.Join(parts, " ")
}
