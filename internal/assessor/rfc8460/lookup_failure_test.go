package rfc8460

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"seclens/internal/assessor/testutil"
	"seclens/internal/report"
)

const (
	absentMessage = "No TLS-RPT record (_smtp._tls)"
	absentIssue   = "TLS-RPT gives visibility into STARTTLS failures; low adoption is common"
	testingIssue  = "mode=testing without TLS-RPT (_smtp._tls): failure visibility is limited (RFC 8461 §6 + RFC 8460)"
)

func hasIssue(issues []string, want string) bool {
	for _, i := range issues {
		if i == want {
			return true
		}
	}
	return false
}

// A failed _smtp._tls lookup is not "no record": the check fails like a failed
// SPF or DMARC lookup and records the reason. Before, the error was discarded
// and the result read "No TLS-RPT record".
func TestCheck_LookupError(t *testing.T) {
	err := errors.Join(errors.New("txt doh rcode 2"), errors.New("doh http: timeout"))
	res := Check(context.Background(), Request{Domain: "example.com"}, Deps{
		DNS:  testutil.ErrTXT{Err: err},
		Gate: testutil.AllowGate{},
	})

	const reason = "txt doh rcode 2 doh http: timeout"
	if res.Status != "fail" || res.Message != "TLS-RPT lookup error: "+reason {
		t.Fatalf("status=%q message=%q", res.Status, res.Message)
	}
	if res.LookupError != reason || res.Present || res.SyntaxOK || res.Raw != "" {
		t.Fatalf("result=%+v", res)
	}
	if !hasIssue(res.Issues, lookupFailedIssue) || hasIssue(res.Issues, absentIssue) {
		t.Fatalf("issues=%v", res.Issues)
	}
	if strings.Contains(res.Message, "No TLS-RPT record") {
		t.Fatalf("failed lookup presented as an absent record: %q", res.Message)
	}

	raw, mErr := json.Marshal(res)
	if mErr != nil {
		t.Fatal(mErr)
	}
	if !strings.Contains(string(raw), `"lookupError":"`+reason+`"`) {
		t.Fatalf("JSON lacks lookupError: %s", raw)
	}
}

// Unchanged: NXDOMAIN and NOERROR without a record are a clean absence.
func TestCheck_CleanAbsenceUnchanged(t *testing.T) {
	for name, dns := range map[string]testutil.MockTXT{
		"NXDOMAIN": {},
		"NODATA":   {"_smtp._tls.example.com": {}},
	} {
		res := Check(context.Background(), Request{Domain: "example.com"}, Deps{DNS: dns, Gate: testutil.AllowGate{}})
		if res.Status != "info" || res.Message != absentMessage || res.LookupError != "" || res.Present {
			t.Fatalf("%s: result=%+v", name, res)
		}
		if !hasIssue(res.Issues, absentIssue) || hasIssue(res.Issues, lookupFailedIssue) {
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

// mode=testing without TLS-RPT is a finding only when TLS-RPT is known to be
// absent. After a failed lookup that is unknown, so the hint is not added.
func TestEnrichCrossChecks_LookupError(t *testing.T) {
	failed := &report.MTASTSResult{Mode: "testing"}
	EnrichCrossChecks(failed, &report.TLSRPTResult{Status: "fail", LookupError: "txt doh rcode 2"})
	if hasIssue(failed.Issues, testingIssue) {
		t.Fatalf("failed TLS-RPT lookup reported as missing TLS-RPT: %v", failed.Issues)
	}

	absent := &report.MTASTSResult{Mode: "testing"}
	EnrichCrossChecks(absent, &report.TLSRPTResult{Status: "info"})
	if !hasIssue(absent.Issues, testingIssue) {
		t.Fatalf("clean absence must keep the hint: %v", absent.Issues)
	}

	none := &report.MTASTSResult{Mode: "testing"}
	EnrichCrossChecks(none, nil)
	if !hasIssue(none.Issues, testingIssue) {
		t.Fatalf("no TLS-RPT result must keep the hint: %v", none.Issues)
	}
}
