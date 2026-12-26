package rfc8460

import (
	"context"
	"strings"
	"testing"

	"seclens/internal/assessor/testutil"
	"seclens/internal/report"
)

// A failed _smtp._tls lookup is not "no TLS-RPT record".
func TestCheck_TXTLookupFailureIsUnmeasured(t *testing.T) {
	res := Check(context.Background(), Request{Domain: "example.com"}, Deps{DNS: testutil.ErrTXT{}, Gate: testutil.AllowGate{}})
	if !res.Unmeasured || res.Status != report.CheckStatusUnmeasured {
		t.Fatalf("status=%q Unmeasured=%v message=%q", res.Status, res.Unmeasured, res.Message)
	}
	if res.Present || strings.Contains(res.Message, "No TLS-RPT") {
		t.Fatalf("a failed lookup must not read as absent: %+v", res)
	}
}
