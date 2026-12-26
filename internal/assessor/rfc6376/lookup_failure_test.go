package rfc6376

import (
	"context"
	"errors"
	"strings"
	"testing"

	"seclens/internal/assessor/testutil"
	"seclens/internal/report"
)

// failingSelectorDNS answers from records and fails every selector lookup whose
// name is not in records, as a resolver does for a zone it cannot resolve.
type failingSelectorDNS struct {
	records  matrixDNS
	failAll  bool
	failOnly map[string]bool
}

func (f failingSelectorDNS) LookupTXT(ctx context.Context, name string) ([]string, error) {
	txts, _, err := f.LookupTXTMeta(ctx, name)
	return txts, err
}

func (f failingSelectorDNS) LookupTXTMeta(ctx context.Context, name string) ([]string, int, error) {
	if _, ok := f.records[name]; ok {
		return f.records.LookupTXTMeta(ctx, name)
	}
	if f.failAll || f.failOnly[name] {
		return nil, 2, errors.New("dns rcode 2 (SERVFAIL)")
	}
	return nil, 3, nil
}

// SERVFAIL on the selector lookups is not "no DKIM keys discovered".
func TestCheck_AllSelectorLookupsFailIsUnmeasured(t *testing.T) {
	res := Check(context.Background(), Request{Domain: "example.com"},
		Deps{DNS: failingSelectorDNS{failAll: true}, Gate: testutil.AllowGate{}})

	if !res.Unmeasured || res.Status != report.CheckStatusUnmeasured {
		t.Fatalf("status=%q Unmeasured=%v message=%q", res.Status, res.Unmeasured, res.Message)
	}
	if res.SelectorLookupsFailed != res.SelectorsProbed || res.SelectorsProbed == 0 {
		t.Fatalf("failed=%d probed=%d", res.SelectorLookupsFailed, res.SelectorsProbed)
	}
	if strings.Contains(res.Message, "No DKIM") {
		t.Fatalf("message=%q", res.Message)
	}
}

// A key that was found is a measurement even when other selector lookups failed.
func TestCheck_KeyFoundDespiteFailedLookups(t *testing.T) {
	dns := failingSelectorDNS{
		records: matrixDNS{dkimTXTName("selector1", "example.com"): {"v=DKIM1; k=ed25519; p=11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo="}},
		failAll: true,
	}
	res := Check(context.Background(), Request{Domain: "example.com"}, Deps{DNS: dns, Gate: testutil.AllowGate{}})
	if res.Unmeasured || res.Status != "pass" {
		t.Fatalf("status=%q Unmeasured=%v issues=%v", res.Status, res.Unmeasured, res.Issues)
	}
	if res.SelectorLookupsFailed == 0 {
		t.Fatal("failed lookups must be counted")
	}
}

// A single failed selector lookup does not void the probe. It is reported.
func TestCheck_FewFailedLookupsStayMeasured(t *testing.T) {
	dns := failingSelectorDNS{failOnly: map[string]bool{dkimTXTName("selector1", "example.com"): true}}
	res := Check(context.Background(), Request{Domain: "example.com"}, Deps{DNS: dns, Gate: testutil.AllowGate{}})
	if res.Unmeasured {
		t.Fatalf("one failed lookup of %d must not void the probe", res.SelectorsProbed)
	}
	if res.SelectorLookupsFailed != 1 {
		t.Fatalf("SelectorLookupsFailed=%d, want 1", res.SelectorLookupsFailed)
	}
	testutil.AssertIssuesContain(t, res.Issues, "selector lookups got no DNS answer")
}
