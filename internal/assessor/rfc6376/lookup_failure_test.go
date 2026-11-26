package rfc6376

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"seclens/internal/assessor/testutil"
)

func hasIssue(issues []string, want string) bool {
	for _, i := range issues {
		if i == want {
			return true
		}
	}
	return false
}

// selectorErrDNS answers the bare _domainkey and canary probes from MockTXT
// and fails every selector lookup except the names in ok.
type selectorErrDNS struct {
	testutil.MockTXT
	err error
	ok  map[string]bool
}

func (d selectorErrDNS) LookupTXT(ctx context.Context, name string) ([]string, error) {
	if d.ok[name] {
		return d.MockTXT.LookupTXT(ctx, name)
	}
	return nil, d.err
}

// When every selector lookup fails, nothing was probed. The check fails like a
// failed SPF or DMARC lookup: before, it read "No DKIM keys discovered".
func TestCheck_AllSelectorLookupsFail(t *testing.T) {
	err := errors.Join(errors.New("txt doh rcode 2"), errors.New("doh http: timeout"))
	res := Check(context.Background(), Request{Domain: "example.com"}, Deps{
		DNS:  testutil.ErrTXT{Err: err},
		Gate: testutil.AllowGate{},
	})

	const reason = "txt doh rcode 2 doh http: timeout"
	if res.Status != "fail" || res.Message != "DKIM lookup error: "+reason {
		t.Fatalf("status=%q message=%q", res.Status, res.Message)
	}
	if res.LookupError != reason || len(res.SelectorsFound) != 0 || res.SelectorsProbed == 0 {
		t.Fatalf("result=%+v", res)
	}
	if !hasIssue(res.Issues, lookupFailedIssue) || strings.Contains(strings.Join(res.Issues, "\n"), "no common DKIM selectors") {
		t.Fatalf("issues=%v", res.Issues)
	}
	raw, mErr := json.Marshal(res)
	if mErr != nil {
		t.Fatal(mErr)
	}
	if !strings.Contains(string(raw), `"lookupError":"`+reason+`"`) {
		t.Fatalf("JSON lacks lookupError: %s", raw)
	}
}

// Unchanged: one completed selector lookup is a probe, so the heuristic
// "no keys discovered" result stands. Absence was never definitive there.
func TestCheck_SomeSelectorLookupsFailUnchanged(t *testing.T) {
	const completed = "default._domainkey.example.com"
	res := Check(context.Background(), Request{Domain: "example.com"}, Deps{
		DNS: selectorErrDNS{
			MockTXT: testutil.MockTXT{"_domainkey.example.com": {}, completed: {}},
			err:     errors.New("txt doh rcode 2"),
			ok:      map[string]bool{completed: true},
		},
		Gate: testutil.AllowGate{},
	})
	if res.Status == "fail" || res.LookupError != "" || strings.Contains(res.Message, "lookup error") {
		t.Fatalf("status=%q message=%q lookupError=%q", res.Status, res.Message, res.LookupError)
	}
	if hasIssue(res.Issues, lookupFailedIssue) {
		t.Fatalf("issues=%v", res.Issues)
	}
}

// Unchanged: an absent _domainkey subtree is definitive, because both of its
// probes completed with NXDOMAIN. Failed selector lookups below it change nothing.
func TestCheck_AbsentSubtreeOutranksSelectorFailures(t *testing.T) {
	res := Check(context.Background(), Request{Domain: "example.com"}, Deps{
		DNS:  selectorErrDNS{MockTXT: testutil.MockTXT{}, err: errors.New("txt doh rcode 2")},
		Gate: testutil.AllowGate{},
	})
	if res.DomainKeySubtree != SubtreeAbsent || res.Status != "info" || res.LookupError != "" {
		t.Fatalf("subtree=%q status=%q message=%q lookupError=%q", res.DomainKeySubtree, res.Status, res.Message, res.LookupError)
	}
	if !strings.Contains(res.Message, "No DKIM subtree") {
		t.Fatalf("message=%q", res.Message)
	}
}

// Unchanged: completed lookups without a key keep the existing message.
func TestCheck_NoKeysUnchanged(t *testing.T) {
	res := Check(context.Background(), Request{Domain: "example.com"}, Deps{
		DNS:  selectorErrDNS{MockTXT: testutil.MockTXT{"_domainkey.example.com": {}}, ok: everySelectorName()},
		Gate: testutil.AllowGate{},
	})
	if res.Status != "info" || res.LookupError != "" || strings.Contains(res.Message, "lookup error") {
		t.Fatalf("status=%q message=%q lookupError=%q", res.Status, res.Message, res.LookupError)
	}
	raw, err := json.Marshal(res)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "lookupError") {
		t.Fatalf("clean result carries lookupError: %s", raw)
	}
}

// everySelectorName lists every selector name the check probes for example.com.
func everySelectorName() map[string]bool {
	out := map[string]bool{}
	for _, sel := range dkimSelectorsForDomain("example.com", nil) {
		out[sel+"._domainkey.example.com"] = true
	}
	return out
}
