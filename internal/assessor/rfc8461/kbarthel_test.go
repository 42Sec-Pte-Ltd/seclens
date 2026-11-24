package rfc8461

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"seclens/internal/assessor/testutil"
	"seclens/internal/report"
)

func TestKbarthelDeMTASTSFixture(t *testing.T) {
	const policy = "version: STSv1\nmode: enforce\nmx: mail.kbarthel.de\nmax_age: 86400\n"
	res := Check(context.Background(), Request{
		Domain:  "kbarthel.de",
		MXHosts: []string{"mail.kbarthel.de"},
	}, Deps{
		DNS: matrixDNS{MockTXT: testutil.MockTXT{
			"_mta-sts.kbarthel.de": {"v=STSv1; id=20261123000000Z;"},
		}},
		Gate:          testutil.AllowGate{},
		PolicyFetcher: NewMockPolicyFetcher(policy, nil),
		MXProbe:       mismatchProbe("mail.kbarthel.de", []string{"*.1blu.de", "1blu.de"}),
	})
	// PopulateCheckScores calls scoreMTASTS, which returns 0 for Status fail.
	res.EarnedPoints = 0
	res.MaxPoints = 15
	rep := report.Report{MTASTS: &res}
	report.AttachCopyRefs(&rep)

	if res.Status != "fail" {
		t.Fatalf("status=%s message=%q", res.Status, res.Message)
	}
	if res.MessageRef == nil || res.MessageRef.Code != "mtasts.message.mx-tls-refuse" {
		t.Fatalf("messageRef=%+v message=%q", res.MessageRef, res.Message)
	}
	if len(res.IssueRefs) != 1 || res.IssueRefs[0].Code != "mtasts.issue.mx-tls-fix" {
		t.Fatalf("issueRefs=%+v", res.IssueRefs)
	}
	if !strings.Contains(res.Message, "mail.kbarthel.de presents a certificate for *.1blu.de, 1blu.de") {
		t.Fatalf("message=%q", res.Message)
	}
	raw, err := json.MarshalIndent(res, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	want, err := os.ReadFile("testdata/kbarthel_mtasts.json")
	if err != nil {
		t.Fatal(err)
	}
	if string(raw) != strings.TrimRight(string(want), "\n") {
		t.Fatalf("fixture JSON drifted:\n%s", raw)
	}
}
