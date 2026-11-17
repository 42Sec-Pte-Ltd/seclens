package report

import "testing"

func TestAttachCopyRefsKeepsEnglishAndPosture(t *testing.T) {
	r := Report{
		Score: 65,
		SPF: &SPFResult{
			Message: "SPF present but has issues",
			Issues:  []string{"too many DNS lookups (23 > 10) — PermError per RFC 7208 §4.6.4"},
		},
		DKIM: &DKIMResult{Message: "4 DKIM selector(s) found with v=DKIM1"},
		NullMX: &NullMXResult{
			Posture: "NullMXOnly",
			Message: "Valid null MX (RFC 7505: single MX with preference 0 pointing to .)",
		},
		DMARC: &DMARCResult{
			Issues: []string{"pct=50 — only 50% of mail is subject to the policy (common during rollout)"},
		},
	}
	const posture = "NullMXOnly"
	if r.NullMX.Posture != posture {
		t.Fatalf("fixture posture %q", r.NullMX.Posture)
	}
	before := r.SPF.Message
	AttachCopyRefs(&r)
	if r.SPF.Message != before {
		t.Fatalf("message changed %q", r.SPF.Message)
	}
	if r.NullMX.Posture != posture {
		t.Fatalf("posture changed %q", r.NullMX.Posture)
	}
	if Band(r.Score) != "Fair" {
		t.Fatalf("band %q", Band(r.Score))
	}
	if r.SPF.MessageRef == nil || r.SPF.MessageRef.Code == "" {
		t.Fatal("spf message code missing")
	}
	if len(r.SPF.IssueRefs) != 1 || r.SPF.IssueRefs[0].Code != "spf.issue.lookups" {
		t.Fatalf("lookup ref %#v", r.SPF.IssueRefs)
	}
	if r.SPF.IssueRefs[0].Params["count"] != 23 || r.SPF.IssueRefs[0].Params["limit"] != 10 {
		t.Fatalf("params %#v", r.SPF.IssueRefs[0].Params)
	}
	if r.DKIM.MessageRef == nil || r.DKIM.MessageRef.Code != "dkim.message.selectors" {
		t.Fatalf("dkim %#v", r.DKIM.MessageRef)
	}
	if r.DKIM.MessageRef.Params["count"] != 4 {
		t.Fatalf("dkim count %#v", r.DKIM.MessageRef.Params)
	}
	if r.DMARC.IssueRefs[0].Code != "dmarc.issue.pct" {
		t.Fatalf("pct %#v", r.DMARC.IssueRefs)
	}
	if r.DMARC.IssueRefs[0].Params["covered"] != 0.5 {
		t.Fatalf("covered %#v", r.DMARC.IssueRefs[0].Params)
	}
	if _, ok := classifyFinding("not a known sentence"); ok {
		t.Fatal("unknown sentence got a code")
	}
	nx := Report{Status: "nxdomain", Message: "not assessable", Errors: []string{"domain does not exist"}}
	AttachCopyRefs(&nx)
	if nx.Message != "not assessable" || nx.MessageRef == nil || nx.MessageRef.Code != "report.message.not-assessable" {
		t.Fatalf("nxdomain message %#v", nx.MessageRef)
	}
	if len(nx.ErrorRefs) != 1 || nx.ErrorRefs[0].Code != "report.error.domain-does-not-exist" {
		t.Fatalf("nxdomain errors %#v", nx.ErrorRefs)
	}
}
