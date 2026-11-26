package rfc8659

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"seclens/internal/assessor/testutil"
	"seclens/internal/report"
)

func k(name string) string { return testutil.Key(name, 257) }

func run(m *testutil.MockRR, domain string) report.CAAResult {
	return Check(context.Background(), Request{Domain: domain}, Deps{DNS: m, Gate: testutil.AllowGate{}})
}

func has(res report.CAAResult, sub string) bool {
	for _, f := range res.Findings {
		if strings.Contains(f, sub) {
			return true
		}
	}
	return false
}

func TestCheck(t *testing.T) {
	long := strings.Repeat("a", maxValueLen+1)
	many := make([]string, MaxRecords+5)
	for i := range many {
		many[i] = fmt.Sprintf(`0 issue "ca%02d.example.net"`, i)
	}
	tests := []struct {
		name     string
		m        *testutil.MockRR
		domain   string
		status   string
		message  string
		rrset    string
		queried  []string
		contains []string
		check    func(*testing.T, report.CAAResult)
	}{
		{
			name: "healthy at apex",
			m: &testutil.MockRR{Records: map[string][]string{k("example.com"): {
				`0 issue "letsencrypt.org"`, `0 issuewild ";"`, `0 iodef "mailto:sec@example.com"`,
				`0 issuemail ";"`, `0 issuevmc "ca.example.net; account=1"`}}},
			domain: "Example.COM.", status: "pass", message: "CAA restricts certificate issuance",
			rrset: "example.com", queried: []string{"example.com"},
			contains: []string{
				"The issuewild property forbids wildcard",
				"The issuemail property forbids S/MIME",
				"The issuevmc property restricts mark certificate issuance to: ca.example.net.",
			},
			check: func(t *testing.T, r report.CAAResult) {
				if !reflect.DeepEqual(r.Issue, []string{"letsencrypt.org"}) || len(r.IssueWild) != 0 ||
					!reflect.DeepEqual(r.IODEF, []string{"mailto:sec@example.com"}) || len(r.Records) != 5 {
					t.Errorf("unexpected result %+v", r)
				}
			},
		},
		{
			name:   "climbs to parent",
			m:      &testutil.MockRR{Records: map[string][]string{k("example.com"): {`0 issue "ca.example.net"`}, testutil.Key("mail.example.com", 15): {"10 mx.example.net."}}},
			domain: "a.mail.example.com", status: "pass", rrset: "example.com",
			queried:  []string{"a.mail.example.com", "mail.example.com", "example.com"},
			contains: []string{"No issuewild property is published, so wildcard certificates follow the issue property."},
		},
		{
			name:   "nothing published",
			m:      &testutil.MockRR{},
			domain: "example.com", status: "info", message: "No CAA RRset found on the path",
			queried:  []string{"example.com", "com"},
			contains: []string{"No CAA RRset is published"},
		},
		{
			name:   "issue forbids all",
			m:      &testutil.MockRR{Records: map[string][]string{k("example.com"): {`0 issue ";"`}}},
			domain: "example.com", status: "pass", rrset: "example.com", queried: []string{"example.com"},
			contains: []string{"The issue property forbids certificate issuance by every CA.", "wildcard certificates follow the issue property"},
		},
		{
			name:   "only iodef",
			m:      &testutil.MockRR{Records: map[string][]string{k("example.com"): {`0 iodef "mailto:a@example.com"`}}},
			domain: "example.com", status: "pass", message: "CAA RRset present without issuance restrictions",
			rrset: "example.com", queried: []string{"example.com"},
			contains: []string{"No issuemail property is published, so CAA does not restrict"},
		},
		{
			name:   "malformed and critical unknown",
			m:      &testutil.MockRR{Records: map[string][]string{k("example.com"): {`garbage`, `999 issue "x"`, `128 future "v"`, `0 issue "bad..name"`, `0 is-sue "x"`}}},
			domain: "example.com", status: "warn", message: "CAA RRset has records that need attention",
			rrset: "example.com", queried: []string{"example.com"},
			contains: []string{`unrecognized property "future"`, "3 CAA records could not be parsed.", "1 CAA property has a value that is not a valid issuer domain name."},
		},
		{
			name: "generic wire form",
			m: &testutil.MockRR{Records: map[string][]string{k("example.com"): {
				`\# 22 000569737375656c657473656e63727970742e6f7267`}}},
			domain: "example.com", status: "pass", rrset: "example.com", queried: []string{"example.com"},
			check: func(t *testing.T, r report.CAAResult) {
				if !reflect.DeepEqual(r.Issue, []string{"letsencrypt.org"}) {
					t.Errorf("issue = %v", r.Issue)
				}
			},
		},
		{
			name: "escapes and unquoted values",
			m: &testutil.MockRR{Records: map[string][]string{k("example.com"): {
				`0 issue ca.example.net`, `0 ISSUEWILD "\099a.example.org"`, `0 issue "x\"y"`}}},
			domain: "example.com", status: "warn", rrset: "example.com", queried: []string{"example.com"},
			check: func(t *testing.T, r report.CAAResult) {
				if !reflect.DeepEqual(r.Issue, []string{"ca.example.net"}) || !reflect.DeepEqual(r.IssueWild, []string{"ca.example.org"}) {
					t.Errorf("issue=%v wild=%v", r.Issue, r.IssueWild)
				}
			},
		},
		{
			name:   "transport error at apex",
			m:      &testutil.MockRR{Errors: map[string]error{k("example.com"): errors.New("boom")}, Records: map[string][]string{k("com"): {`0 issue ";"`}}},
			domain: "example.com", status: "info", message: "CAA lookup failed", queried: []string{"example.com"},
			contains: []string{"for example.com failed", "does not show that no CAA exists"},
		},
		{
			name:   "servfail at parent",
			m:      &testutil.MockRR{Rcodes: map[string]int{k("com"): 2}},
			domain: "example.com", status: "info", message: "CAA lookup failed", queried: []string{"example.com", "com"},
			contains: []string{"for com failed"},
		},
		{
			name:   "value too long",
			m:      &testutil.MockRR{Records: map[string][]string{k("example.com"): {`0 issue "` + long + `"`, `0 issue "ca.example.net"`}}},
			domain: "example.com", status: "warn", rrset: "example.com", queried: []string{"example.com"},
			contains: []string{"1 CAA record could not be parsed."},
		},
		{
			name:   "record cap",
			m:      &testutil.MockRR{Records: map[string][]string{k("example.com"): many}},
			domain: "example.com", status: "pass", rrset: "example.com", queried: []string{"example.com"},
			contains: []string{"The CAA RRset has 37 records; only the first 32 were analysed."},
			check: func(t *testing.T, r report.CAAResult) {
				if len(r.Records) != MaxRecords {
					t.Errorf("records = %d", len(r.Records))
				}
			},
		},
		{
			name:   "name cap",
			m:      &testutil.MockRR{},
			domain: "a.b.c.d.e.f.g.h.i.example.com", status: "info", message: "No CAA RRset found on the path",
			queried:  []string{"a.b.c.d.e.f.g.h.i.example.com", "b.c.d.e.f.g.h.i.example.com", "c.d.e.f.g.h.i.example.com", "d.e.f.g.h.i.example.com", "e.f.g.h.i.example.com", "f.g.h.i.example.com", "g.h.i.example.com", "h.i.example.com"},
			contains: []string{"The search stopped after 8 names"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			res := run(tt.m, tt.domain)
			if res.Status != tt.status {
				t.Errorf("status = %q, want %q (%+v)", res.Status, tt.status, res)
			}
			if tt.message != "" && res.Message != tt.message {
				t.Errorf("message = %q, want %q", res.Message, tt.message)
			}
			if res.RRSetName != tt.rrset {
				t.Errorf("rrset = %q, want %q", res.RRSetName, tt.rrset)
			}
			if tt.queried != nil && !reflect.DeepEqual(res.Queried, tt.queried) {
				t.Errorf("queried = %v, want %v", res.Queried, tt.queried)
			}
			for _, c := range tt.contains {
				if !has(res, c) {
					t.Errorf("missing finding %q in %v", c, res.Findings)
				}
			}
			if tt.check != nil {
				tt.check(t, res)
			}
			// Copy contract: every sentence has a code.
			rep := &report.Report{CAA: &res}
			report.AttachCopyRefs(rep)
			if res.MessageRef == nil || res.MessageRef.Code == "" {
				t.Errorf("message %q has no code", res.Message)
			}
			if len(res.FindingRefs) != len(res.Findings) {
				t.Fatalf("refs %d, findings %d", len(res.FindingRefs), len(res.Findings))
			}
			for i, ref := range res.FindingRefs {
				if ref.Code == "" {
					t.Errorf("finding %q has no code", res.Findings[i])
				}
			}
		})
	}
}

func TestGatedAndNilDeps(t *testing.T) {
	m := &testutil.MockRR{}
	for name, deps := range map[string]Deps{
		"deny gate": {DNS: m, Gate: testutil.DenyGate{}},
		"nil gate":  {DNS: m},
	} {
		res := Check(context.Background(), Request{Domain: "example.com"}, deps)
		if res.Status != "info" || res.Message != "skipped (input gated)" {
			t.Errorf("%s: %+v", name, res)
		}
	}
	if len(m.Queries()) != 0 {
		t.Errorf("gated input queried DNS: %v", m.Queries())
	}
	res := Check(context.Background(), Request{Domain: "example.com"}, Deps{Gate: testutil.AllowGate{}})
	if res.Status != "info" || res.Message != "CAA lookup failed" {
		t.Errorf("nil DNS: %+v", res)
	}
}

func TestCancelledContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	m := &testutil.MockRR{}
	res := Check(ctx, Request{Domain: "example.com"}, Deps{DNS: m, Gate: testutil.AllowGate{}})
	if res.Message != "CAA lookup failed" || len(m.Queries()) != 0 {
		t.Errorf("res=%+v queries=%v", res, m.Queries())
	}
}

func TestDeterministic(t *testing.T) {
	data := []string{`0 issue "b.example.net"`, `0 issue "a.example.net"`, `0 iodef "mailto:z@example.com"`, `0 iodef "mailto:a@example.com"`, `128 x "1"`, `128 y "1"`}
	rev := make([]string, len(data))
	for i, d := range data {
		rev[len(data)-1-i] = d
	}
	a := run(&testutil.MockRR{Records: map[string][]string{k("example.com"): data}}, "example.com")
	b := run(&testutil.MockRR{Records: map[string][]string{k("example.com"): rev}}, "example.com")
	if !reflect.DeepEqual(a, b) {
		t.Errorf("order-dependent output:\n%+v\n%+v", a, b)
	}
}

// A registered property that this collector does not interpret is recorded,
// and its critical flag is not reported as an unrecognized property.
func TestRegisteredTagWithCriticalFlagIsNotFlagged(t *testing.T) {
	m := &testutil.MockRR{Records: map[string][]string{k("example.com"): {
		`0 issue "ca.example.net"`,
		`128 contactemail "hostmaster@example.com"`,
		`128 contactphone "+1 555 0100"`,
	}}}
	res := Check(context.Background(), Request{Domain: "example.com"}, Deps{DNS: m, Gate: testutil.AllowGate{}})
	if res.Status != "pass" {
		t.Fatalf("status=%q findings=%v", res.Status, res.Findings)
	}
	if len(res.Records) != 3 {
		t.Fatalf("records=%+v", res.Records)
	}
	for _, f := range res.Findings {
		if strings.Contains(f, "unrecognized property") {
			t.Fatalf("registered tag flagged: %q", f)
		}
		if strings.Contains(f, "issuevmc") {
			t.Fatalf("absent issuevmc produced a finding: %q", f)
		}
	}
}
