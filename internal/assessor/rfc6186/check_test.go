package rfc6186

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"seclens/internal/assessor/dnsrr"
	"seclens/internal/assessor/testutil"
	"seclens/internal/report"
)

// svc returns the listed service with that name, or a zero value.
func svc(res report.ClientAccessResult, name string) report.SRVService {
	for _, s := range res.Services {
		if s.Service == name {
			return s
		}
	}
	return report.SRVService{}
}

func k(label string) string { return testutil.Key(label+".example.com", dnsrr.TypeSRV) }

func run(m *testutil.MockRR) report.ClientAccessResult {
	return Check(context.Background(), Request{Domain: "Example.com."}, Deps{DNS: m, Gate: testutil.AllowGate{}})
}

func TestCheck(t *testing.T) {
	healthy := map[string][]string{
		k("_submissions._tcp"): {"0 1 465 smtp.example.com."},
		k("_imaps._tcp"):       {"0 1 993 imap.example.com."},
		k("_pop3s._tcp"):       {"0 1 995 pop.example.com."},
		k("_pop3._tcp"):        {"0 1 110 pop.example.com."},
	}
	tests := []struct {
		name     string
		m        *testutil.MockRR
		status   string
		contains string
	}{
		{"healthy", &testutil.MockRR{Records: healthy}, "pass", ""},
		{"none", &testutil.MockRR{}, "info", ""},
		{"starttls only", &testutil.MockRR{Records: map[string][]string{k("_imap._tcp"): {"0 1 143 imap.example.com."}, k("_submission._tcp"): {"0 1 587 smtp.example.com."}}}, "pass", "_imap._tcp is published without _imaps._tcp"},
		{"only not offered", &testutil.MockRR{Records: map[string][]string{k("_imap._tcp"): {"0 0 0 ."}, k("_pop3._tcp"): {"0 0 0 ."}}}, "info", ""},
		{"not offered counts as explicit", &testutil.MockRR{Records: map[string][]string{k("_imap._tcp"): {"0 1 143 imap.example.com."}, k("_imaps._tcp"): {"0 0 0 ."}}}, "pass", ""},
		{"malformed", &testutil.MockRR{Records: map[string][]string{k("_imaps._tcp"): {"0 1 993 imap.example.com.", "x y z", "0 1 70000 a.example.com."}}}, "warn", "2 SRV record(s) at _imaps._tcp.example.com could not be used."},
		{"transport error", &testutil.MockRR{Errors: map[string]error{k("_imaps._tcp"): errors.New("boom")}}, "info", "SRV lookup failed for 1 of 8"},
		{"servfail", &testutil.MockRR{Rcodes: map[string]int{k("_imaps._tcp"): 2}}, "info", "SRV lookup failed for 1 of 8"},
		{"servfail does not claim starttls-only", &testutil.MockRR{Records: map[string][]string{k("_imap._tcp"): {"0 1 143 i.example.com."}}, Rcodes: map[string]int{k("_imaps._tcp"): 2}}, "info", "SRV lookup failed"},
		{"port mismatch", &testutil.MockRR{Records: map[string][]string{k("_imaps._tcp"): {"0 1 143 imap.example.com."}}}, "warn", "_imaps._tcp advertises port 143"},
		{"generic form", &testutil.MockRR{Records: map[string][]string{k("_imaps._tcp"): {`\# 24 00000001 03e1 04696d6170076578616d706c6503636f6d00`}}}, "pass", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			res := run(tt.m)
			if res.Status != tt.status {
				t.Fatalf("status %q, want %q (%v)", res.Status, tt.status, res.Findings)
			}
			for _, s := range res.Services {
				if len(s.Records) == 0 {
					t.Fatalf("service without records listed: %+v", s)
				}
			}
			if tt.contains != "" && !strings.Contains(strings.Join(res.Findings, "\n"), tt.contains) {
				t.Fatalf("findings %v lack %q", res.Findings, tt.contains)
			}
			r := &report.Report{ClientAccess: &res}
			report.AttachCopyRefs(r)
			if res.MessageRef == nil || res.MessageRef.Code == "" {
				t.Fatalf("message %q has no code", res.Message)
			}
			if len(res.FindingRefs) != len(res.Findings) {
				t.Fatalf("refs %d findings %d", len(res.FindingRefs), len(res.Findings))
			}
			for i, ref := range res.FindingRefs {
				if ref.Code == "" {
					t.Errorf("finding %q has no code", res.Findings[i])
				}
			}
		})
	}
}

func TestGenericParses(t *testing.T) {
	res := run(&testutil.MockRR{Records: map[string][]string{k("_imaps._tcp"): {`\# 24 00000001 03e1 04696d6170076578616d706c6503636f6d00`}}})
	recs := svc(res, "imaps").Records
	if len(recs) != 1 || recs[0].Target != "imap.example.com" || recs[0].Port != 993 {
		t.Fatalf("records = %+v", recs)
	}
}

func TestNotOffered(t *testing.T) {
	res := run(&testutil.MockRR{Records: map[string][]string{k("_pop3._tcp"): {"0 0 0 ."}}})
	s := svc(res, "pop3")
	if !s.NotOffered || s.Offered {
		t.Fatalf("service = %+v", s)
	}
}

func TestListsOnlyPublishedServicesInQueryOrder(t *testing.T) {
	res := run(&testutil.MockRR{Records: map[string][]string{
		k("_pop3s._tcp"):       {"0 1 995 pop.example.com."},
		k("_submissions._tcp"): {"0 1 465 smtp.example.com."},
		k("_imap._tcp"):        {"0 0 0 ."},
	}})
	var got []string
	for _, s := range res.Services {
		got = append(got, s.Service)
	}
	if want := []string{"submissions", "imap", "pop3s"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("services = %v, want %v", got, want)
	}
	if none := run(&testutil.MockRR{}); len(none.Services) != 0 {
		t.Fatalf("services for a domain without SRV = %+v", none.Services)
	}
}

// Cloudflare's JSON DoH drops the root target, so "0 0 0 ." arrives as "0 0 0 ".
func TestNotOfferedWithEmptyRootTarget(t *testing.T) {
	res := run(&testutil.MockRR{Records: map[string][]string{
		k("_imap._tcp"):  {"0 0 0 "},
		k("_imaps._tcp"): {"5 0 993 imap.example.com."},
	}})
	s := svc(res, "imap")
	if !s.NotOffered || s.Offered {
		t.Fatalf("service = %+v", s)
	}
	if res.Status != "pass" || len(res.Findings) != 0 {
		t.Fatalf("status=%q findings=%v", res.Status, res.Findings)
	}
}

func TestOnlyNotOfferedIsNotPublished(t *testing.T) {
	res := run(&testutil.MockRR{Records: map[string][]string{k("_imap._tcp"): {"0 0 0 ."}}})
	if res.Status != "info" || res.Message != "Mail client SRV records declare every listed service not offered" {
		t.Fatalf("status=%q message=%q", res.Status, res.Message)
	}
	report.AttachCopyRefs(&report.Report{ClientAccess: &res})
	if res.MessageRef == nil || res.MessageRef.Code != "clientaccess.message.not-offered" {
		t.Fatalf("message ref = %+v", res.MessageRef)
	}
}

func TestGatedAndNil(t *testing.T) {
	for _, d := range []Deps{{DNS: &testutil.MockRR{}, Gate: testutil.DenyGate{}}, {DNS: &testutil.MockRR{}}} {
		res := Check(context.Background(), Request{Domain: "example.com"}, d)
		if res.Status != "info" || res.Message != "skipped (input gated)" {
			t.Fatalf("res = %+v", res)
		}
	}
	res := Check(context.Background(), Request{Domain: "example.com"}, Deps{Gate: testutil.AllowGate{}})
	if res.Status != "info" {
		t.Fatalf("nil DNS: %+v", res)
	}
}

func TestCapAndQueries(t *testing.T) {
	var recs []string
	for i := 0; i < 40; i++ {
		recs = append(recs, fmt.Sprintf("%d 1 993 h%d.example.com.", i, i))
	}
	m := &testutil.MockRR{Records: map[string][]string{k("_imaps._tcp"): recs}}
	res := run(m)
	if n := len(svc(res, "imaps").Records); n != maxRecords {
		t.Fatalf("records = %d", n)
	}
	if n := len(m.Queries()); n != 8 {
		t.Fatalf("queries = %d", n)
	}
}

func TestCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	m := &testutil.MockRR{}
	res := Check(ctx, Request{Domain: "example.com"}, Deps{DNS: m, Gate: testutil.AllowGate{}})
	if res.Status != "info" || len(m.Queries()) != 0 {
		t.Fatalf("res=%+v queries=%v", res, m.Queries())
	}
}

func TestDeterministic(t *testing.T) {
	m := &testutil.MockRR{Records: map[string][]string{k("_imaps._tcp"): {"1 1 993 b.example.com.", "0 1 993 c.example.com.", "0 5 993 a.example.com."}, k("_imap._tcp"): {"0 1 143 a.example.com."}}}
	a := run(m)
	for i := 0; i < 20; i++ {
		if b := run(m); !reflect.DeepEqual(a, b) {
			t.Fatal("output differs")
		}
	}
	if got := svc(a, "imaps").Records[0].Target; got != "a.example.com" {
		t.Fatalf("first = %s", got)
	}
}
