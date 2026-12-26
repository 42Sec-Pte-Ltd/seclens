package rfc7489

import (
	"context"
	"errors"
	"strings"
	"testing"

	"seclens/internal/assessor/dnsask"
	"seclens/internal/assessor/testutil"
	"seclens/internal/report"
)

type queryDNS struct {
	txt   map[string][]string
	errAt map[string]error
	got   []string
	// seconded are the names asked again with a second opinion.
	seconded []string
}

func (q *queryDNS) LookupTXT(ctx context.Context, name string) ([]string, error) {
	if dnsask.SecondOpinion(ctx) {
		q.seconded = append(q.seconded, name)
	} else {
		q.got = append(q.got, name)
	}
	if q.errAt != nil {
		if err, ok := q.errAt[name]; ok {
			return nil, err
		}
	}
	if q.txt != nil {
		if txts, ok := q.txt[name]; ok {
			return txts, nil
		}
	}
	return nil, nil
}

func TestDiscoverPolicyQueries(t *testing.T) {
	long := "a.b.c.d.e.f.g.h.i.j.mail.example.com"
	dns := &queryDNS{}
	out := discoverPolicy(context.Background(), long, dns)
	want := []string{
		"_dmarc.a.b.c.d.e.f.g.h.i.j.mail.example.com",
		"_dmarc.g.h.i.j.mail.example.com",
		"_dmarc.h.i.j.mail.example.com",
		"_dmarc.i.j.mail.example.com",
		"_dmarc.j.mail.example.com",
		"_dmarc.mail.example.com",
		"_dmarc.example.com",
		"_dmarc.com",
	}
	if strings.Join(dns.got, ",") != strings.Join(want, ",") {
		t.Fatalf("queries=%v", dns.got)
	}
	// Only the assessed name without any TXT is asked from the other provider too.
	if strings.Join(dns.seconded, ",") != want[0] {
		t.Fatalf("second opinions=%v", dns.seconded)
	}
	if out.policy != nil {
		t.Fatal("expected no policy")
	}
	for _, name := range dns.got {
		if name == "_dmarc.b.c.d.e.f.g.h.i.j.mail.example.com" {
			t.Fatal("jumped-over parent was queried")
		}
	}
}

func TestDiscoverPolicyStopsOnPSDY(t *testing.T) {
	dns := &queryDNS{txt: map[string][]string{
		"_dmarc.example.com": {"v=DMARC1; p=none; psd=y"},
	}}
	out := discoverPolicy(context.Background(), "a.mail.example.com", dns)
	for _, name := range dns.got {
		if name == "_dmarc.com" {
			t.Fatalf("walk continued past psd=y: %v", dns.got)
		}
	}
	if out.policy == nil || out.policy.Domain != "example.com" || !out.policy.FromAncestor {
		t.Fatalf("policy=%+v", out.policy)
	}
}

func TestCheckTreeWalk(t *testing.T) {
	ctx := context.Background()
	tests := []struct {
		name       string
		domain     string
		txt        map[string][]string
		nullMX     bool
		wantPolicy string
		wantDomain string
		wantIssue  string
		absent     bool
		multi      bool
	}{
		{
			name:       "inherited p=reject",
			domain:     "mail.example.com",
			txt:        map[string][]string{"_dmarc.example.com": {"v=DMARC1; p=reject; rua=mailto:d@example.com"}},
			wantPolicy: "reject",
			wantDomain: "example.com",
			wantIssue:  "DMARC policy inherited from example.com",
		},
		{
			name:       "inherited sp=none",
			domain:     "mail.example.com",
			txt:        map[string][]string{"_dmarc.example.com": {"v=DMARC1; p=reject; sp=none; rua=mailto:d@example.com"}},
			wantPolicy: "none",
			wantDomain: "example.com",
		},
		{
			name:       "np is not applied",
			domain:     "mail.example.com",
			txt:        map[string][]string{"_dmarc.example.com": {"v=DMARC1; p=none; sp=reject; np=quarantine; rua=mailto:d@example.com"}},
			wantPolicy: "reject",
			wantDomain: "example.com",
		},
		{
			name:       "intermediate record is not the org domain",
			domain:     "a.mail.example.com",
			txt:        map[string][]string{"_dmarc.mail.example.com": {"v=DMARC1; p=none"}, "_dmarc.example.com": {"v=DMARC1; p=reject; rua=mailto:d@example.com"}},
			wantPolicy: "reject",
			wantDomain: "example.com",
		},
		{
			name:       "psd=y prefers the org record one label below",
			domain:     "a.mail.example.com",
			txt:        map[string][]string{"_dmarc.mail.example.com": {"v=DMARC1; p=quarantine; rua=mailto:d@example.com"}, "_dmarc.example.com": {"v=DMARC1; p=reject; psd=y"}},
			wantPolicy: "quarantine",
			wantDomain: "mail.example.com",
		},
		{
			name:       "author t=y steps reject down",
			domain:     "example.com",
			txt:        map[string][]string{"_dmarc.example.com": {"v=DMARC1; p=reject; t=y; rua=mailto:d@example.com"}},
			wantPolicy: "quarantine",
			wantDomain: "example.com",
		},
		{
			name:       "author pct=50 keeps reject",
			domain:     "example.com",
			txt:        map[string][]string{"_dmarc.example.com": {"v=DMARC1; p=reject; pct=50; rua=mailto:d@example.com"}},
			wantPolicy: "reject",
			wantDomain: "example.com",
		},
		{
			name:   "author multiples and no ancestor",
			domain: "example.com",
			txt:    map[string][]string{"_dmarc.example.com": {"v=DMARC1; p=reject", "v=DMARC1; p=none"}},
			multi:  true,
		},
		{
			name:       "author multiples fall through to ancestor",
			domain:     "mail.example.com",
			txt:        map[string][]string{"_dmarc.mail.example.com": {"v=DMARC1; p=none", "v=DMARC1; p=quarantine"}, "_dmarc.example.com": {"v=DMARC1; p=reject; rua=mailto:d@example.com"}},
			wantPolicy: "reject",
			wantDomain: "example.com",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			res := Check(ctx, Request{Domain: tt.domain, NullMXProfile: tt.nullMX}, Deps{DNS: &queryDNS{txt: tt.txt}, Gate: testutil.AllowGate{}})
			if tt.multi {
				if res.Message != "Invalid DMARC DNS publication" || res.Present {
					t.Fatalf("%+v", res)
				}
				return
			}
			if tt.absent {
				if res.Present || res.Message != "No DMARC record published" {
					t.Fatalf("%+v", res)
				}
				return
			}
			if res.Policy != tt.wantPolicy || res.PolicyDomain != tt.wantDomain || !res.Present {
				t.Fatalf("policy=%q domain=%q present=%v issues=%v", res.Policy, res.PolicyDomain, res.Present, res.Issues)
			}
			if tt.wantIssue != "" && !hasIssue(res, tt.wantIssue) {
				t.Fatalf("issues=%v want %q", res.Issues, tt.wantIssue)
			}
			if tt.name == "author pct=50 keeps reject" {
				for _, iss := range res.Issues {
					if strings.Contains(iss, "only") && strings.Contains(iss, "mail is subject") {
						t.Fatalf("pct issue still present: %v", res.Issues)
					}
				}
				if res.Status != "pass" {
					t.Fatalf("status=%s issues=%v", res.Status, res.Issues)
				}
			}
			if tt.name == "inherited sp=none" && res.Policy != "none" {
				t.Fatal(res.Policy)
			}
		})
	}
}

func TestCheckLookupErrorAbortsWalk(t *testing.T) {
	dns := &queryDNS{errAt: map[string]error{
		"_dmarc.example.com": errors.New("timeout"),
	}}
	res := Check(context.Background(), Request{Domain: "mail.example.com"}, Deps{DNS: dns, Gate: testutil.AllowGate{}})
	if res.Status != report.CheckStatusUnmeasured || !res.Unmeasured || !strings.Contains(res.Message, "could not be measured") {
		t.Fatalf("a failed lookup must be Unmeasured, not a missing record: %+v", res)
	}
	if len(dns.got) != 2 {
		t.Fatalf("queries=%v", dns.got)
	}
}

func hasIssue(res report.DMARCResult, want string) bool {
	for _, iss := range res.Issues {
		if iss == want {
			return true
		}
	}
	return false
}
