package mxhygiene

import (
	"context"
	"errors"
	"fmt"
	"net"
	"reflect"
	"strings"
	"testing"

	"seclens/internal/assessor/dnsrr"
	"seclens/internal/assessor/testutil"
	"seclens/internal/report"
)

func k(name string, t uint16) string { return testutil.Key(name, t) }

func priv(ip net.IP) bool { return ip.IsPrivate() || ip.IsLoopback() }

func mx(pref uint16, host string) report.MXRecord { return report.MXRecord{Pref: pref, Host: host} }

func TestCheck(t *testing.T) {
	two := []report.MXRecord{mx(10, "mx1.example.com"), mx(20, "mx2.example.com")}
	healthy := &testutil.MockRR{Records: map[string][]string{
		k("mx1.example.com", dnsrr.TypeA):    {"192.0.2.1"},
		k("mx1.example.com", dnsrr.TypeAAAA): {"2001:db8::1"},
		k("mx2.example.com", dnsrr.TypeA):    {"192.0.2.2"},
		k("mx2.example.com", dnsrr.TypeAAAA): {"2001:db8::2"},
	}}
	v4only := &testutil.MockRR{Records: map[string][]string{
		k("mx1.example.com", dnsrr.TypeA): {"192.0.2.1"},
		k("mx2.example.com", dnsrr.TypeA): {"192.0.2.2"},
	}}
	tests := []struct {
		name    string
		mxs     []report.MXRecord
		dns     dnsrr.Lookup
		gate    dnsrr.Gate
		private func(net.IP) bool
		status  string
		finding string // substring expected in some finding
		ready   bool
		partial bool
	}{
		{"healthy", two, healthy, testutil.AllowGate{}, priv, "pass", "All assessed MX hosts publish an IPv6", true, false},
		{"ipv4 only is neutral", two, v4only, testutil.AllowGate{}, priv, "pass", "No assessed MX host publishes an IPv6", false, false},
		{"partial ipv6", two, &testutil.MockRR{Records: map[string][]string{
			k("mx1.example.com", dnsrr.TypeA):    {"192.0.2.1"},
			k("mx1.example.com", dnsrr.TypeAAAA): {"2001:db8::1"},
			k("mx2.example.com", dnsrr.TypeA):    {"192.0.2.2"},
		}}, testutil.AllowGate{}, priv, "pass", "1 of 2 assessed MX hosts", false, true},
		{"alias", two, &testutil.MockRR{Records: map[string][]string{
			k("mx1.example.com", dnsrr.TypeA):     {"192.0.2.1"},
			k("mx1.example.com", dnsrr.TypeCNAME): {"mail.example.net."},
			k("mx2.example.com", dnsrr.TypeA):     {"192.0.2.2"},
		}}, testutil.AllowGate{}, priv, "warn", "is an alias (CNAME) for mail.example.net", false, false},
		{"dangling next to working", two, &testutil.MockRR{Records: map[string][]string{
			k("mx1.example.com", dnsrr.TypeA): {"192.0.2.1"},
		}}, testutil.AllowGate{}, priv, "warn", "mx2.example.com does not exist (NXDOMAIN)", false, false},
		{"nodata", two, &testutil.MockRR{Records: map[string][]string{
			k("mx1.example.com", dnsrr.TypeA):   {"192.0.2.1"},
			k("mx2.example.com", dnsrr.TypeTXT): {"x"},
		}}, testutil.AllowGate{}, priv, "warn", "does not resolve to any address", false, false},
		{"none resolves", two, &testutil.MockRR{}, testutil.AllowGate{}, priv, "fail", "does not exist (NXDOMAIN)", false, false},
		{"private only", two, &testutil.MockRR{Records: map[string][]string{
			k("mx1.example.com", dnsrr.TypeA): {"10.0.0.1"},
			k("mx2.example.com", dnsrr.TypeA): {"192.0.2.2"},
		}}, testutil.AllowGate{}, priv, "warn", "only to private or non-routable", false, false},
		{"nil private func is public", two, &testutil.MockRR{Records: map[string][]string{
			k("mx1.example.com", dnsrr.TypeA): {"10.0.0.1"},
			k("mx2.example.com", dnsrr.TypeA): {"192.0.2.2"},
		}}, testutil.AllowGate{}, nil, "pass", "", false, false},
		{"ip literal", []report.MXRecord{mx(10, "192.0.2.1"), mx(20, "mx2.example.com")}, v4only, testutil.AllowGate{}, priv, "warn", "192.0.2.1 is not a hostname", false, false},
		{"only ip literal", []report.MXRecord{mx(10, "192.0.2.1")}, v4only, testutil.AllowGate{}, priv, "warn", "is not a hostname", false, false},
		{"transport error", two, &testutil.MockRR{Errors: map[string]error{
			k("mx1.example.com", dnsrr.TypeA): errors.New("boom"),
		}, Records: map[string][]string{k("mx2.example.com", dnsrr.TypeA): {"192.0.2.2"}}}, testutil.AllowGate{}, priv, "info", "lookup failed", false, false},
		{"servfail is unknown not missing", two, &testutil.MockRR{Rcodes: map[string]int{
			k("mx1.example.com", dnsrr.TypeA):    2,
			k("mx1.example.com", dnsrr.TypeAAAA): 2,
		}, Records: map[string][]string{k("mx2.example.com", dnsrr.TypeA): {"192.0.2.2"}}}, testutil.AllowGate{}, priv, "info", "Could not determine", false, false},
		{"malformed address", two, &testutil.MockRR{Records: map[string][]string{
			k("mx1.example.com", dnsrr.TypeA): {"192.0.2.1", "not-an-ip", `\# 4 C0000201`},
			k("mx2.example.com", dnsrr.TypeA): {"192.0.2.2"},
		}}, testutil.AllowGate{}, priv, "pass", "could not be parsed", false, false},
		{"null mx only", []report.MXRecord{mx(0, "."), mx(0, "")}, healthy, testutil.AllowGate{}, priv, "info", "", false, false},
		{"gated", two, healthy, testutil.DenyGate{}, priv, "info", "", false, false},
		{"nil gate", two, healthy, nil, priv, "info", "", false, false},
		{"nil dns", two, nil, testutil.AllowGate{}, priv, "info", "Could not determine", false, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			res := Check(context.Background(), Request{Domain: "Example.com.", MXs: tc.mxs}, Deps{DNS: tc.dns, Gate: tc.gate, IsPrivateOrLocal: tc.private})
			if res.Status != tc.status {
				t.Fatalf("status = %q (%s), want %q; findings %v", res.Status, res.Message, tc.status, res.Findings)
			}
			if tc.finding != "" && !strings.Contains(strings.Join(res.Findings, "\n"), tc.finding) {
				t.Errorf("no finding contains %q: %v", tc.finding, res.Findings)
			}
			if res.IPv6Ready != tc.ready || res.IPv6Partial != tc.partial {
				t.Errorf("ipv6 ready/partial = %v/%v, want %v/%v", res.IPv6Ready, res.IPv6Partial, tc.ready, tc.partial)
			}
			rep := &report.Report{MXHygiene: &res}
			report.AttachCopyRefs(rep)
			if res.MessageRef == nil || res.MessageRef.Code == "" {
				t.Errorf("message %q has no code", res.Message)
			}
			if len(res.FindingRefs) != len(res.Findings) {
				t.Fatalf("finding refs %d, findings %d", len(res.FindingRefs), len(res.Findings))
			}
			for i, ref := range res.FindingRefs {
				if ref.Code == "" {
					t.Errorf("finding %q has no code", res.Findings[i])
				}
			}
		})
	}
}

func TestHostInfo(t *testing.T) {
	dns := &testutil.MockRR{Records: map[string][]string{
		k("mx1.example.com", dnsrr.TypeA):     {"192.0.2.9", "192.0.2.1", "192.0.2.1"},
		k("mx1.example.com", dnsrr.TypeAAAA):  {"2001:db8::1"},
		k("mx1.example.com", dnsrr.TypeCNAME): {"Target.Example.NET."},
		k("mx2.example.com", dnsrr.TypeA):     {"127.0.0.1"},
	}}
	res := Check(context.Background(), Request{Domain: "example.com", MXs: []report.MXRecord{mx(20, "MX2.example.com."), mx(10, "mx1.example.com")}},
		Deps{DNS: dns, Gate: testutil.AllowGate{}, IsPrivateOrLocal: priv})
	if len(res.Hosts) != 2 || res.Hosts[0].Host != "mx1.example.com" {
		t.Fatalf("hosts = %+v", res.Hosts)
	}
	h := res.Hosts[0]
	if !reflect.DeepEqual(h.IPv4, []string{"192.0.2.1", "192.0.2.9"}) || !reflect.DeepEqual(h.IPv6, []string{"2001:db8::1"}) ||
		h.CNAME != "target.example.net" || !h.Resolves || h.Private || h.Pref != 10 {
		t.Errorf("host 0 = %+v", h)
	}
	if h2 := res.Hosts[1]; !h2.Resolves || !h2.Private {
		t.Errorf("host 1 = %+v", h2)
	}
}

func TestCaps(t *testing.T) {
	var mxs []report.MXRecord
	recs := map[string][]string{}
	for i := 0; i < 14; i++ {
		h := fmt.Sprintf("mx%02d.example.com", i)
		mxs = append(mxs, mx(uint16(i), h), mx(uint16(i), h)) // repeated names count once
		recs[k(h, dnsrr.TypeA)] = []string{"192.0.2.1"}
	}
	dns := &testutil.MockRR{Records: recs}
	res := Check(context.Background(), Request{Domain: "example.com", MXs: mxs}, Deps{DNS: dns, Gate: testutil.AllowGate{}})
	if len(res.Hosts) != maxHosts {
		t.Errorf("hosts = %d", len(res.Hosts))
	}
	if q := len(dns.Queries()); q != 30 {
		t.Errorf("queries = %d, want 30", q)
	}
	if !strings.Contains(strings.Join(res.Findings, "\n"), "4 additional MX host(s) were not assessed (limit 10).") {
		t.Errorf("findings = %v", res.Findings)
	}

	var many []string
	for i := 0; i < 40; i++ {
		many = append(many, fmt.Sprintf("192.0.2.%d", i+1))
	}
	long := strings.Repeat("a", 300)
	dns2 := &testutil.MockRR{Records: map[string][]string{
		k("mx1.example.com", dnsrr.TypeA):     many,
		k("mx1.example.com", dnsrr.TypeCNAME): {long + ".example.net"},
	}}
	res = Check(context.Background(), Request{Domain: "example.com", MXs: []report.MXRecord{mx(1, "mx1.example.com")}}, Deps{DNS: dns2, Gate: testutil.AllowGate{}})
	if len(res.Hosts[0].IPv4) != maxAddrs || len(res.Hosts[0].CNAME) > maxDisplay {
		t.Errorf("caps not applied: %d addrs, cname len %d", len(res.Hosts[0].IPv4), len(res.Hosts[0].CNAME))
	}
}

func TestContextCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	dns := &testutil.MockRR{}
	res := Check(ctx, Request{Domain: "example.com", MXs: []report.MXRecord{mx(1, "mx1.example.com")}}, Deps{DNS: dns, Gate: testutil.AllowGate{}})
	if res.Status != "info" || len(dns.Queries()) != 0 {
		t.Errorf("status %q, queries %v", res.Status, dns.Queries())
	}
}

func TestDeterministic(t *testing.T) {
	dns := &testutil.MockRR{Records: map[string][]string{
		k("a.example.com", dnsrr.TypeA): {"192.0.2.1"},
		k("b.example.com", dnsrr.TypeA): {"192.0.2.2"},
		k("c.example.com", dnsrr.TypeA): {"192.0.2.3"},
	}}
	req := Request{Domain: "example.com", MXs: []report.MXRecord{mx(5, "c.example.com"), mx(5, "a.example.com"), mx(5, "b.example.com"), mx(5, "d.example.com")}}
	first := Check(context.Background(), req, Deps{DNS: dns, Gate: testutil.AllowGate{}})
	for i := 0; i < 20; i++ {
		if got := Check(context.Background(), req, Deps{DNS: dns, Gate: testutil.AllowGate{}}); !reflect.DeepEqual(first, got) {
			t.Fatalf("run %d differs:\n%+v\n%+v", i, first, got)
		}
	}
}
