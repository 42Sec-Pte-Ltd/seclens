package reportdest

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

const (
	txt = uint16(dnsrr.TypeTXT)
	mx  = uint16(dnsrr.TypeMX)
)

func dmarc(policy string, rua, ruf []string) *report.DMARCResult {
	return &report.DMARCResult{PolicyDomain: policy, RUA: rua, RUF: ruf}
}

func run(t *testing.T, req Request, m *testutil.MockRR) report.ReportDestResult {
	t.Helper()
	res := Check(context.Background(), req, Deps{DNS: m, Gate: testutil.AllowGate{}})
	r := &report.Report{ReportDestinations: &res}
	report.AttachCopyRefs(r)
	if res.MessageRef == nil || res.MessageRef.Code == "" {
		t.Fatalf("message %q has no code", res.Message)
	}
	if len(res.FindingRefs) != len(res.Findings) {
		t.Fatalf("finding refs %d for %d findings", len(res.FindingRefs), len(res.Findings))
	}
	for i, ref := range res.FindingRefs {
		if ref.Code == "" {
			t.Errorf("finding %q has no code", res.Findings[i])
		}
	}
	return res
}

func TestCheck(t *testing.T) {
	authName := "example.com._report._dmarc.example.net"
	tests := []struct {
		name     string
		req      Request
		records  map[string][]string
		errs     map[string]error
		rcodes   map[string]int
		status   string
		contains string
		check    func(t *testing.T, r report.ReportDestResult)
	}{
		{
			name: "healthy external authorized",
			req:  Request{Domain: "example.com", DMARC: dmarc("example.com", []string{"mailto:r@example.net!10m"}, nil)},
			records: map[string][]string{
				testutil.Key(authName, txt):     {`v=DMARC1`},
				testutil.Key("example.net", mx): {"10 mx.example.net."},
			},
			status: "pass",
			check: func(t *testing.T, r report.ReportDestResult) {
				d := r.Destinations[0]
				if !d.External || d.Authorization != "authorized" || d.MX != "present" || d.URI != "mailto:r@example.net" {
					t.Errorf("unexpected %+v", d)
				}
			},
		},
		{
			name:    "internal destination needs no authorization",
			req:     Request{Domain: "mail.example.com", DMARC: dmarc("example.com", []string{"mailto:r@dmarc.example.com"}, nil)},
			records: map[string][]string{testutil.Key("dmarc.example.com", mx): {"10 mx.example.com."}},
			status:  "pass",
			check: func(t *testing.T, r report.ReportDestResult) {
				if r.Destinations[0].External || r.Destinations[0].Authorization != "n/a" {
					t.Errorf("unexpected %+v", r.Destinations[0])
				}
			},
		},
		{
			name:     "authorization missing",
			req:      Request{Domain: "example.com", DMARC: dmarc("example.com", []string{"mailto:r@example.net"}, nil)},
			records:  map[string][]string{testutil.Key("example.net", mx): {"10 mx.example.net."}},
			status:   "fail",
			contains: "has no authorization record at example.com._report._dmarc.example.net",
		},
		{
			name: "authorization invalid",
			req:  Request{Domain: "example.com", DMARC: dmarc("example.com", []string{"mailto:r@example.net"}, nil)},
			records: map[string][]string{
				testutil.Key(authName, txt):     {`"hello world"`},
				testutil.Key("example.net", mx): {"10 mx.example.net."},
			},
			status:   "fail",
			contains: "none starts with v=DMARC1",
		},
		{
			name: "inherited policy domain builds the name",
			req:  Request{Domain: "sub.example.com", DMARC: dmarc("example.com", []string{"mailto:r@example.net"}, nil)},
			records: map[string][]string{
				testutil.Key(authName, txt):     {`"v=DMARC1;" " rua=mailto:r@example.net"`},
				testutil.Key("example.net", mx): {"10 mx.example.net."},
			},
			status: "pass",
		},
		{
			name:    "authorization lookup fails",
			req:     Request{Domain: "example.com", DMARC: dmarc("example.com", []string{"mailto:r@example.net"}, nil)},
			records: map[string][]string{testutil.Key("example.net", mx): {"10 mx.example.net."}},
			errs:    map[string]error{testutil.Key(authName, txt): errors.New("boom")},
			status:  "warn", contains: "could not be verified",
		},
		{
			name:    "authorization SERVFAIL",
			req:     Request{Domain: "example.com", DMARC: dmarc("example.com", []string{"mailto:r@example.net"}, nil)},
			records: map[string][]string{testutil.Key("example.net", mx): {"10 mx.example.net."}},
			rcodes:  map[string]int{testutil.Key(authName, txt): 2},
			status:  "warn",
		},
		{
			name:     "null MX",
			req:      Request{Domain: "example.com", DMARC: dmarc("example.com", []string{"mailto:r@example.com"}, nil)},
			records:  map[string][]string{testutil.Key("example.com", mx): {"0 ."}},
			status:   "fail",
			contains: "publishes a null MX",
		},
		{
			name:     "null MX with the root rendered as an empty string",
			req:      Request{Domain: "example.com", DMARC: dmarc("example.com", []string{"mailto:r@example.com"}, nil)},
			records:  map[string][]string{testutil.Key("example.com", mx): {"0 "}},
			status:   "fail",
			contains: "publishes a null MX",
		},
		{
			name:     "destination host does not exist",
			req:      Request{Domain: "example.com", TLSRPT: &report.TLSRPTResult{RUA: []string{"mailto:t@gone.example.org"}}},
			status:   "fail",
			contains: "does not exist (NXDOMAIN)",
			check: func(t *testing.T, r report.ReportDestResult) {
				if r.Destinations[0].Authorization != "n/a" || r.Destinations[0].MX != "nxdomain" {
					t.Errorf("unexpected %+v", r.Destinations[0])
				}
			},
		},
		{
			name:    "no MX is a fact, not a defect",
			req:     Request{Domain: "example.com", DMARC: dmarc("example.com", []string{"mailto:r@example.com"}, nil)},
			records: map[string][]string{testutil.Key("example.com", dnsrr.TypeA): {"192.0.2.1"}},
			status:  "pass",
			check: func(t *testing.T, r report.ReportDestResult) {
				if r.Destinations[0].MX != "absent" {
					t.Errorf("MX = %q", r.Destinations[0].MX)
				}
			},
		},
		{
			name: "some destinations work gives warn",
			req:  Request{Domain: "example.com", DMARC: dmarc("example.com", []string{"mailto:a@example.com", "mailto:b@example.org"}, nil)},
			records: map[string][]string{
				testutil.Key("example.com", mx): {"10 mx.example.com."},
				testutil.Key("example.org", mx): {"10 mx.example.org."},
			},
			status: "warn",
		},
		{
			name:   "https endpoints are recorded and not fetched",
			req:    Request{Domain: "example.com", TLSRPT: &report.TLSRPTResult{RUA: []string{"https://tls.example.com/report"}}},
			status: "pass",
			check: func(t *testing.T, r report.ReportDestResult) {
				d := r.Destinations[0]
				if d.Scheme != "https" || d.MX != "n/a" || d.Domain != "tls.example.com" {
					t.Errorf("unexpected %+v", d)
				}
			},
		},
		{
			name:   "nothing published",
			req:    Request{Domain: "example.com", DMARC: dmarc("example.com", nil, nil), TLSRPT: &report.TLSRPTResult{}},
			status: "info",
			check: func(t *testing.T, r report.ReportDestResult) {
				if len(r.Findings) != 0 {
					t.Errorf("findings = %v", r.Findings)
				}
			},
		},
		{
			name:   "both results nil",
			req:    Request{Domain: "example.com"},
			status: "info",
		},
		{
			name:     "malformed URI and unsupported scheme",
			req:      Request{Domain: "example.com", DMARC: dmarc("example.com", []string{"mailto:nohost", "http://example.com/x", "mailto:r@exa mple.com"}, nil)},
			status:   "info",
			contains: "has no usable destination host",
		},
		{
			name:    "ruf is verified like rua and duplicates collapse",
			req:     Request{Domain: "example.com", DMARC: dmarc("example.com", []string{"mailto:r@example.net", "MAILTO:r@example.net"}, []string{"mailto:f@example.net"})},
			records: map[string][]string{testutil.Key("example.net", mx): {"10 mx.example.net."}},
			status:  "fail",
			check: func(t *testing.T, r report.ReportDestResult) {
				if len(r.Destinations) != 2 || r.Destinations[1].Source != "dmarc-ruf" {
					t.Errorf("destinations = %+v", r.Destinations)
				}
			},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			m := &testutil.MockRR{Records: tc.records, Errors: tc.errs, Rcodes: tc.rcodes}
			r := run(t, tc.req, m)
			if r.Status != tc.status {
				t.Fatalf("status = %q (%s) %v, want %q", r.Status, r.Message, r.Findings, tc.status)
			}
			if tc.contains != "" && !strings.Contains(strings.Join(r.Findings, "\n"), tc.contains) {
				t.Errorf("findings %v lack %q", r.Findings, tc.contains)
			}
			if tc.check != nil {
				tc.check(t, r)
			}
		})
	}
}

func TestMXFailureStates(t *testing.T) {
	req := Request{Domain: "example.com", DMARC: dmarc("example.com", []string{"mailto:r@example.com"}, nil)}
	for name, m := range map[string]*testutil.MockRR{
		"error": {Errors: map[string]error{testutil.Key("example.com", mx): errors.New("boom")}},
		"rcode": {Rcodes: map[string]int{testutil.Key("example.com", mx): 5}},
	} {
		t.Run(name, func(t *testing.T) {
			r := run(t, req, m)
			if r.Status != "warn" || r.Destinations[0].MX != "unknown" {
				t.Errorf("got %s %+v", r.Status, r.Destinations[0])
			}
		})
	}
}

func TestGatedAndNilDeps(t *testing.T) {
	req := Request{Domain: "example.com", DMARC: dmarc("example.com", []string{"mailto:r@example.net"}, nil)}
	if r := Check(context.Background(), req, Deps{DNS: &testutil.MockRR{}, Gate: testutil.DenyGate{}}); r.Message != "skipped (input gated)" || r.Status != "info" {
		t.Errorf("gated: %+v", r)
	}
	if r := Check(context.Background(), req, Deps{}); r.Status != "info" {
		t.Errorf("nil gate: %+v", r)
	}
	r := Check(context.Background(), req, Deps{Gate: testutil.AllowGate{}})
	if r.Status != "info" || r.Message != "skipped (no resolver)" || len(r.Destinations) != 1 {
		t.Errorf("nil dns: %+v", r)
	}
}

func TestCaps(t *testing.T) {
	var rua []string
	for i := 0; i < 40; i++ {
		rua = append(rua, fmt.Sprintf("mailto:r@h%d.example.net", i))
	}
	m := &testutil.MockRR{}
	r := run(t, Request{Domain: "example.com", DMARC: dmarc("example.com", rua, nil)}, m)
	if len(r.Destinations) != maxPerSource {
		t.Fatalf("destinations = %d", len(r.Destinations))
	}
	// 10 authorization lookups plus 6 MX lookups, then the cap bites.
	if q := len(m.Queries()); q != maxQueries {
		t.Errorf("queries = %d, want %d", q, maxQueries)
	}
	joined := strings.Join(r.Findings, "\n")
	if !strings.Contains(joined, "Only the first 10 DMARC rua destinations were checked.") ||
		!strings.Contains(joined, "query budget or the time limit was reached") {
		t.Errorf("findings = %v", r.Findings)
	}
}

func TestOneQueryPerHost(t *testing.T) {
	m := &testutil.MockRR{}
	run(t, Request{Domain: "example.com", DMARC: dmarc("example.com",
		[]string{"mailto:a@example.net", "mailto:b@example.net"}, []string{"mailto:c@example.net"}),
		TLSRPT: &report.TLSRPTResult{RUA: []string{"mailto:t@example.net"}}}, m)
	if q := len(m.Queries()); q != 2 {
		t.Errorf("queries = %v, want 1 TXT + 1 MX", m.Queries())
	}
}

func TestCancelledContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	m := &testutil.MockRR{}
	r := Check(ctx, Request{Domain: "example.com", DMARC: dmarc("example.com", []string{"mailto:r@example.net"}, nil)}, Deps{DNS: m, Gate: testutil.AllowGate{}})
	if len(m.Queries()) != 0 || r.Status != "warn" {
		t.Errorf("queries %v status %s", m.Queries(), r.Status)
	}
}

func TestDeterministic(t *testing.T) {
	req := Request{Domain: "example.com", DMARC: dmarc("example.com",
		[]string{"mailto:a@example.net", "mailto:b@example.org", "mailto:c@example.com"}, []string{"mailto:d@example.net"}),
		TLSRPT: &report.TLSRPTResult{RUA: []string{"https://example.com/t", "mailto:t@example.org"}}}
	first := run(t, req, &testutil.MockRR{})
	for i := 0; i < 20; i++ {
		if got := run(t, req, &testutil.MockRR{}); !reflect.DeepEqual(first, got) {
			t.Fatalf("run %d differs:\n%+v\n%+v", i, first, got)
		}
	}
}

func TestRawCap(t *testing.T) {
	long := "v=DMARC1; " + strings.Repeat("x", 600)
	m := &testutil.MockRR{Records: map[string][]string{
		testutil.Key("example.com._report._dmarc.example.net", txt): {long},
		testutil.Key("example.net", mx):                             {"10 mx.example.net."},
	}}
	r := run(t, Request{Domain: "example.com", DMARC: dmarc("example.com", []string{"mailto:r@example.net"}, nil)}, m)
	if got := len(r.Destinations[0].AuthorizationRaw); got != maxRawLen {
		t.Errorf("raw length = %d", got)
	}
}

func TestPrintText(t *testing.T) {
	r := run(t, Request{Domain: "example.com", DMARC: dmarc("example.com", []string{"mailto:r@example.net"}, nil)}, &testutil.MockRR{})
	var b strings.Builder
	report.Report{ReportDestinations: &r}.PrintText(&b)
	if !strings.Contains(b.String(), "dmarc-rua mailto:r@example.net (external, authorization: missing)") {
		t.Errorf("text output:\n%s", b.String())
	}
}

// Resolvers rotate RRsets, so the record kept as evidence must not depend on
// answer order.
func TestAuthorizationEvidenceIsOrderIndependent(t *testing.T) {
	const name = "example.com._report._dmarc.example.net"
	req := Request{Domain: "example.com", DMARC: dmarc("example.com", []string{"mailto:r@example.net"}, nil)}
	mxRec := testutil.Key("example.net", mx)

	invalid := []string{"zzz=1", "not a dmarc record", "v=spf1 -all"}
	var first string
	for i := 0; i < len(invalid); i++ {
		rotated := append(append([]string{}, invalid[i:]...), invalid[:i]...)
		res := run(t, req, &testutil.MockRR{Records: map[string][]string{
			testutil.Key(name, txt): rotated,
			mxRec:                   {"10 mx.example.net."},
		}})
		d := res.Destinations[0]
		if d.Authorization != "invalid" {
			t.Fatalf("authorization=%q", d.Authorization)
		}
		if i == 0 {
			first = d.AuthorizationRaw
		} else if d.AuthorizationRaw != first {
			t.Fatalf("evidence changed with answer order: %q vs %q", d.AuthorizationRaw, first)
		}
	}

	valid := []string{"v=DMARC1; rua=mailto:b@example.net", "junk", "v=DMARC1"}
	first = ""
	for i := 0; i < len(valid); i++ {
		rotated := append(append([]string{}, valid[i:]...), valid[:i]...)
		res := run(t, req, &testutil.MockRR{Records: map[string][]string{
			testutil.Key(name, txt): rotated,
			mxRec:                   {"10 mx.example.net."},
		}})
		d := res.Destinations[0]
		if d.Authorization != "authorized" {
			t.Fatalf("authorization=%q", d.Authorization)
		}
		if i == 0 {
			first = d.AuthorizationRaw
		} else if d.AuthorizationRaw != first {
			t.Fatalf("evidence changed with answer order: %q vs %q", d.AuthorizationRaw, first)
		}
	}
}
