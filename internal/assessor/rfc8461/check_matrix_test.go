package rfc8461

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"testing"

	"seclens/internal/assessor/testutil"
	"seclens/internal/report"
)

const matrixDomain = "example.com"

// matrixDNS wraps testutil.MockTXT and satisfies DNS (ResolveHostIPs unused when PolicyFetcher is injected).
type matrixDNS struct {
	testutil.MockTXT
}

func (matrixDNS) ResolveHostIPs(_ context.Context, _ string) ([]net.IP, error) {
	return nil, nil
}

type mockPolicyFetcher struct {
	body string
	err  error
}

func NewMockPolicyFetcher(body string, err error) PolicyFetcher {
	return &mockPolicyFetcher{body: body, err: err}
}

func (m *mockPolicyFetcher) FetchPolicy(_ context.Context, _ Deps, _ string) (policyFetchResult, error) {
	return policyFetchResult{body: m.body, contentType: "text/plain", statusCode: 200}, m.err
}

// publicIPGuard mirrors production bridge behavior for tests (allows non-private IPs).
type publicIPGuard struct{}

func (publicIPGuard) PublicIPs(ips []net.IP) []net.IP {
	var out []net.IP
	for _, ip := range ips {
		if ip != nil && !ip.IsPrivate() && !ip.IsLoopback() {
			out = append(out, ip)
		}
	}
	return out
}

func (publicIPGuard) IsPrivateOrLocal(ip net.IP) bool {
	return ip != nil && (ip.IsPrivate() || ip.IsLoopback())
}

func enforcePolicy(mxPattern string) string {
	return fmt.Sprintf("version: STSv1\nmode: enforce\nmx: %s\nmax_age: 86400\n", mxPattern)
}

func modePolicy(mode string) string {
	return fmt.Sprintf("version: STSv1\nmode: %s\nmx: *.example.com\nmax_age: 86400\n", mode)
}

type scriptedProbe struct {
	byHost map[string]report.MXTLSHost
	calls  *[]string
}

func (s scriptedProbe) ProbeMX(_ context.Context, host string) report.MXTLSHost {
	if s.calls != nil {
		*s.calls = append(*s.calls, host)
	}
	if s.byHost != nil {
		if h, ok := s.byHost[host]; ok {
			if h.Host == "" {
				h.Host = host
			}
			return h
		}
	}
	return report.MXTLSHost{Host: host, Reachable: true, TLSVersion: "TLS1.3", Names: []string{host}}
}

func mismatchProbe(host string, names []string) MXProbe {
	return scriptedProbe{byHost: map[string]report.MXTLSHost{
		host: {
			Host: host, Reachable: true, TLSVersion: "TLS1.3", Names: names,
			NotAfter: "2027-01-01T00:00:00Z", Error: report.MXTLSErrHostnameMismatch,
		},
	}}
}

func matrixDeps(txt []string, fetcher PolicyFetcher, gate Gate) Deps {
	return Deps{
		DNS: matrixDNS{MockTXT: testutil.MockTXT{
			"_mta-sts." + matrixDomain: txt,
		}},
		Gate:          gate,
		IPGuard:       publicIPGuard{},
		PolicyFetcher: fetcher,
		MXProbe:       scriptedProbe{},
	}
}

func TestCheckSkipPolicyFetch(t *testing.T) {
	called := false
	fetcher := PolicyFetcher(&failIfCalledFetcher{called: &called})
	deps := matrixDeps([]string{"v=STSv1; id=20160831085700Z;"}, fetcher, testutil.AllowGate{})
	res := Check(context.Background(), Request{
		Domain:          matrixDomain,
		MXHosts:         []string{"mx1.example.com"},
		SkipPolicyFetch: true,
	}, deps)
	if called {
		t.Fatal("policy fetcher ran")
	}
	if res.Status != "warn" || res.PolicyFetched || res.PolicyFetch != report.PolicyFetchNotFetched {
		t.Fatalf("status=%s fetched=%v policyFetch=%q", res.Status, res.PolicyFetched, res.PolicyFetch)
	}
	if res.Message != "MTA-STS advertised in DNS; policy not fetched" {
		t.Fatalf("message=%q", res.Message)
	}
	if !res.DNSAdvertised {
		t.Fatal("DNS advertisement should still count")
	}
	var buf bytes.Buffer
	report.Report{MTASTS: &res}.PrintText(&buf)
	if !strings.Contains(buf.String(), "not fetched") {
		t.Fatalf("text missing not fetched:\n%s", buf.String())
	}
}

type failIfCalledFetcher struct{ called *bool }

func (f *failIfCalledFetcher) FetchPolicy(context.Context, Deps, string) (policyFetchResult, error) {
	*f.called = true
	return policyFetchResult{}, errors.New("should not fetch")
}

func TestCheckMatrix(t *testing.T) {
	ctx := context.Background()
	mxCovered := []string{"mx1.example.com", "mx2.example.com"}
	mxGap := []string{"mx1.example.com", "mail.other.example"}

	tests := []struct {
		name       string
		txt        []string
		mxHosts    []string
		policyBody string
		fetchErr   error
		gate       Gate
		probe      MXProbe
		wantStatus string
		wantIssues []string
		check      func(t *testing.T, res report.MTASTSResult)
	}{
		{
			name:       "not advertised info",
			txt:        nil,
			wantStatus: "info",
			wantIssues: []string{"not advertised"},
		},
		{
			name:       "multiple TXT warn",
			txt:        []string{"v=STSv1; id=1;", "v=STSv1; id=2;"},
			wantStatus: "warn",
			wantIssues: []string{"exactly one"},
		},
		{
			name:       "enforce+MX pass",
			txt:        []string{"v=STSv1; id=20160831085700Z;"},
			mxHosts:    mxCovered,
			policyBody: enforcePolicy("*.example.com"),
			wantStatus: "pass",
			check: func(t *testing.T, res report.MTASTSResult) {
				t.Helper()
				if res.MXTLS == nil || !res.MXTLS.Verified {
					t.Fatalf("MXTLS=%+v", res.MXTLS)
				}
			},
		},
		{
			name:       "enforce+hostname mismatch fail",
			txt:        []string{"v=STSv1; id=20160831085700Z;"},
			mxHosts:    []string{"mail.example.com"},
			policyBody: enforcePolicy("mail.example.com"),
			probe:      mismatchProbe("mail.example.com", []string{"*.example.net", "example.net"}),
			wantStatus: "fail",
			wantIssues: []string{"Install a certificate that covers the MX hostname"},
			check: func(t *testing.T, res report.MTASTSResult) {
				t.Helper()
				if !strings.Contains(res.Message, "*.example.net, example.net") || !strings.Contains(res.Message, "Gmail") {
					t.Fatalf("message=%q", res.Message)
				}
				if res.MXTLS == nil || res.MXTLS.Verified || res.MXTLS.Hosts[0].Error != report.MXTLSErrHostnameMismatch {
					t.Fatalf("MXTLS=%+v", res.MXTLS)
				}
			},
		},
		{
			name:       "testing+hostname mismatch warn",
			txt:        []string{"v=STSv1; id=20160831085700Z;"},
			mxHosts:    []string{"mx1.example.com"},
			policyBody: modePolicy("testing"),
			probe:      mismatchProbe("mx1.example.com", []string{"*.other.example"}),
			wantStatus: "warn",
			wantIssues: []string{"mode=testing", "Install a certificate"},
			check: func(t *testing.T, res report.MTASTSResult) {
				t.Helper()
				if !strings.Contains(res.Message, "Enforce would refuse delivery") {
					t.Fatalf("message=%q", res.Message)
				}
			},
		},
		{
			name:       "enforce+unreachable keeps pass and notes",
			txt:        []string{"v=STSv1; id=20160831085700Z;"},
			mxHosts:    []string{"mx1.example.com"},
			policyBody: enforcePolicy("*.example.com"),
			probe: scriptedProbe{byHost: map[string]report.MXTLSHost{
				"mx1.example.com": {Host: "mx1.example.com", Error: report.MXTLSErrUnreachable},
			}},
			wantStatus: "pass",
			wantIssues: []string{"MX TLS not verified (port 25 unreachable from scanner)"},
			check: func(t *testing.T, res report.MTASTSResult) {
				t.Helper()
				if res.Message != "MTA-STS fully configured (RFC 8461: enforce + MX covered + valid DNS id=)" {
					t.Fatalf("message=%q", res.Message)
				}
				if res.MXTLS == nil || res.MXTLS.Verified || res.MXTLS.Note == "" {
					t.Fatalf("MXTLS=%+v", res.MXTLS)
				}
			},
		},
		{
			name:       "enforce+MX gap warn",
			txt:        []string{"v=STSv1; id=20160831085700Z;"},
			mxHosts:    mxGap,
			policyBody: enforcePolicy("*.example.com"),
			wantStatus: "warn",
			wantIssues: []string{"not authorized"},
		},
		{
			name:       "mode=testing",
			txt:        []string{"v=STSv1; id=20160831085700Z;"},
			mxHosts:    mxCovered,
			policyBody: modePolicy("testing"),
			wantStatus: "warn",
			wantIssues: []string{"mode=testing"},
		},
		{
			name:       "mode=none",
			txt:        []string{"v=STSv1; id=20160831085700Z;"},
			mxHosts:    mxCovered,
			policyBody: modePolicy("none"),
			wantStatus: "warn",
			wantIssues: []string{"mode=none"},
			check: func(t *testing.T, res report.MTASTSResult) {
				t.Helper()
				if res.MXTLS != nil {
					t.Fatalf("mode=none must not probe, MXTLS=%+v", res.MXTLS)
				}
			},
		},
		{
			name:       "fetch error warn",
			txt:        []string{"v=STSv1; id=20160831085700Z;"},
			fetchErr:   errors.New("policy https fetch: connection refused"),
			wantStatus: "warn",
			wantIssues: []string{"could not be fetched"},
		},
		{
			name:       "invalid id= blocks pass (RFC 8461 §3.1 ABNF)",
			txt:        []string{"v=STSv1; id=2026-06-24T12:00:00Z;"},
			mxHosts:    mxCovered,
			policyBody: enforcePolicy("*.example.com"),
			wantStatus: "warn",
			wantIssues: []string{"invalid id="},
			check: func(t *testing.T, res report.MTASTSResult) {
				t.Helper()
				if res.DNSIDValid {
					t.Fatal("DNSIDValid want false for non-alphanumeric id")
				}
				if res.PolicyID != "2026-06-24T12:00:00Z" {
					t.Fatalf("PolicyID=%q", res.PolicyID)
				}
			},
		},
		{
			name:       "enforce expiring soon stays pass",
			txt:        []string{"v=STSv1; id=20160831085700Z;"},
			mxHosts:    []string{"mx1.example.com"},
			policyBody: enforcePolicy("*.example.com"),
			probe: scriptedProbe{byHost: map[string]report.MXTLSHost{
				"mx1.example.com": {
					Host: "mx1.example.com", Reachable: true, TLSVersion: "TLS1.3",
					ExpiringSoon: true, LegacyTLS: report.MXTLSLegacyAccepted, CipherWeak: true,
					BannerMatch: report.MXTLSNameMismatch, EHLOMatch: report.MXTLSNameMismatch,
					PTRMatch: report.MXTLSNameMismatch,
				},
			}},
			wantStatus: "pass",
			wantIssues: []string{"expires in under 14 days", "TLS 1.0 or TLS 1.1", "weak TLS cipher"},
			check: func(t *testing.T, res report.MTASTSResult) {
				t.Helper()
				if res.MXTLS == nil || !res.MXTLS.Verified {
					t.Fatalf("MXTLS=%+v", res.MXTLS)
				}
				h := res.MXTLS.Hosts[0]
				if h.BannerMatch != report.MXTLSNameMismatch || h.EHLOMatch != report.MXTLSNameMismatch || h.PTRMatch != report.MXTLSNameMismatch {
					t.Fatalf("identity fields changed or dropped: %+v", h)
				}
			},
		},
		{
			name:       "gate skip",
			txt:        []string{"v=STSv1; id=20160831085700Z;"},
			policyBody: enforcePolicy("*.example.com"),
			gate:       testutil.DenyGate{},
			wantStatus: "info",
			check: func(t *testing.T, res report.MTASTSResult) {
				t.Helper()
				if res.Message != "skipped (input gated)" {
					t.Fatalf("message=%q", res.Message)
				}
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			gate := tt.gate
			if gate == nil {
				gate = testutil.AllowGate{}
			}
			var fetcher PolicyFetcher
			if len(tt.txt) == 1 && tt.fetchErr == nil && tt.policyBody != "" {
				fetcher = NewMockPolicyFetcher(tt.policyBody, nil)
			}
			if tt.fetchErr != nil {
				fetcher = NewMockPolicyFetcher("", tt.fetchErr)
			}

			deps := matrixDeps(tt.txt, fetcher, gate)
			if tt.probe != nil {
				deps.MXProbe = tt.probe
			}
			res := Check(ctx, Request{Domain: matrixDomain, MXHosts: tt.mxHosts}, deps)
			testutil.AssertStatus(t, res.Status, tt.wantStatus, tt.name)
			if len(tt.wantIssues) > 0 {
				testutil.AssertIssuesContain(t, res.Issues, tt.wantIssues...)
			}
			if tt.check != nil {
				tt.check(t, res)
			}
		})
	}
}
