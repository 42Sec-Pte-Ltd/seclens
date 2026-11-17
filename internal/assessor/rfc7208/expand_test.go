package rfc7208

import (
	"context"
	"strings"
	"testing"

	"seclens/internal/assessor/testutil"
	"seclens/internal/report"
)

func TestExpandDomainMacros(t *testing.T) {
	tests := []struct {
		spec   string
		domain string
		want   string
		ok     bool
	}{
		{spec: "%{d}.spf.example.com", domain: "Example.COM", want: "example.com.spf.example.com", ok: true},
		{spec: "%{D}", domain: "example.com", want: "example.com", ok: true},
		{spec: "%{d3}", domain: "a.b.example.com", want: "b.example.com", ok: true},
		{spec: "%{dr}", domain: "mail.example.com", want: "com.example.mail", ok: true},
		{spec: "%{d2r}", domain: "email.example.com", want: "example.email", ok: true},
		{spec: "%{d-}", domain: "left-right.example.com", want: "left.right.example.com", ok: true},
		{spec: "%%.example.com", domain: "example.com", want: "%.example.com", ok: true},
		{spec: "%{i}.spf.example.com", domain: "example.com", ok: false},
		{spec: "%{ir}.%{v}.%{d}", domain: "example.com", ok: false},
	}
	for _, tt := range tests {
		got, ok := expandDomainMacros(tt.spec, tt.domain)
		if ok != tt.ok || (ok && got != tt.want) {
			t.Errorf("expand(%q, %q)=%q,%v want %q,%v", tt.spec, tt.domain, got, ok, tt.want, tt.ok)
		}
	}
}

type traceDNS struct {
	testutil.MockTXT
	got []string
}

func (d *traceDNS) LookupTXT(ctx context.Context, name string) ([]string, error) {
	d.got = append(d.got, name)
	return d.MockTXT.LookupTXT(ctx, name)
}

func TestIncludeClientMacroNotQueried(t *testing.T) {
	dns := &traceDNS{MockTXT: testutil.MockTXT{
		matrixDomain: {"v=spf1 include:%{i}.spf.example.com -all"},
	}}
	res := Check(context.Background(), Request{Domain: matrixDomain}, Deps{DNS: dns, Gate: testutil.SPFGate{}})
	if len(dns.got) != 1 || dns.got[0] != matrixDomain {
		t.Fatalf("queries=%v want only %s", dns.got, matrixDomain)
	}
	found := false
	for _, iss := range res.Issues {
		if iss == "include not evaluated: macro requires an SMTP client" {
			found = true
		}
		if strings.Contains(iss, "invalid include domain-spec") {
			t.Fatalf("client macro must not be a PermError: %v", res.Issues)
		}
	}
	if !found {
		t.Fatalf("issues=%v", res.Issues)
	}
	if res.LookupCount < 1 {
		t.Fatalf("LookupCount=%d want the parsed include still counted", res.LookupCount)
	}
}

func TestRedirectClientMacroNotQueried(t *testing.T) {
	dns := &traceDNS{MockTXT: testutil.MockTXT{
		matrixDomain: {"v=spf1 redirect=%{i}.spf.example.com"},
	}}
	res := Check(context.Background(), Request{Domain: matrixDomain}, Deps{DNS: dns, Gate: testutil.SPFGate{}})
	if len(dns.got) != 1 {
		t.Fatalf("queries=%v", dns.got)
	}
	if !issueIs(res, "redirect not evaluated: macro requires an SMTP client") {
		t.Fatalf("issues=%v", res.Issues)
	}
}

func issueIs(res report.SPFResult, want string) bool {
	for _, iss := range res.Issues {
		if iss == want {
			return true
		}
	}
	return false
}
