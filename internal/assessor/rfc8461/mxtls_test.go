package rfc8461

import (
	"bufio"
	"context"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"net"
	"strings"
	"testing"

	"seclens/internal/assessor/smtptls"
	"seclens/internal/report"
)

func TestMXHostnameWildcards(t *testing.T) {
	tests := []struct {
		names []string
		cn    string
		host  string
		ok    bool
	}{
		{names: []string{"*.example.net", "example.net"}, host: "mail.example.com", ok: false},
		{names: []string{"*.example.net"}, host: "mx.example.net", ok: true},
		{names: []string{"*.example.net"}, host: "a.b.example.net", ok: false},
		{names: []string{"*.example.net"}, host: "example.net", ok: false},
		{names: []string{"mail.example.com"}, host: "mail.example.com", ok: true},
		{names: []string{"mail.example.com"}, host: "MAIL.EXAMPLE.COM", ok: true},
		{cn: "mail.example.com", host: "mail.example.com", ok: false},
		{cn: "*.example.net", host: "mail.example.com", ok: false},
	}
	for _, tt := range tests {
		cert := &x509.Certificate{DNSNames: tt.names, Subject: pkix.Name{CommonName: tt.cn}}
		err := cert.VerifyHostname(tt.host)
		if tt.ok && err != nil {
			t.Errorf("VerifyHostname(%q) names=%v cn=%q: %v", tt.host, tt.names, tt.cn, err)
		}
		if !tt.ok && err == nil {
			t.Errorf("VerifyHostname(%q) names=%v cn=%q: want mismatch", tt.host, tt.names, tt.cn)
		}
	}
}

func TestCoveredMXHostsCapsThree(t *testing.T) {
	hosts := []string{"a.example.com", "b.example.com", "c.example.com", "d.example.com"}
	got := coveredMXHosts(hosts, []string{"*.example.com"}, maxProbedMX)
	if len(got) != 3 || got[0] != "a.example.com" || got[2] != "c.example.com" {
		t.Fatalf("%v", got)
	}
	if uncovered := coveredMXHosts([]string{"other.example"}, []string{"*.example.com"}, 3); len(uncovered) != 0 {
		t.Fatalf("uncovered %v", uncovered)
	}
}

func TestApplyMXTLSWarningsDoNotChangePass(t *testing.T) {
	days := 10
	res := &report.MTASTSResult{Mode: "enforce", Status: "pass", Message: "kept"}
	applyMXTLS(res, []report.MXTLSHost{{
		Host: "mx.example.com", Reachable: true, TLSVersion: "TLS1.3",
		DaysUntilExpiry: &days, ExpiringSoon: true,
		LegacyTLS: report.MXTLSLegacyAccepted, CipherWeak: true,
		BannerMatch: report.MXTLSNameMismatch, EHLOMatch: report.MXTLSNameMismatch,
		PTRMatch: report.MXTLSNameMismatch,
	}})
	if res.Status != "pass" || res.Message != "kept" {
		t.Fatalf("status=%s message=%q", res.Status, res.Message)
	}
	if res.MXTLS == nil || !res.MXTLS.Verified {
		t.Fatalf("verified=%+v", res.MXTLS)
	}
	joined := strings.Join(res.Issues, "\n")
	for _, want := range []string{mxTLSExpirySoon, mxTLSLegacy, mxTLSWeakCipher} {
		if !strings.Contains(joined, want) {
			t.Fatalf("missing %q in %v", want, res.Issues)
		}
	}
}

type mxAddrStub struct{}

func (mxAddrStub) ResolveHostIPs(context.Context, string) ([]net.IP, error) {
	return []net.IP{net.ParseIP("1.2.3.4")}, nil
}
func (mxAddrStub) ValidShape(string) bool          { return true }
func (mxAddrStub) PublicIPs(ips []net.IP) []net.IP { return ips }
func (mxAddrStub) IsPrivateOrLocal(net.IP) bool    { return false }

func TestTemporarySTARTTLSRefusalKeepsStatus(t *testing.T) {
	sess := smtptls.NewSession(smtptls.Deps{
		DNS:     mxAddrStub{},
		Gate:    mxAddrStub{},
		IPGuard: mxAddrStub{},
		Dial: func(context.Context, string, string) (net.Conn, error) {
			client, server := net.Pipe()
			go func() {
				defer server.Close()
				br := bufio.NewReader(server)
				fmt.Fprint(server, "220 mx.example.com ESMTP\r\n")
				_, _ = br.ReadString('\n')
				fmt.Fprint(server, "250 STARTTLS\r\n")
				_, _ = br.ReadString('\n')
				fmt.Fprint(server, "454 4.3.0 Try again later\r\n")
				_, _ = br.ReadString('\n') // QUIT
			}()
			return client, nil
		},
	})
	res := &report.MTASTSResult{Mode: "enforce", PolicyFetched: true, MXPatterns: []string{"mx.example.com"}, Status: "pass", Message: "kept"}
	considerMXTLS(context.Background(), res, Deps{Session: sess}, []string{"mx.example.com"})

	if res.Status != "pass" || res.Message != "kept" {
		t.Fatalf("status=%s message=%q", res.Status, res.Message)
	}
	if res.MXTLS == nil || res.MXTLS.Verified || res.MXTLS.Note != mxTLSNoteUnreachable {
		t.Fatalf("mxtls=%+v", res.MXTLS)
	}
}
