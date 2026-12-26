package rfc7672

import (
	"context"
	"crypto/x509"
	"strings"
	"testing"
	"time"

	"seclens/internal/report"
)

const adTLSA = "3 1 1 " + "0f1e2d3c4b5a69788796a5b4c3d2e1f00f1e2d3c4b5a69788796a5b4c3d2e1f0"

var (
	mailDomainValidated = &report.DNSSECResult{DSPresent: true, DNSKEYPresent: true, ResolverAD: true, TLDSupported: true}
	mailDomainUnsigned  = &report.DNSSECResult{TLDSupported: true}
)

func checkAD(t *testing.T, dns *mockDNS, dnssec *report.DNSSECResult, mx ...string) report.DANEResult {
	t.Helper()
	res := Check(context.Background(), Request{Domain: "example.com", MXHosts: mx}, Deps{DNS: dns, Gate: allowGate{}})
	EnrichWithDNSSEC(&res, dnssec)
	return res
}

func hasIssue(issues []string, substr string) bool {
	for _, i := range issues {
		if strings.Contains(i, substr) {
			return true
		}
	}
	return false
}

// RFC 7672 §2.2: DANE applies to an MX host only when its TLSA RRset is secure.
// The DNSSEC status of the mail domain says nothing about the zone of the MX host.
func TestTLSAAnswerDecidesWhetherDANEApplies(t *testing.T) {
	const mx = "mx.provider.example"
	owner := "_25._tcp." + mx

	t.Run("signed mail domain, TLSA in an unsigned zone", func(t *testing.T) {
		res := checkAD(t, newMockDNS().addInsecureTLSA(owner, adTLSA), mailDomainValidated, mx)
		if res.Status != "warn" || res.DNSSECValidated {
			t.Fatalf("status=%q DNSSECValidated=%v, want warn and false", res.Status, res.DNSSECValidated)
		}
		if !res.TLSAADChecked || len(res.SecureFor) != 0 {
			t.Fatalf("TLSAADChecked=%v SecureFor=%v", res.TLSAADChecked, res.SecureFor)
		}
		if res.Message != messageNotValidated {
			t.Fatalf("message=%q", res.Message)
		}
		if !hasIssue(res.Issues, issueNoDNSSEC) || !hasIssue(res.Issues, InsecureTLSAIssue(mx)) {
			t.Fatalf("issues=%v", res.Issues)
		}
	})

	t.Run("unsigned mail domain, TLSA in an unsigned zone", func(t *testing.T) {
		res := checkAD(t, newMockDNS().addInsecureTLSA(owner, adTLSA), mailDomainUnsigned, mx)
		if res.Status != "warn" || res.DNSSECValidated || len(res.SecureFor) != 0 {
			t.Fatalf("status=%q DNSSECValidated=%v SecureFor=%v", res.Status, res.DNSSECValidated, res.SecureFor)
		}
		if !hasIssue(res.Issues, issueNoDNSSEC) {
			t.Fatalf("issues=%v", res.Issues)
		}
		// Nothing validates here. A per-host line would add nothing.
		if hasIssue(res.Issues, "is not DNSSEC-validated (answer without the AD bit)") {
			t.Fatalf("issues=%v", res.Issues)
		}
	})

	// §2.2.1: with an insecure MX RRset a sender may still use the secure TLSA of the host.
	t.Run("unsigned mail domain, TLSA signed by the provider", func(t *testing.T) {
		res := checkAD(t, newMockDNS().addTLSA(owner, adTLSA), mailDomainUnsigned, mx)
		if res.Status != "warn" || res.DNSSECValidated {
			t.Fatalf("status=%q DNSSECValidated=%v, want warn and false", res.Status, res.DNSSECValidated)
		}
		if len(res.SecureFor) != 1 || res.SecureFor[0] != mx {
			t.Fatalf("SecureFor=%v", res.SecureFor)
		}
		if res.Message != messageInsecureMX || !hasIssue(res.Issues, issueInsecureMX) {
			t.Fatalf("message=%q issues=%v", res.Message, res.Issues)
		}
		if hasIssue(res.Issues, "provide no security benefit") {
			t.Fatalf("the TLSA records are validated and usable: %v", res.Issues)
		}
	})

	t.Run("signed mail domain, signed TLSA", func(t *testing.T) {
		res := checkAD(t, newMockDNS().addTLSA(owner, adTLSA), mailDomainValidated, mx)
		if res.Status != "pass" || !res.DNSSECValidated || res.Message != messageValidated {
			t.Fatalf("status=%q DNSSECValidated=%v message=%q", res.Status, res.DNSSECValidated, res.Message)
		}
		if len(res.Issues) != 0 {
			t.Fatalf("issues=%v", res.Issues)
		}
	})

	t.Run("signed mail domain, one of two hosts in an unsigned zone", func(t *testing.T) {
		const other = "mx.unsigned.example"
		dns := newMockDNS().addTLSA(owner, adTLSA).addInsecureTLSA("_25._tcp."+other, adTLSA)
		res := checkAD(t, dns, mailDomainValidated, mx, other)
		if res.Status != "warn" || res.DNSSECValidated {
			t.Fatalf("status=%q DNSSECValidated=%v", res.Status, res.DNSSECValidated)
		}
		if len(res.SecureFor) != 1 || res.SecureFor[0] != mx {
			t.Fatalf("SecureFor=%v", res.SecureFor)
		}
		if res.Message != messageSomeHostsValid {
			t.Fatalf("message=%q", res.Message)
		}
		if !hasIssue(res.Issues, InsecureTLSAIssue(other)) || hasIssue(res.Issues, InsecureTLSAIssue(mx)) {
			t.Fatalf("issues=%v", res.Issues)
		}
		if hasIssue(res.Issues, "provide no security benefit") {
			t.Fatalf("one host is validated: %v", res.Issues)
		}
	})

	t.Run("partial coverage keeps its own message", func(t *testing.T) {
		res := checkAD(t, newMockDNS().addTLSA(owner, adTLSA), mailDomainValidated, mx, "mx2.provider.example")
		if res.Status != "warn" || res.MXCovered {
			t.Fatalf("status=%q MXCovered=%v", res.Status, res.MXCovered)
		}
		if !strings.Contains(res.Message, "some but not all MX hosts") {
			t.Fatalf("message=%q", res.Message)
		}
		// Every advertised TLSA answer is validated, and so is the mail domain.
		if !res.DNSSECValidated {
			t.Fatal("DNSSECValidated=false")
		}
	})

	t.Run("DNSSEC of the mail domain not measured", func(t *testing.T) {
		res := checkAD(t, newMockDNS().addTLSA(owner, adTLSA), &report.DNSSECResult{Unmeasured: true}, mx)
		if res.DNSSECValidated || res.Status != "warn" {
			t.Fatalf("status=%q DNSSECValidated=%v", res.Status, res.DNSSECValidated)
		}
		if hasIssue(res.Issues, issueInsecureMX) || res.Message == messageInsecureMX {
			t.Fatalf("an unmeasured DNSSEC check says nothing about the MX records: %q %v", res.Message, res.Issues)
		}
	})
}

// The AD bit of the alias counts too: a secure TLSA RRset behind an insecure CNAME is not secure.
func TestTLSAThroughCNAMENeedsASecureAlias(t *testing.T) {
	const mx = "mx.example.com"
	owner := "_25._tcp." + mx
	target := "_dane.provider.example"

	secure := newMockDNS().addCNAME(owner, target).addTLSA(target, adTLSA)
	if res := checkAD(t, secure, mailDomainValidated, mx); res.Status != "pass" || len(res.SecureFor) != 1 {
		t.Fatalf("secure alias: status=%q SecureFor=%v", res.Status, res.SecureFor)
	}

	insecureAlias := newMockDNS().
		set(owner, qtypeCNAME, QueryResult{RRs: []RR{{Data: target}}}).
		addTLSA(target, adTLSA)
	res := checkAD(t, insecureAlias, mailDomainValidated, mx)
	if res.Status != "warn" || len(res.SecureFor) != 0 || res.DNSSECValidated {
		t.Fatalf("insecure alias: status=%q SecureFor=%v DNSSECValidated=%v", res.Status, res.SecureFor, res.DNSSECValidated)
	}
}

// A resolver that does not report AD gives no per-host verdict. The mail domain's
// DNSSEC status then stands in, as it did before the AD bit was read.
func TestResolverWithoutADKeepsMailDomainRule(t *testing.T) {
	const mx = "mx.example.com"
	noAD := func() *mockDNS {
		return newMockDNS().set("_25._tcp."+mx, qtypeTLSA, QueryResult{RRs: []RR{{Data: adTLSA}}, ADUnavailable: true})
	}
	res := checkAD(t, noAD(), mailDomainValidated, mx)
	if res.TLSAADChecked || res.SecureFor != nil {
		t.Fatalf("TLSAADChecked=%v SecureFor=%v", res.TLSAADChecked, res.SecureFor)
	}
	if res.Status != "pass" || !res.DNSSECValidated {
		t.Fatalf("status=%q DNSSECValidated=%v", res.Status, res.DNSSECValidated)
	}
	res = checkAD(t, noAD(), mailDomainUnsigned, mx)
	if res.Status != "warn" || res.DNSSECValidated || res.Message != messageNotValidated {
		t.Fatalf("status=%q DNSSECValidated=%v message=%q", res.Status, res.DNSSECValidated, res.Message)
	}

	// One answer without AD information is enough to drop the per-host verdict.
	mixed := newMockDNS().
		addTLSA("_25._tcp.mx1.example.com", adTLSA).
		set("_25._tcp.mx2.example.com", qtypeTLSA, QueryResult{RRs: []RR{{Data: adTLSA}}, ADUnavailable: true})
	res = checkAD(t, mixed, mailDomainValidated, "mx1.example.com", "mx2.example.com")
	if res.TLSAADChecked || res.SecureFor != nil {
		t.Fatalf("mixed: TLSAADChecked=%v SecureFor=%v", res.TLSAADChecked, res.SecureFor)
	}
}

// A certificate mismatch fails the check only when senders must apply the TLSA records.
func TestLiveMismatchNeedsValidatedTLSA(t *testing.T) {
	now := time.Now()
	ca, caKey := mintCA(t, now)
	published := mintLeafCert(t, ca, caKey, []string{"mx.example.com"}, now.Add(-time.Hour), now.Add(24*time.Hour))
	presented := mintLeafCert(t, ca, caKey, []string{"mx.example.com"}, now.Add(-time.Hour), now.Add(24*time.Hour))
	raw := "3 1 1 " + assocHex(t, published, selectorSPKI, matchSHA256)
	live := []LiveMX{{
		Name: "mx.example.com", Probed: true, Certs: []*x509.Certificate{presented},
		Rec: report.MXTLSHost{Reachable: true, STARTTLS: report.MXTLSSTARTTLSOffered},
	}}

	insecure := checkAD(t, newMockDNS().addInsecureTLSA("_25._tcp.mx.example.com", raw), mailDomainValidated, "mx.example.com")
	ApplyLive(&insecure, "example.com", live, now)
	if insecure.Status != "warn" || insecure.LiveBreaksDelivery() {
		t.Fatalf("unvalidated TLSA: status=%q breaks=%v", insecure.Status, insecure.LiveBreaksDelivery())
	}
	if insecure.Hosts[0].Live != report.DANELiveMismatch {
		t.Fatalf("the observation is still recorded: %+v", insecure.Hosts)
	}

	validated := checkAD(t, newMockDNS().addTLSA("_25._tcp.mx.example.com", raw), mailDomainValidated, "mx.example.com")
	ApplyLive(&validated, "example.com", live, now)
	if validated.Status != "fail" || !validated.LiveBreaksDelivery() {
		t.Fatalf("validated TLSA: status=%q breaks=%v", validated.Status, validated.LiveBreaksDelivery())
	}
}

// Every sentence the AD rule adds has a copy code, so a caller can show it
// in the reader's language.
func TestADFindingsHaveCopyCodes(t *testing.T) {
	const mx, other = "mx.provider.example", "mx.unsigned.example"
	results := []report.DANEResult{
		checkAD(t, newMockDNS().addInsecureTLSA("_25._tcp."+mx, adTLSA), mailDomainValidated, mx),
		checkAD(t, newMockDNS().addInsecureTLSA("_25._tcp."+mx, adTLSA), mailDomainUnsigned, mx),
		checkAD(t, newMockDNS().addTLSA("_25._tcp."+mx, adTLSA), mailDomainUnsigned, mx),
		checkAD(t, newMockDNS().addTLSA("_25._tcp."+mx, adTLSA), mailDomainValidated, mx),
		checkAD(t, newMockDNS().addTLSA("_25._tcp."+mx, adTLSA).addInsecureTLSA("_25._tcp."+other, adTLSA), mailDomainValidated, mx, other),
	}
	for i := range results {
		res := &results[i]
		rep := report.Report{DANE: res}
		report.AttachCopyRefs(&rep)
		if res.MessageRef == nil || res.MessageRef.Code == "" {
			t.Errorf("message without a code: %q", res.Message)
		}
		for j, issue := range res.Issues {
			if res.IssueRefs[j].Code == "" {
				t.Errorf("issue without a code: %q", issue)
			}
		}
	}
}

// RFC 7672 §2.2.1: with validated TLSA behind unvalidated MX records a sender may
// use DANE and is not required to. A certificate that does not match is reported
// as a finding. Status and points stay as they are.
func TestLiveMismatchBehindUnvalidatedMXIsAFinding(t *testing.T) {
	now := time.Now()
	ca, caKey := mintCA(t, now)
	published := mintLeafCert(t, ca, caKey, []string{"mx.provider.example"}, now.Add(-time.Hour), now.Add(24*time.Hour))
	presented := mintLeafCert(t, ca, caKey, []string{"mx.provider.example"}, now.Add(-time.Hour), now.Add(24*time.Hour))
	raw := "3 1 1 " + assocHex(t, published, selectorSPKI, matchSHA256)
	const mx = "mx.provider.example"
	owner := "_25._tcp." + mx
	mismatch := []LiveMX{{Name: mx, Probed: true, Certs: []*x509.Certificate{presented}, Rec: report.MXTLSHost{Reachable: true, STARTTLS: report.MXTLSSTARTTLSOffered}}}
	plaintext := []LiveMX{{Name: mx, Probed: true, Rec: report.MXTLSHost{Reachable: true, STARTTLS: report.MXTLSSTARTTLSPlain, Error: report.MXTLSErrNoSTARTTLS}}}
	matching := []LiveMX{{Name: mx, Probed: true, Certs: []*x509.Certificate{published}, Rec: report.MXTLSHost{Reachable: true, STARTTLS: report.MXTLSSTARTTLSOffered}}}

	t.Run("mismatch", func(t *testing.T) {
		res := checkAD(t, newMockDNS().addTLSA(owner, raw), mailDomainUnsigned, mx)
		ApplyLive(&res, "example.com", mismatch, now)
		if res.Status != "warn" || res.LiveBreaksDelivery() {
			t.Fatalf("status=%q breaks=%v, want warn and false", res.Status, res.LiveBreaksDelivery())
		}
		if res.Message != messageInsecureMX {
			t.Fatalf("message=%q", res.Message)
		}
		if !hasIssue(res.Issues, LiveMismatchInsecureMXIssue(mx)) {
			t.Fatalf("issues=%v", res.Issues)
		}
		if hasIssue(res.Issues, daneLiveIssue) {
			t.Fatalf("the failing sentence belongs to a fully validated setup: %v", res.Issues)
		}
		if res.Hosts[0].Live != report.DANELiveMismatch {
			t.Fatalf("hosts=%+v", res.Hosts)
		}
	})

	t.Run("no STARTTLS", func(t *testing.T) {
		res := checkAD(t, newMockDNS().addTLSA(owner, raw), mailDomainUnsigned, mx)
		ApplyLive(&res, "example.com", plaintext, now)
		if res.Status != "warn" || res.LiveBreaksDelivery() || !hasIssue(res.Issues, LivePlaintextInsecureMXIssue(mx)) {
			t.Fatalf("status=%q breaks=%v issues=%v", res.Status, res.LiveBreaksDelivery(), res.Issues)
		}
	})

	t.Run("matching certificate adds nothing", func(t *testing.T) {
		res := checkAD(t, newMockDNS().addTLSA(owner, raw), mailDomainUnsigned, mx)
		before := len(res.Issues)
		ApplyLive(&res, "example.com", matching, now)
		if len(res.Issues) != before || res.Hosts[0].Live != report.DANELiveMatch {
			t.Fatalf("issues=%v hosts=%+v", res.Issues, res.Hosts)
		}
	})

	// An unvalidated TLSA answer is used by no sender. Nothing to report beyond the host row.
	t.Run("unvalidated TLSA answer", func(t *testing.T) {
		res := checkAD(t, newMockDNS().addInsecureTLSA(owner, raw), mailDomainUnsigned, mx)
		ApplyLive(&res, "example.com", mismatch, now)
		if hasIssue(res.Issues, "refuses delivery to this host") {
			t.Fatalf("issues=%v", res.Issues)
		}
	})

	// A result without per-host AD information keeps the behavior it had.
	t.Run("resolver without AD", func(t *testing.T) {
		noAD := newMockDNS().set(owner, qtypeTLSA, QueryResult{RRs: []RR{{Data: raw}}, ADUnavailable: true})
		res := checkAD(t, noAD, mailDomainUnsigned, mx)
		ApplyLive(&res, "example.com", mismatch, now)
		if hasIssue(res.Issues, "refuses delivery to this host") || res.Status != "warn" {
			t.Fatalf("status=%q issues=%v", res.Status, res.Issues)
		}
	})

	// Every sentence carries a copy code.
	res := checkAD(t, newMockDNS().addTLSA(owner, raw), mailDomainUnsigned, mx)
	ApplyLive(&res, "example.com", mismatch, now)
	ApplyLive(&res, "example.com", plaintext, now)
	rep := report.Report{DANE: &res}
	report.AttachCopyRefs(&rep)
	for i, issue := range res.Issues {
		if res.IssueRefs[i].Code == "" {
			t.Errorf("issue without a code: %q", issue)
		}
	}
}
