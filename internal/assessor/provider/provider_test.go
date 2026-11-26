package provider

import (
	"reflect"
	"strings"
	"testing"

	"seclens/internal/report"
)

func TestHostMatchesLabelBoundaries(t *testing.T) {
	cases := []struct {
		name, pattern string
		want          bool
	}{
		{"aspmx.l.google.com", "google.com", true},
		{"google.com", "google.com", true},
		{"evilgoogle.com", "google.com", false},
		{"google.com.attacker.example", "google.com", false},
		{"xgoogle.com.", "google.com", false},
		{"com", "google.com", false},
		{"ns-12.awsdns-34.org", "awsdns-#.org", true},
		{"ns-12.awsdns-.org", "awsdns-#.org", false},
		{"ns-12.awsdns-x1.org", "awsdns-#.org", false},
		{"ns-12.awsdns-34.org.attacker.example", "awsdns-#.org", false},
		{"awsdns-34.org", "awsdns-#.org", true},
	}
	for _, c := range cases {
		if got := hostMatches(c.name, c.pattern); got != c.want {
			t.Errorf("hostMatches(%q,%q)=%v want %v", c.name, c.pattern, got, c.want)
		}
	}
}

func TestAttributeHostileLookalikes(t *testing.T) {
	r := &report.Report{
		Domain: "example.com",
		MXs: []report.MXRecord{
			{Host: "mail.evilgoogle.com"},
			{Host: "aspmx.l.google.com.attacker.example"},
			{Host: "mail.protection.outlook.com.example.net"},
		},
		SPF:         &report.SPFResult{Includes: []string{"notamazonses.com", "amazonses.com.example.org"}},
		Nameservers: []string{"ns.cloudflare.com.example.net", "evilns.cloudflare.com"},
	}
	res := Attribute(r)
	if len(res.Inbound)+len(res.Senders)+len(res.Reporting)+len(res.DNSHosting) != 0 {
		t.Fatalf("expected no matches, got %+v", res)
	}
	if res.Message != "No providers identified" {
		t.Errorf("message %q", res.Message)
	}
}

func fullReport() *report.Report {
	return &report.Report{
		Domain: "example.com",
		MXs:    []report.MXRecord{{Host: "ASPMX.L.GOOGLE.COM."}, {Host: "alt1.aspmx.l.google.com"}},
		Nameservers: []string{
			"ns-1.awsdns-01.com.", "ns-2.awsdns-02.net", "dns1.p01.nsone.net",
		},
		SPF: &report.SPFResult{
			Includes:       []string{"_spf.google.com", "amazonses.com", "example.com"},
			RedirectTarget: "spf.mailjet.com",
			SPFChain:       []report.SPFChainEntry{{Domain: "example.com"}, {Domain: "_spf.google.com"}},
			IncludedRaws:   map[string]string{"sendgrid.net": "v=spf1 -all"},
		},
		DKIM: &report.DKIMResult{
			SelectorsFound: []string{"google", "unknownsel"},
			RawRecords:     map[string]string{"fm1": "v=DKIM1", "scph0123._domainkey.example.com": "v=DKIM1"},
		},
		DMARC:  &report.DMARCResult{RUA: []string{"mailto:abc@ag.dmarcian.com!10m", "https://dmarc.cloudflare.com/x"}, RUF: []string{"mailto:f@easydmarc.com"}},
		TLSRPT: &report.TLSRPTResult{RUA: []string{"mailto:t@uriports.com"}},
	}
}

func ids(ms []report.ProviderMatch) []string {
	var out []string
	for _, m := range ms {
		out = append(out, m.ID+"/"+m.Source)
	}
	return out
}

func TestAttributeSources(t *testing.T) {
	r := fullReport()
	res := Attribute(r)
	check := func(label string, got, want []string) {
		t.Helper()
		if !reflect.DeepEqual(got, want) {
			t.Errorf("%s = %v want %v", label, got, want)
		}
	}
	check("inbound", ids(res.Inbound), []string{"google-workspace/mx"})
	check("senders", ids(res.Senders), []string{
		"amazon-ses/spf", "fastmail/dkim", "google-workspace/dkim", "google-workspace/spf",
		"mailjet/spf", "sendgrid/spf", "sparkpost/dkim",
	})
	check("reporting", ids(res.Reporting), []string{
		"cloudflare-dmarc/dmarc-rua", "dmarcian/dmarc-rua", "easydmarc/dmarc-ruf", "uriports/tlsrpt-rua",
	})
	check("dns", ids(res.DNSHosting), []string{"aws-route-53/ns", "ns1/ns"})

	if got := res.Inbound[0].Evidence; !reflect.DeepEqual(got, []string{"alt1.aspmx.l.google.com", "aspmx.l.google.com"}) {
		t.Errorf("mx evidence %v", got)
	}
	if res.Status != "info" || res.Message != "Inbound mail via Google Workspace" {
		t.Errorf("status/message %q %q", res.Status, res.Message)
	}
	for _, m := range res.Reporting {
		if m.ID == "dmarcian" && !reflect.DeepEqual(m.Evidence, []string{"ag.dmarcian.com"}) {
			t.Errorf("rua evidence %v", m.Evidence)
		}
	}
}

func TestAttributeCategories(t *testing.T) {
	res := Attribute(fullReport())
	want := map[string]string{
		"google-workspace": "mailbox", "amazon-ses": "esp", "dmarcian": "dmarc-reporting", "aws-route-53": "dns-hosting",
	}
	all := append(append(append(res.Inbound, res.Senders...), res.Reporting...), res.DNSHosting...)
	for _, m := range all {
		if c, ok := want[m.ID]; ok && m.Category != c {
			t.Errorf("%s category %q want %q", m.ID, m.Category, c)
		}
	}
	gw := Attribute(&report.Report{MXs: []report.MXRecord{{Host: "mx1.example-1.pphosted.com"}}})
	if len(gw.Inbound) != 1 || gw.Inbound[0].Category != "gateway" {
		t.Errorf("gateway not matched: %+v", gw.Inbound)
	}
}

func TestAttributeNilAndEmpty(t *testing.T) {
	for name, r := range map[string]*report.Report{
		"nil": nil, "empty": {}, "empty-results": {SPF: &report.SPFResult{}, DKIM: &report.DKIMResult{}, DMARC: &report.DMARCResult{}, TLSRPT: &report.TLSRPTResult{}},
	} {
		res := Attribute(r)
		if res.Status != "info" || res.Message != "No providers identified" || len(res.Findings) != 0 {
			t.Errorf("%s: %+v", name, res)
		}
		if len(res.Inbound)+len(res.Senders)+len(res.Reporting)+len(res.DNSHosting) != 0 {
			t.Errorf("%s: unexpected matches", name)
		}
	}
}

func TestAttributeMalformedInput(t *testing.T) {
	r := &report.Report{
		MXs:   []report.MXRecord{{Host: ""}, {Host: ".."}, {Host: "a b.google.com"}, {Host: strings.Repeat("a", 300) + ".google.com"}},
		DMARC: &report.DMARCResult{RUA: []string{"", "mailto:", "mailto:nodomain", "ftp://x@dmarcian.com", "https://", "mailto:@"}},
	}
	res := Attribute(r)
	if res.Message != "No providers identified" {
		t.Errorf("message %q", res.Message)
	}
}

func TestReportDomain(t *testing.T) {
	cases := map[string]string{
		"mailto:a@dmarcian.com":                   "dmarcian.com",
		"MAILTO:A@Dmarcian.com.":                  "dmarcian.com",
		"mailto:a@dmarcian.com!10m":               "dmarcian.com",
		"mailto:a@dmarcian.com?subject=x":         "dmarcian.com",
		"https://u:p@Dmarc.Example.com:8443/x!1m": "dmarc.example.com",
		"https://host.example.com!10m":            "host.example.com",
	}
	for in, want := range cases {
		if got, ok := reportDomain(in); !ok || got != want {
			t.Errorf("reportDomain(%q)=%q,%v want %q", in, got, ok, want)
		}
	}
	if _, ok := reportDomain("http://x.example.com"); ok {
		t.Error("http accepted")
	}
}

func TestAttributeDeterministicAndPure(t *testing.T) {
	r := fullReport()
	before := reflect.ValueOf(*fullReport()).Interface()
	a := Attribute(r)
	b := Attribute(r)
	if !reflect.DeepEqual(a, b) {
		t.Fatal("two runs differ")
	}
	if !reflect.DeepEqual(*r, before) {
		t.Fatal("report modified")
	}
}

func TestEvidenceCap(t *testing.T) {
	r := &report.Report{}
	for i := 0; i < 20; i++ {
		r.MXs = append(r.MXs, report.MXRecord{Host: "h" + string(rune('a'+i)) + ".mimecast.com"})
	}
	res := Attribute(r)
	if len(res.Inbound) != 1 || len(res.Inbound[0].Evidence) != maxEvidence {
		t.Fatalf("%+v", res.Inbound)
	}
}

func TestSelfDomainNotAttributed(t *testing.T) {
	r := &report.Report{Domain: "amazonses.com", SPF: &report.SPFResult{SPFChain: []report.SPFChainEntry{{Domain: "amazonses.com"}}}}
	if res := Attribute(r); len(res.Senders) != 0 {
		t.Errorf("%+v", res.Senders)
	}
}

func TestFindings(t *testing.T) {
	split := Attribute(&report.Report{MXs: []report.MXRecord{{Host: "aspmx.l.google.com"}, {Host: "a.mail.protection.outlook.com"}}})
	if len(split.Findings) != 1 || split.Findings[0] != "Inbound mail is split across more than one mailbox provider: Google Workspace, Microsoft 365." {
		t.Errorf("split: %v", split.Findings)
	}
	gw := Attribute(&report.Report{
		MXs: []report.MXRecord{{Host: "mx1.x.pphosted.com"}},
		SPF: &report.SPFResult{Includes: []string{"spf.protection.outlook.com"}},
	})
	want := "Inbound mail is received by a secure email gateway (Proofpoint) and SPF authorises a mailbox provider (Microsoft 365)."
	if len(gw.Findings) != 1 || gw.Findings[0] != want {
		t.Errorf("gateway: %v", gw.Findings)
	}
	if gw.Message != "Inbound mail via Proofpoint" {
		t.Errorf("message %q", gw.Message)
	}
	none := Attribute(&report.Report{MXs: []report.MXRecord{{Host: "mx1.x.pphosted.com"}}})
	if len(none.Findings) != 0 {
		t.Errorf("unexpected: %v", none.Findings)
	}
}

func TestMessages(t *testing.T) {
	one := Attribute(&report.Report{Nameservers: []string{"a.ns.cloudflare.com"}})
	if one.Message != "1 provider identified" {
		t.Errorf("%q", one.Message)
	}
	two := Attribute(&report.Report{Nameservers: []string{"a.ns.cloudflare.com"}, SPF: &report.SPFResult{Includes: []string{"amazonses.com"}}})
	if two.Message != "2 providers identified" {
		t.Errorf("%q", two.Message)
	}
}

func TestCatalogSelfCheck(t *testing.T) {
	publicSuffix := map[string]bool{"co.uk": true, "com.au": true, "com.cn": true, "co.jp": true, "org.uk": true, "com.br": true, "net.au": true}
	ids := map[string]bool{}
	checkPattern := func(id, p string) {
		t.Helper()
		if p == "" || p != strings.ToLower(p) || strings.HasPrefix(p, ".") || strings.HasSuffix(p, ".") || strings.ContainsAny(p, " *") {
			t.Errorf("%s: bad pattern %q", id, p)
		}
		if !strings.Contains(p, ".") || publicSuffix[p] {
			t.Errorf("%s: pattern %q is a bare public suffix", id, p)
		}
		for _, l := range strings.Split(p, ".") {
			if i := strings.Index(l, "#"); i >= 0 && i != len(l)-1 {
				t.Errorf("%s: misplaced # in %q", id, p)
			}
		}
	}
	for _, e := range catalog {
		if e.ID == "" || e.ID != strings.ToLower(e.ID) || strings.ContainsAny(e.ID, " _.") {
			t.Errorf("bad id %q", e.ID)
		}
		if ids[e.ID] {
			t.Errorf("duplicate id %q", e.ID)
		}
		ids[e.ID] = true
		if strings.TrimSpace(e.Name) == "" {
			t.Errorf("%s: empty name", e.ID)
		}
		if !categories[e.Category] {
			t.Errorf("%s: unknown category %q", e.ID, e.Category)
		}
		n := len(e.MX) + len(e.SPF) + len(e.Report) + len(e.NS) + len(e.DKIM) + len(e.DKIMPrefix)
		if n == 0 {
			t.Errorf("%s: no match rules", e.ID)
		}
		for _, list := range [][]string{e.MX, e.SPF, e.Report, e.NS} {
			for _, p := range list {
				checkPattern(e.ID, p)
			}
		}
		for _, s := range append(append([]string{}, e.DKIM...), e.DKIMPrefix...) {
			if s == "" || s != strings.ToLower(s) || strings.ContainsAny(s, ". ") {
				t.Errorf("%s: bad selector %q", e.ID, s)
			}
		}
	}
}

// include:secureserver.net is GoDaddy's general sending include. It must not
// be read as proof of a GoDaddy mailbox behind a gateway.
func TestGoDaddySPFIsNotAMailboxSignal(t *testing.T) {
	res := Attribute(&report.Report{
		MXs: []report.MXRecord{{Host: "mx1.x.pphosted.com"}},
		SPF: &report.SPFResult{Includes: []string{"secureserver.net"}},
	})
	if len(res.Findings) != 0 {
		t.Fatalf("findings: %v", res.Findings)
	}
	if len(res.Senders) != 1 || res.Senders[0].ID != "godaddy-outbound" || res.Senders[0].Category != "esp" {
		t.Fatalf("senders: %+v", res.Senders)
	}
	mbox := Attribute(&report.Report{MXs: []report.MXRecord{{Host: "smtp.secureserver.net"}}})
	if len(mbox.Inbound) != 1 || mbox.Inbound[0].ID != "godaddy-email" {
		t.Fatalf("inbound: %+v", mbox.Inbound)
	}
}

// Name-server patterns under a parent that also carries customer host names
// must match only the provider's own name servers.
func TestNameServerPatternsAreNarrow(t *testing.T) {
	cases := map[string]string{
		"ns1.linode.com":                  "linode-dns",
		"li123-45.members.linode.com":     "",
		"dns10.ovh.net":                   "ovh-dns",
		"vps-1a2b3c.vps.ovh.net":          "",
		"hydrogen.ns.hetzner.com":         "hetzner-dns",
		"www.hetzner.com":                 "",
		"ns2.he.net":                      "hurricane-electric-dns",
		"tunnel.he.net":                   "",
		"mxa.global.cf-emailsecurity.net": "",
	}
	for host, want := range cases {
		res := Attribute(&report.Report{Nameservers: []string{host}})
		got := ""
		if len(res.DNSHosting) > 0 {
			got = res.DNSHosting[0].ID
		}
		if got != want {
			t.Errorf("NS %s attributed to %q, want %q", host, got, want)
		}
	}
}
