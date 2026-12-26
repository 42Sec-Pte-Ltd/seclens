package rfc6376

import (
	"context"
	"slices"
	"strings"
	"testing"

	"seclens/internal/assessor/testutil"
	"seclens/internal/report"
)

// The two lists together are the former single list.
func TestSelectorListsSplitTheOldList(t *testing.T) {
	old := strings.Fields(`default dkim dkim1 dkim2 selector1 selector2 s1 s2 s1024 k1 k2 k3 mail email smtp sig sig1
		key key1 admin 163 sm topd 2023 2024 2025 2026 google office365 o365 ms protection onmicrosoft cf-bounce
		sendgrid mandrill mailgun amazonses ses aws postmark sparkpost mailchimp mandrillapp klaviyo
		sendinblue brevo brevo1 brevo2 smtpapi mesmtp mte1 mte2 mailjet elasticemail sendpulse getresponse aweber
		hubspot hs1 hs2 pardot marketo eloqua exacttarget sfmc constantcontact ctct1 ctct2 zendesk1 zendesk2
		everlytickey1 everlytickey2 pdk1 pdk2 zoho protonmail protonmail2 protonmail3 pm spacemail litesrv zmail
		mxvault afrihost exmail fm1 fm2 fm3 km1 km2 alibaba alimail aliyun baidu tencent qq netease sina sohu
		naver daum kakao rakuten prod mta mx mimecast proofpoint barracuda forcepoint symantec trendmicro`)
	got := append(slices.Clone(commonDKIMSelectors), rareDKIMSelectors...)
	slices.Sort(old)
	slices.Sort(got)
	if len(slices.Compact(slices.Clone(got))) != len(got) {
		t.Fatal("a selector is listed twice")
	}
	if !slices.Equal(got, old) {
		t.Fatalf("lists=%v\nold=%v", got, old)
	}
}

func checkWith(dns *countDNS, mx ...string) report.DKIMResult {
	return Check(context.Background(), Request{Domain: "example.com", MXHosts: mx}, Deps{DNS: dns, Gate: testutil.AllowGate{}})
}

func asked(dns *countDNS, selector string) bool {
	return slices.Contains(dns.asked, dkimTXTName(selector, "example.com"))
}

func TestRareSelectorsAreTheSecondStage(t *testing.T) {
	first, second := dkimSelectorStages("example.com", nil)
	rare := dkimTXTName("zoho", "example.com")
	for name, tc := range map[string]struct {
		common string // record at "default"
		asked  bool
	}{
		"nothing in stage one": {"", true},
		"scoring key":          {matrixProdKey, false},
		"revoked key":          {"v=DKIM1; k=rsa; p=", true},
		"test key":             {matrixProdKey + "; t=y", true},
		"weak key":             {"v=DKIM1; k=rsa; p=MFwwDQYJKoZIhvcNAQEBBQADSwAwSAJBAKj34GkxFhD90vcNLYLInFEX6Ppy1tPf9Cnzj4p4WGeKLs1Pt8QuKUpRKfFLfRYC9AIKjbJTWit+CqvjWYzvQwECAwEAAQ==", true},
	} {
		t.Run(name, func(t *testing.T) {
			dns := &countDNS{records: map[string]string{rare: matrixProdKey}}
			if tc.common != "" {
				dns.records[dkimTXTName("default", "example.com")] = tc.common
			}
			res := checkWith(dns)
			if asked(dns, "zoho") != tc.asked || slices.Contains(res.SelectorsFound, "zoho") != tc.asked {
				t.Fatalf("asked=%v found=%v", asked(dns, "zoho"), res.SelectorsFound)
			}
			want := len(first)
			if tc.asked {
				want += len(second)
			}
			if res.SelectorsProbed != want {
				t.Fatalf("SelectorsProbed=%d, want %d", res.SelectorsProbed, want)
			}
			// Probe order: the first stage comes before the second.
			if tc.common != "" && tc.asked && !slices.Equal(res.SelectorsFound, []string{"default", "zoho"}) {
				t.Fatalf("found=%v", res.SelectorsFound)
			}
		})
	}
}

func TestMXNamedRareSelectorIsInTheFirstStage(t *testing.T) {
	mx := "mx.zoho.com"
	first, second := dkimSelectorStages("example.com", []string{mx})
	if !slices.Contains(first, "zoho") || slices.Contains(second, "zoho") {
		t.Fatalf("first=%v", first)
	}
	dns := &countDNS{records: map[string]string{dkimTXTName("zoho", "example.com"): matrixProdKey}}
	if res := checkWith(dns, mx); res.SelectorsProbed != len(first) || asked(dns, "163") {
		t.Fatalf("probed=%d, want %d", res.SelectorsProbed, len(first))
	}
}
