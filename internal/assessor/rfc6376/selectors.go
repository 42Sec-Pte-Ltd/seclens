package rfc6376

import (
	"fmt"
	"strings"
	"time"
)

// Common DKIM selectors seen in the wild (expand as needed). They are always asked.
var commonDKIMSelectors = []string{
	// Generic / common
	"default", "dkim", "dkim1", "dkim2", "selector1", "selector2",
	"s1", "s2", "s1024", "k1", "k2", "k3", "mail", "email", "smtp", "sig", "sig1",
	"key", "key1", "sm",
	// Year-based (custom setups)
	"2025", "2026",
	// Google / Microsoft
	"google", "ms",
	// Cloudflare hosted email (Email Service): fixed selector, independent of the apex MX
	"cf-bounce",
	// Transactional ESPs
	"mandrill", "mailgun", "ses",
	"mailchimp", "mandrillapp",
	"brevo1", "brevo2", "smtpapi", "mte1", "mte2",
	"mailjet",
	"hs1", "hs2", "pardot",
	"ctct1", "ctct2", "zendesk1", "zendesk2",
	"everlytickey1", "everlytickey2", "pdk1", "pdk2",
	// Mailbox providers
	"protonmail", "protonmail2", "protonmail3", "pm",
	"spacemail", "litesrv", "zmail",
	"fm1", "fm2", "fm3", "km1", "km2",
	// Security / hosting / misc
	"prod", "mta", "mx", "proofpoint",
}

// rareDKIMSelectors had no or hardly any hit in a sample of 486 mail domains. They
// are asked only when the other selectors show no key that scores. A selector that
// an MX rule names is asked with the first ones all the same.
var rareDKIMSelectors = []string{
	"admin", "163", "topd", "2023", "2024", "office365", "o365", "protection", "onmicrosoft", "sendgrid",
	"amazonses", "aws", "postmark", "sparkpost", "klaviyo", "sendinblue", "brevo", "mesmtp", "elasticemail", "sendpulse",
	"getresponse", "aweber", "hubspot", "marketo", "eloqua", "exacttarget", "sfmc", "constantcontact", "zoho", "mxvault",
	"afrihost", "exmail", "alibaba", "alimail", "aliyun", "baidu", "tencent", "qq", "netease", "sina",
	"sohu", "naver", "daum", "kakao", "rakuten", "mimecast", "barracuda", "forcepoint", "symantec", "trendmicro",
}

// dkimProviderRule maps MX host patterns to provider-specific DKIM selectors.
// Rules are evaluated in order; all matching rules for each MX host contribute selectors.
type dkimProviderRule struct {
	mxKeywords []string
	selectors  []string
	extra      func() []string // optional dynamic selectors (e.g. Cloudflare cf{year}-1)
}

// dkimMXProviderRules — most specific / highest-signal rules first.
// MX host matching is substring-based on the lowered FQDN (e.g. route1.mx.cloudflare.net).
var dkimMXProviderRules = []dkimProviderRule{
	// Cloudflare Email Routing / Sending
	{mxKeywords: []string{"mx.cloudflare.net"}, selectors: []string{"cf-bounce"}, extra: cloudflareEmailRoutingDKIMSelectors},
	// Google Workspace
	{mxKeywords: []string{"aspmx.l.google.com", "googlemail.com", "smtp.google.com"}, selectors: []string{"google", "selector1", "selector2"}},
	// Microsoft 365 / Outlook
	{mxKeywords: []string{"protection.outlook.com", "mail.protection.outlook.com", "onmicrosoft.com"}, selectors: []string{"selector1", "selector2", "s1", "s2", "office365", "o365"}},
	// Proton Mail
	{mxKeywords: []string{"protonmail.ch", "mail.protonmail.ch"}, selectors: []string{"protonmail", "protonmail2", "protonmail3", "pm"}},
	// Zoho Mail
	{mxKeywords: []string{"zoho.com", "zohomail.com", "mx.zoho.com"}, selectors: []string{"zoho", "zmail"}},
	// Fastmail
	{mxKeywords: []string{"messagingengine.com", "messagingengine.net"}, selectors: []string{"fm1", "fm2", "fm3"}},
	// Apple iCloud
	{mxKeywords: []string{"mx.icloud.com", "icloud.com"}, selectors: []string{"default", "mail", "email"}},
	// Yahoo
	{mxKeywords: []string{"yahoodns.net", "yahoo.com"}, selectors: []string{"default", "s1", "s2"}},
	// Yandex
	{mxKeywords: []string{"yandex.net", "yandex.ru"}, selectors: []string{"mail", "default"}},
	// Security gateways
	{mxKeywords: []string{"mimecast.com", "mimecast-offshore.com"}, selectors: []string{"mimecast", "selector1", "selector2"}},
	{mxKeywords: []string{"pphosted.com", "proofpoint.com"}, selectors: []string{"proofpoint", "selector1", "selector2"}},
	{mxKeywords: []string{"barracudanetworks.com", "ess.barracuda.com"}, selectors: []string{"barracuda", "selector1"}},
	{mxKeywords: []string{"horizon.cs.zohohost.com"}, selectors: []string{"zoho"}},
	// Transactional ESPs
	{mxKeywords: []string{"amazon-smtp.amazon.com", "smtp-out.amazonses.com", "amazonses.com"}, selectors: []string{"amazonses", "ses", "aws"}, extra: amazonSESKnownSelectors},
	{mxKeywords: []string{"sendgrid.net", "sendgrid.com"}, selectors: []string{"sendgrid", "s1", "s2"}},
	{mxKeywords: []string{"mailgun.org", "mailgun.net"}, selectors: []string{"mailgun", "k1", "k2", "smtpapi", "pic"}},
	{mxKeywords: []string{"mandrillapp.com"}, selectors: []string{"mandrill", "mandrillapp"}},
	{mxKeywords: []string{"postmarkapp.com"}, selectors: []string{"postmark", "pm"}},
	{mxKeywords: []string{"sparkpostmail.com"}, selectors: []string{"sparkpost", "scph0123"}, extra: sparkpostYearDKIMSelectors},
	{mxKeywords: []string{"sendinblue.com", "brevo.com"}, selectors: []string{"brevo1", "brevo2", "sendinblue", "brevo"}},
	{mxKeywords: []string{"mailjet.com"}, selectors: []string{"mailjet", "k1"}},
	{mxKeywords: []string{"elasticemail.com"}, selectors: []string{"elasticemail", "api"}},
	{mxKeywords: []string{"klaviyo.com"}, selectors: []string{"klaviyo", "k1"}},
	{mxKeywords: []string{"hubspot.com", "hubspotemail.net"}, selectors: []string{"hs1", "hs2", "hubspot"}},
	{mxKeywords: []string{"ccsend.com", "constantcontact.com"}, selectors: []string{"ctct1", "ctct2", "constantcontact"}},
	{mxKeywords: []string{"zendesk.com"}, selectors: []string{"zendesk1", "zendesk2"}},
	{mxKeywords: []string{"marketo.com"}, selectors: []string{"marketo", "m1"}},
	{mxKeywords: []string{"pardot.com"}, selectors: []string{"pardot"}},
	{mxKeywords: []string{"exacttarget.com", "sfmc-content.com"}, selectors: []string{"exacttarget", "sfmc"}},
	// Hosting / regional mailbox providers
	{mxKeywords: []string{"secureserver.net", "mailstore1.secureserver.net"}, selectors: []string{"default", "dkim", "key", "mail"}},
	{mxKeywords: []string{"emailsrvr.com", "rackspace.com"}, selectors: []string{"default", "k1", "s1"}},
	{mxKeywords: []string{"spacemail.com"}, selectors: []string{"spacemail"}},
	{mxKeywords: []string{"afrihost.com"}, selectors: []string{"afrihost", "default"}},
	{mxKeywords: []string{"mxvault.com"}, selectors: []string{"mxvault", "default"}},
	// Asia-Pacific
	{mxKeywords: []string{"exmail.qq.com", "qq.com"}, selectors: []string{"exmail", "qq", "tencent"}},
	{mxKeywords: []string{"aliyun.com", "alibaba.com", "alimail.com"}, selectors: []string{"alibaba", "alimail", "aliyun"}},
	{mxKeywords: []string{"netease.com", "163.com"}, selectors: []string{"netease", "163", "sina"}},
	{mxKeywords: []string{"naver.com"}, selectors: []string{"naver"}},
	{mxKeywords: []string{"daum.net", "kakao.com"}, selectors: []string{"daum", "kakao"}},
	{mxKeywords: []string{"rakuten.co.jp"}, selectors: []string{"rakuten"}},
	{mxKeywords: []string{"baidu.com"}, selectors: []string{"baidu"}},
	{mxKeywords: []string{"sohu.com"}, selectors: []string{"sohu"}},
	// Misc ESP / marketing
	{mxKeywords: []string{"getresponse.com"}, selectors: []string{"getresponse"}},
	{mxKeywords: []string{"aweber.com"}, selectors: []string{"aweber"}},
	{mxKeywords: []string{"mailchimp.com"}, selectors: []string{"mailchimp", "k1", "k2"}},
	{mxKeywords: []string{"eloqua.com"}, selectors: []string{"eloqua"}},
	{mxKeywords: []string{"everlytic.net"}, selectors: []string{"everlytickey1", "everlytickey2"}},
	{mxKeywords: []string{"migadu.com"}, selectors: []string{"default", "dkim"}},
	{mxKeywords: []string{"litesrv.net"}, selectors: []string{"litesrv"}},
}

func mxHostMatchesRule(host string, rule dkimProviderRule) bool {
	for _, kw := range rule.mxKeywords {
		if strings.Contains(host, kw) {
			return true
		}
	}
	return false
}

// dkimSelectorsFromMX returns provider-optimized selectors derived from MX hosts.
func dkimSelectorsFromMX(mxHosts []string) []string {
	var out []string
	for _, host := range mxHosts {
		h := strings.ToLower(strings.TrimSuffix(host, "."))
		for _, rule := range dkimMXProviderRules {
			if mxHostMatchesRule(h, rule) {
				out = append(out, rule.selectors...)
				if rule.extra != nil {
					out = append(out, rule.extra()...)
				}
			}
		}
	}
	return out
}

// cloudflareEmailRoutingDKIMSelectors returns year-based selectors for Cloudflare Email Routing
// (cf{year}-1) and SparkPost transactional mail (sparkpostus{year}, e.g. notify.cloudflare.com).
func cloudflareEmailRoutingDKIMSelectors() []string {
	year := time.Now().Year()
	sels := make([]string, 0, 6)
	for y := year; y >= year-2; y-- {
		sels = append(sels, fmt.Sprintf("cf%d-1", y))
		sels = append(sels, fmt.Sprintf("sparkpostus%d", y))
	}
	return sels
}

// dkimKnownDomainSelectors are opaque/provider-specific selectors for high-traffic domains
// where MX patterns alone are insufficient (e.g. Amazon SES via amazon-smtp.amazon.com).
var dkimKnownDomainSelectors = map[string][]string{
	"amazon.com": {"i5yz2egl2d6o3oxllmizbamyhdvt6x6k"},
}

// amazonSESKnownSelectors returns documented Amazon SES opaque selectors (CNAME → *.dkim.amazonses.com).
func amazonSESKnownSelectors() []string {
	return []string{"i5yz2egl2d6o3oxllmizbamyhdvt6x6k"}
}

// sparkpostYearDKIMSelectors returns SparkPost year-stamped selectors (e.g. sparkpostus2026).
func sparkpostYearDKIMSelectors() []string {
	year := time.Now().Year()
	sels := make([]string, 0, 3)
	for y := year; y >= year-2; y-- {
		sels = append(sels, fmt.Sprintf("sparkpostus%d", y))
	}
	return sels
}

// MaxSelectors caps distinct selector probes for untrusted domains (amplification guard).
// Sized to cover commonDKIMSelectors and rareDKIMSelectors plus known-domain/MX-derived
// provider selectors and the SLD-derived guess, with headroom.
const MaxSelectors = 200

// dkimSelectorStages builds the capped, deduplicated selector probe lists. first is
// always asked: the known-domain and MX-derived selectors, the common ones and the
// guess from the domain's own name. second is what is left of the rare ones.
// Provider/MX-derived selectors lead, so they are not dropped by MaxSelectors.
func dkimSelectorStages(domain string, mxHosts []string) (first, second []string) {
	key := strings.ToLower(strings.TrimSuffix(domain, "."))
	lead := append(append([]string{}, dkimKnownDomainSelectors[key]...), dkimSelectorsFromMX(mxHosts)...)

	rare := make(map[string]bool, len(rareDKIMSelectors))
	for _, s := range rareDKIMSelectors {
		rare[s] = true
	}
	var guess string
	if parts := strings.Split(strings.TrimSuffix(domain, "."), "."); len(parts) >= 2 {
		if sld := parts[len(parts)-2]; len(sld) > 2 {
			guess = sld
		}
	}

	seen := make(map[string]bool)
	add := func(list []string, s string) []string {
		if s == "" || seen[s] || len(seen) >= MaxSelectors {
			return list
		}
		seen[s] = true
		return append(list, s)
	}
	for _, s := range lead {
		first = add(first, s)
	}
	for _, s := range commonDKIMSelectors {
		if !rare[s] {
			first = add(first, s)
		}
	}
	first = add(first, guess)
	for _, s := range rareDKIMSelectors {
		second = add(second, s)
	}
	return first, second
}

// dkimSelectorsForDomain is every selector of both stages, in probe order.
func dkimSelectorsForDomain(domain string, mxHosts []string) []string {
	first, second := dkimSelectorStages(domain, mxHosts)
	return append(first, second...)
}

// prioritySelectors is how many entries of the first stage come before the
// common list: the known-domain and MX-derived selectors.
func prioritySelectors(domain string, mxHosts []string) int {
	seen := make(map[string]bool)
	for _, s := range dkimKnownDomainSelectors[strings.ToLower(strings.TrimSuffix(domain, "."))] {
		seen[s] = true
	}
	for _, s := range dkimSelectorsFromMX(mxHosts) {
		seen[s] = true
	}
	return min(len(seen), MaxSelectors)
}
