package report

import (
	"regexp"
	"strings"
)

// bimiVMCDoc names the BIMI Group document that defines issuevmc. It is not
// an RFC. Its title is in docTitles.
const bimiVMCDoc = "BIMI Group Mark Certificate Requirements"

// bimiVMCSpec cites that document at the URL the IANA "Certification
// Authority Restriction Properties" registry gives for the issuevmc tag. The
// URL always serves the current version.
var bimiVMCSpec = SpecRef{
	Doc: bimiVMCDoc,
	URL: "https://bimigroup.org/resources/VMC_Guidelines_latest.pdf",
}

// caaIssuerList turns the issuer list of a sentence into a parameter.
func caaIssuerList(m []string) map[string]any {
	return map[string]any{"issuers": strings.Split(m[1], ", ")}
}

// caaCopy is the copy and reference table for the CAA collector.
// Codes use the "caa." prefix: "caa.message.<slug>" and "caa.finding.<slug>".
var caaCopy = collectorCopy{
	check: "CAA",
	specs: []SpecRef{RFC(8659, ""), RFC(9495, ""), bimiVMCSpec},
	exact: map[string]string{
		"skipped (input gated)":                           "caa.message.skipped",
		"No CAA RRset found on the path":                  "caa.message.none",
		"CAA lookup failed":                               "caa.message.lookup-failed",
		"CAA restricts certificate issuance":              "caa.message.restricted",
		"CAA RRset present without issuance restrictions": "caa.message.unrestricted",
		"CAA RRset has records that need attention":       "caa.message.attention",
		"No CAA RRset is published for the domain or any parent, so CAA does not restrict which CAs may issue.": "caa.finding.none",
		"The issue property forbids certificate issuance by every CA.":                                          "caa.finding.issue-forbidden",
		"The issuewild property forbids wildcard certificate issuance by every CA.":                             "caa.finding.wildcard-forbidden",
		"No issuewild property is published, so wildcard certificates follow the issue property.":               "caa.finding.wildcard-inherits",
		"The issuemail property forbids S/MIME certificate issuance for the domain.":                            "caa.finding.smime-forbidden",
		"No issuemail property is published, so CAA does not restrict S/MIME certificate issuance.":             "caa.finding.smime-unrestricted",
		"The issuevmc property forbids mark certificate issuance for the domain.":                               "caa.finding.vmc-forbidden",
	},
	patterns: []findingPattern{
		{regexp.MustCompile(`^The CAA lookup for (\S+) failed, so the applicable RRset could not be determined; this does not show that no CAA exists\.$`), "caa.finding.lookup-failed", func(m []string) map[string]any {
			return map[string]any{"name": m[1]}
		}},
		{regexp.MustCompile(`^The search stopped after (\d+) names without finding a CAA RRset\.$`), "caa.finding.search-capped", func(m []string) map[string]any {
			return map[string]any{"limit": atoi(m[1])}
		}},
		{regexp.MustCompile(`^The CAA RRset has (\d+) records; only the first (\d+) were analysed\.$`), "caa.finding.records-capped", func(m []string) map[string]any {
			return map[string]any{"count": atoi(m[1]), "limit": atoi(m[2])}
		}},
		{regexp.MustCompile(`^(\d+) CAA records? could not be parsed\.$`), "caa.finding.unparseable", func(m []string) map[string]any {
			return map[string]any{"count": atoi(m[1])}
		}},
		{regexp.MustCompile(`^(\d+) CAA propert(?:y has|ies have) a value that is not a valid issuer domain name\.$`), "caa.finding.invalid-issuer", func(m []string) map[string]any {
			return map[string]any{"count": atoi(m[1])}
		}},
		{regexp.MustCompile(`^The CAA record with the unrecognized property "([A-Za-z0-9]+)" sets the issuer-critical flag, so a CA that does not recognize it must not issue\.$`), "caa.finding.critical-unknown", func(m []string) map[string]any {
			return map[string]any{"tag": m[1]}
		}},
		{regexp.MustCompile(`^The issuemail property restricts S/MIME certificate issuance to: (.+)\.$`), "caa.finding.smime-restricted", caaIssuerList},
		{regexp.MustCompile(`^The issuevmc property restricts mark certificate issuance to: (.+)\.$`), "caa.finding.vmc-restricted", caaIssuerList},
	},
	findingSpecs: map[string][]SpecRef{
		"caa.finding.none":               {RFC(8659, "3")},
		"caa.finding.lookup-failed":      {RFC(8659, "3")},
		"caa.finding.search-capped":      {RFC(8659, "3")},
		"caa.finding.unparseable":        {RFC(8659, "4.1")},
		"caa.finding.critical-unknown":   {RFC(8659, "4.1")},
		"caa.finding.invalid-issuer":     {RFC(8659, "4.2")},
		"caa.finding.issue-forbidden":    {RFC(8659, "4.2")},
		"caa.finding.wildcard-forbidden": {RFC(8659, "4.3")},
		"caa.finding.wildcard-inherits":  {RFC(8659, "4.3")},
		"caa.finding.smime-restricted":   {RFC(9495, "4")},
		"caa.finding.smime-forbidden":    {RFC(9495, "4")},
		"caa.finding.smime-unrestricted": {RFC(9495, "4")},
		"caa.finding.vmc-restricted":     {bimiVMCSpec},
		"caa.finding.vmc-forbidden":      {bimiVMCSpec},
	},
}
