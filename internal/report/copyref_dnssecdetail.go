package report

import "regexp"

// dnssecDetailCopy is the copy and reference table for the DNSSEC detail collector.
// Codes use the "dnssecdetail." prefix: "dnssecdetail.message.<slug>" and "dnssecdetail.finding.<slug>".
//
// A deprecated-algorithm sentence is built by rfc4034.AlgorithmWarning. The two
// that the scored check already registers keep their existing codes; the rest
// get the pattern below.
var dnssecDetailCopy = collectorCopy{
	check: "DNSSECDetail",
	specs: []SpecRef{
		RFC(4034, ""), RFC(4035, ""), RFC(5155, ""), RFC(9276, ""),
		RFC(7344, ""), RFC(8078, ""), RFC(5011, ""), RFC(6781, ""),
	},
	exact: map[string]string{
		"skipped (input gated)":                        "dnssecdetail.message.gated",
		"skipped (no resolver)":                        "dnssecdetail.message.no-resolver",
		"Zone is not DNSSEC-signed":                    "dnssecdetail.message.unsigned",
		"DNSKEY lookup failed":                         "dnssecdetail.message.lookup-failed",
		"DS lookup failed":                             "dnssecdetail.message.ds-lookup-failed",
		"DS published but no DNSKEY obtained":          "dnssecdetail.message.no-keys",
		"DNSSEC keys and denial parameters look sound": "dnssecdetail.message.sound",
		"DNSSEC inventory has items to review":         "dnssecdetail.message.review",
		"DS record matches no published DNSKEY":        "dnssecdetail.message.ds-no-match",
		"No DS record at the parent matches a published DNSKEY, so validating resolvers will fail to validate the zone.":    "dnssecdetail.finding.ds-no-match",
		"DNSKEY records are published but the parent has no DS record, so validating resolvers treat the zone as unsigned.": "dnssecdetail.finding.not-chained",
		"An NSEC3PARAM record could not be parsed.":                                                          "dnssecdetail.finding.nsec3-malformed",
		"The DNSKEY RRset has more than 32 keys; only the first 32 are listed.":                              "dnssecdetail.finding.keys-capped",
		"CDS publishes the delete signal (algorithm 0), which asks the parent to remove the DS records.":     "dnssecdetail.finding.cds-delete",
		"CDNSKEY publishes the delete signal (algorithm 0), which asks the parent to remove the DS records.": "dnssecdetail.finding.cdnskey-delete",
		"CDS or CDNSKEY records are published, which signal automated DS maintenance.":                       "dnssecdetail.finding.cds-published",
	},
	patterns: []findingPattern{
		{regexp.MustCompile(`^NSEC3PARAM sets (\d+) hash iterations; RFC 9276 section 3\.1 requires an iterations count of 0 when NSEC3 is used\.$`), "dnssecdetail.finding.nsec3-iterations", func(m []string) map[string]any {
			return map[string]any{"iterations": atoi(m[1]), "section": "3.1"}
		}},
		{regexp.MustCompile(`^NSEC3PARAM uses a (\d+)-byte salt; RFC 9276 section 3\.1 says operators should not use a salt\.$`), "dnssecdetail.finding.nsec3-salt", func(m []string) map[string]any {
			return map[string]any{"saltLength": atoi(m[1]), "section": "3.1"}
		}},
		{regexp.MustCompile(`^NSEC3PARAM names hash algorithm (\d+), but RFC 5155 defines only algorithm 1 \(SHA-1\)\.$`), "dnssecdetail.finding.nsec3-hash-algorithm", func(m []string) map[string]any {
			return map[string]any{"algorithm": atoi(m[1])}
		}},
		{regexp.MustCompile(`^DNSKEY with key tag (\d+) is an RSA key of (\d+) bits, below 1024 bits\.$`), "dnssecdetail.finding.rsa-small", func(m []string) map[string]any {
			return map[string]any{"keyTag": atoi(m[1]), "bits": atoi(m[2])}
		}},
		{regexp.MustCompile(`^(\d+) DNSKEY record\(s\) could not be parsed and were skipped\.$`), "dnssecdetail.finding.keys-malformed", func(m []string) map[string]any {
			return map[string]any{"count": atoi(m[1])}
		}},
		{regexp.MustCompile(`^DNSKEY with key tag (\d+) has the REVOKE bit set but is still published\.$`), "dnssecdetail.finding.revoked", func(m []string) map[string]any {
			return map[string]any{"keyTag": atoi(m[1])}
		}},
		{regexp.MustCompile(`^DNSSEC algorithm (.+) is deprecated; prefer ECDSAP256SHA256 \(13\) or RSA/SHA-256 \(8\)$`), "dnssecdetail.finding.algorithm-deprecated", func(m []string) map[string]any {
			return map[string]any{"algorithm": m[1]}
		}},
	},
	findingSpecs: map[string][]SpecRef{
		"dnssecdetail.message.ds-no-match":          {RFC(4034, "5.1.4")},
		"dnssecdetail.finding.ds-no-match":          {RFC(4034, "5.1.4")},
		"dnssecdetail.finding.not-chained":          {RFC(4035, "")},
		"dnssecdetail.finding.nsec3-iterations":     {RFC(9276, "3.1")},
		"dnssecdetail.finding.nsec3-salt":           {RFC(9276, "3.1")},
		"dnssecdetail.finding.nsec3-hash-algorithm": {RFC(5155, "")},
		"dnssecdetail.finding.rsa-small":            {RFC(6781, "3.4.2")},
		"dnssecdetail.finding.revoked":              {RFC(5011, "")},
		"dnssecdetail.finding.cds-delete":           {RFC(8078, "4")},
		"dnssecdetail.finding.cdnskey-delete":       {RFC(8078, "4")},
		"dnssecdetail.finding.cds-published":        {RFC(7344, ""), RFC(8078, "")},
	},
}
