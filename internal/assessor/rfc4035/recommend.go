package rfc4035

import (
	"fmt"

	"seclens/internal/assessor/rfc4034"
	"seclens/internal/report"
)

const (
	dsLookupFailedIssue     = "DS lookup failed — DNSSEC status could not be determined; this does not show that the domain is unsigned"
	dnskeyLookupFailedIssue = "DNSKEY lookup failed — DNSSEC chain could not be verified; this does not show that the zone has no DNSKEY"
	adProbeFailedIssue      = "AD probe failed — resolver validation could not be observed; this does not show that the resolver left the AD bit unset"
)

// EnrichRecommendations appends optional deployment hints based on parsed DS/DNSKEY signals.
func EnrichRecommendations(res *report.DNSSECResult) {
	if res == nil || !res.TLDSupported {
		return
	}
	if res.DSLookupError != "" {
		res.Issues = append(res.Issues, dsLookupFailedIssue)
		if res.DNSKEYLookupError != "" {
			res.Issues = append(res.Issues, dnskeyLookupFailedIssue)
		}
		if adProbeFailed(res) {
			res.Issues = append(res.Issues, adProbeFailedIssue)
		}
		return
	}
	if !res.DSPresent {
		res.Issues = append(res.Issues, "no DS record — domain is not DNSSEC-signed (or parent not publishing delegation)")
		return
	}
	if res.DNSKEYLookupError != "" {
		res.Issues = append(res.Issues, dnskeyLookupFailedIssue)
	} else if !res.DNSKEYPresent {
		res.Issues = append(res.Issues, "DS record present but no DNSKEY at zone apex — incomplete DNSSEC chain")
	}
	if adProbeFailed(res) {
		res.Issues = append(res.Issues, adProbeFailedIssue)
	} else if res.DSPresent && res.DNSKEYPresent && res.ADCheck != report.ADCheckNA && !resolverValidated(res) {
		res.Issues = append(res.Issues, "resolver did not return AD (Authenticated Data) — SecLens observed no AD bit and does not perform its own cryptographic chain validation")
	}
	if res.InsecureOnly {
		res.Issues = append(res.Issues, "DNSSEC DS records use only ECC-GOST or GOST R 34.11-94, which RFC 9906 treats as insecure")
	}
	for _, raw := range res.DSRecords {
		parsed := rfc4034.ParseDS(raw)
		if !parsed.SyntaxOK {
			res.Issues = append(res.Issues, fmt.Sprintf("malformed DS record: %q", raw))
			continue
		}
		if w := rfc4034.AlgorithmWarning(parsed.Algorithm); w != "" {
			res.Issues = append(res.Issues, w)
		}
		if w := rfc4034.DigestTypeWarning(parsed.DigestType); w != "" {
			res.Issues = append(res.Issues, w)
		}
	}
}

// LookupErrors returns one Report.Errors line for each failed lookup that left
// the result incomplete. A failed DNSKEY lookup or AD probe is not listed when DS
// is cleanly absent: the domain is unsigned at the parent whatever the apex publishes.
func LookupErrors(res *report.DNSSECResult) []string {
	if res == nil {
		return nil
	}
	var out []string
	if res.DSLookupError != "" {
		out = append(out, "DNSSEC DS lookup failed: "+res.DSLookupError)
	}
	chainRelevant := res.DSPresent || res.DSLookupError != ""
	if res.DNSKEYLookupError != "" && chainRelevant {
		out = append(out, "DNSSEC DNSKEY lookup failed: "+res.DNSKEYLookupError)
	}
	if res.ADProbeError != "" && chainRelevant {
		out = append(out, "DNSSEC AD probe failed: "+res.ADProbeError)
	}
	return out
}
