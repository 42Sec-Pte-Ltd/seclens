package rfc4035

import "seclens/internal/report"

const (
	notApplicableMessage = "DNSSEC not applicable (TLD does not support DNSSEC)"
	// dsLookupFailedMessage is the summary when the DS query did not complete.
	// Nothing is known about the delegation, so it must not read as "not signed".
	dsLookupFailedMessage = "DNSSEC lookup error (DS query failed; signing status unknown)"
	// dnskeyLookupFailedMessage is the summary when DS is published and the DNSKEY query did not complete.
	dnskeyLookupFailedMessage = "DNSSEC not fully verified (DS present; DNSKEY lookup failed)"
	// adProbeFailedMessage and adProbeFailedNoDNSKEYMessage are the summaries when DS is
	// published and the AD probe did not complete. They must not read as "AD not observed".
	adProbeFailedMessage         = "DNSSEC not fully verified (DS + DNSKEY present; AD probe failed)"
	adProbeFailedNoDNSKEYMessage = "DNSSEC partially configured (DS present; DNSKEY missing; AD probe failed)"
)

// ApplyStatus sets tiered DNSSEC status on the result.
// pass: DS + DNSKEY + resolver AD; warn: DS only, or DS with a failed DNSKEY lookup or AD probe;
// info: TLD unsupported or no DS; fail: the DS lookup failed, like a failed SPF or DMARC lookup.
func ApplyStatus(res *report.DNSSECResult) {
	if res == nil {
		return
	}
	if !res.TLDSupported {
		res.Status = "info"
		res.Message = notApplicableMessage
		return
	}
	if res.DSLookupError != "" {
		res.Status = "fail"
		res.Message = dsLookupFailedMessage
		return
	}
	adNA := res.ADCheck == report.ADCheckNA
	if res.InsecureOnly {
		res.Status = "warn"
		res.Message = "DNSSEC DS records use only ECC-GOST or GOST R 34.11-94, which RFC 9906 treats as insecure"
		return
	}
	if res.DSPresent && res.DNSKEYPresent && (adNA || resolverValidated(res)) {
		res.Status = "pass"
		if adNA {
			res.Message = "DNSSEC enabled (DS + DNSKEY published; AD bit n/a on this resolver)"
		} else {
			res.Message = "DNSSEC enabled (DS + DNSKEY published; resolver AD observed)"
		}
		return
	}
	if res.DSPresent {
		res.Status = "warn"
		switch {
		case res.DNSKEYLookupError != "":
			res.Message = dnskeyLookupFailedMessage
		case adProbeFailed(res) && res.DNSKEYPresent:
			res.Message = adProbeFailedMessage
		case adProbeFailed(res):
			res.Message = adProbeFailedNoDNSKEYMessage
		case adNA && !res.DNSKEYPresent:
			res.Message = "DNSSEC partially configured (DS present; DNSKEY missing; AD bit n/a)"
		case resolverValidated(res) && !res.DNSKEYPresent:
			res.Message = "DNSSEC partially configured (DS + resolver AD observed; DNSKEY missing)"
		case res.DNSKEYPresent && !resolverValidated(res):
			res.Message = "DNSSEC partially configured (DS + DNSKEY present; resolver AD not observed)"
		default:
			res.Message = "DNSSEC partially configured (DS present; DNSKEY or resolver AD not observed)"
		}
		return
	}
	res.Status = "info"
	res.Message = "DNSSEC not detected (DS record absent)"
}

func resolverValidated(res *report.DNSSECResult) bool {
	return res.ResolverAD || res.AD
}

// adProbeFailed reports that the AD probe did not complete, so the AD state is unknown.
func adProbeFailed(res *report.DNSSECResult) bool {
	return res.ADCheck == report.ADCheckFailed
}
