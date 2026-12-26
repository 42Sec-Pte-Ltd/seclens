package rfc4035

import "seclens/internal/report"

const notApplicableMessage = "DNSSEC not applicable (TLD does not support DNSSEC)"

// ApplyStatus sets tiered DNSSEC status on the result.
// pass: DS + DNSKEY + resolver AD; warn: DS only; info: TLD unsupported or no DS.
func ApplyStatus(res *report.DNSSECResult) {
	if res == nil {
		return
	}
	if !res.TLDSupported {
		res.Status = "info"
		res.Message = notApplicableMessage
		return
	}
	if res.Unmeasured {
		// The check already carries its own status and message.
		return
	}
	if res.ValidationFailed {
		res.Status = "fail"
		res.Message = "DNSSEC validation fails (DS published; resolvers answer SERVFAIL for the zone)"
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
		switch {
		case res.ZoneApex != "":
			res.Message = "DNSSEC enabled (inside signed zone " + res.ZoneApex + ": DS + DNSKEY published; resolver AD observed)"
		case adNA:
			res.Message = "DNSSEC enabled (DS + DNSKEY published; AD bit n/a on this resolver)"
		default:
			res.Message = "DNSSEC enabled (DS + DNSKEY published; resolver AD observed)"
		}
		return
	}
	if res.DSPresent {
		res.Status = "warn"
		switch {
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
