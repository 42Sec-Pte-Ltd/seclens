package rfc4035

import (
	"context"
	"fmt"
	"strings"

	"seclens/internal/assessor/rfc4034"
	"seclens/internal/report"
)

// Request is the input for an RFC 4035 DNSSEC assessment.
type Request struct {
	Domain string
}

// Check evaluates DNSSEC chain signals per RFC 4034/4035 (DS, DNSKEY, resolver AD).
func Check(ctx context.Context, req Request, deps Deps) report.DNSSECResult {
	domain := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(req.Domain), "."))
	if !deps.Gate.ValidShape(domain) || !deps.Gate.Allowed(domain) {
		return report.DNSSECResult{Status: "info", Message: "skipped (input gated)"}
	}

	res := report.DNSSECResult{Status: "info"}
	res.TLDSupported = ParentSupportsDNSSEC(ctx, domain, deps.DNS)
	if !res.TLDSupported {
		ApplyStatus(&res)
		return res
	}

	// A lookup that did not complete (transport error, timeout, SERVFAIL, …) is
	// recorded as a failure. Only NOERROR without records or NXDOMAIN is absence.
	dsQR, dsErr := deps.DNS.LookupRRWithMeta(ctx, domain, qtypeDS)
	dsFound, _, dsFailed := probeAnswer(dsQR, dsErr)
	if dsFailed {
		res.DSLookupError = lookupFailureReason(dsQR, dsErr)
	}
	res.DSPresent = dsFound
	allDSOK := res.DSPresent
	if dsFound {
		for _, rr := range dsQR.RRs {
			res.DSRecords = append(res.DSRecords, rr.Data)
			if !rfc4034.ParseDS(rr.Data).SyntaxOK {
				allDSOK = false
			}
		}
	}
	res.SyntaxOK = allDSOK && res.DSPresent
	res.InsecureOnly = insecureOnlyDS(res.DSPresent, res.DSRecords)

	dnskeyQR, dnskeyErr := deps.DNS.LookupRRWithMeta(ctx, domain, qtypeDNSKEY)
	dnskeyFound, _, dnskeyFailed := probeAnswer(dnskeyQR, dnskeyErr)
	if dnskeyFailed {
		res.DNSKEYLookupError = lookupFailureReason(dnskeyQR, dnskeyErr)
	}
	if dnskeyFound {
		for _, rr := range dnskeyQR.RRs {
			if rfc4034.DNSKEYPresent(rr.Data) {
				res.DNSKEYPresent = true
				break
			}
		}
	}

	observed, unavailable, adFailure := ProbeAD(ctx, domain, deps.DNS)
	if adFailure != "" && (dsQR.ADUnavailable || dnskeyQR.ADUnavailable) {
		// An answer from this resolver already showed it cannot report AD,
		// so the failed probe lost nothing.
		unavailable, adFailure = true, ""
	}
	switch {
	case unavailable:
		res.ADCheck = report.ADCheckNA
	case adFailure != "":
		// Unknown, not "absent": the resolver gave no answer to read the bit from.
		res.ADCheck = report.ADCheckFailed
		res.ADProbeError = adFailure
	default:
		res.ResolverAD = observed
		res.AD = observed
		if observed {
			res.ADCheck = report.ADCheckObserved
		} else {
			res.ADCheck = report.ADCheckAbsent
		}
	}

	EnrichRecommendations(&res)
	ApplyStatus(&res)
	return res
}

// lookupFailureReason names why probeAnswer called a lookup inconclusive:
// the transport error text on one line, or the RCODE name.
func lookupFailureReason(qr QueryResult, err error) string {
	if err != nil {
		if msg := strings.Join(strings.Fields(err.Error()), " "); msg != "" {
			return msg
		}
		return "lookup error"
	}
	return rcodeName(qr.Status)
}

// rcodeName returns the RFC 1035 / RFC 6895 mnemonic for the RCODEs a resolver
// commonly returns on failure, or "RCODE n" for the rest.
func rcodeName(rcode int) string {
	switch rcode {
	case 1:
		return "FORMERR"
	case rcodeSERVFAIL:
		return "SERVFAIL"
	case 4:
		return "NOTIMP"
	case 5:
		return "REFUSED"
	default:
		return fmt.Sprintf("RCODE %d", rcode)
	}
}

func insecureOnlyDS(present bool, records []string) bool {
	if !present {
		return false
	}
	anyOK := false
	for _, raw := range records {
		parsed := rfc4034.ParseDS(raw)
		if !parsed.SyntaxOK {
			continue
		}
		anyOK = true
		if !rfc4034.InsecureDS(parsed) {
			return false
		}
	}
	return anyOK
}
