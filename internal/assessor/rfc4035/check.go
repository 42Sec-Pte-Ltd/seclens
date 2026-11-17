package rfc4035

import (
	"context"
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

	dsQR, _ := deps.DNS.LookupRRWithMeta(ctx, domain, qtypeDS)
	res.DSPresent = len(dsQR.RRs) > 0
	allDSOK := res.DSPresent
	for _, rr := range dsQR.RRs {
		res.DSRecords = append(res.DSRecords, rr.Data)
		if !rfc4034.ParseDS(rr.Data).SyntaxOK {
			allDSOK = false
		}
	}
	res.SyntaxOK = allDSOK && res.DSPresent
	res.InsecureOnly = insecureOnlyDS(res.DSPresent, res.DSRecords)

	dnskeyQR, _ := deps.DNS.LookupRRWithMeta(ctx, domain, qtypeDNSKEY)
	for _, rr := range dnskeyQR.RRs {
		if rfc4034.DNSKEYPresent(rr.Data) {
			res.DNSKEYPresent = true
			break
		}
	}

	observed, unavailable := ProbeAD(ctx, domain, deps.DNS)
	if unavailable {
		res.ADCheck = report.ADCheckNA
	} else {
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
