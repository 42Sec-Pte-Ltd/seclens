package rfc4035

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"seclens/internal/assessor/dnsask"
	"seclens/internal/assessor/rfc4034"
	"seclens/internal/report"
)

// Request is the input for an RFC 4035 DNSSEC assessment.
type Request struct {
	Domain string
}

// Check evaluates DNSSEC chain signals per RFC 4034/4035 (DS, DNSKEY, resolver AD).
//
// DS exists only at a delegation point (RFC 4034 §5). A name inside a signed zone has
// no DS of its own and is still secured, so when the assessed name has no DS but its
// answers carry the AD bit, DS and DNSKEY are read at the enclosing zone apex.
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

	// DNSKEY of the name is needed unless it lies inside a signed zone, so ask it
	// together with DS.
	type lookup struct {
		qr  QueryResult
		err error
	}
	ownKey := make(chan lookup, 1)
	go func() {
		qr, err := deps.DNS.LookupRRWithMeta(ctx, domain, qtypeDNSKEY)
		ownKey <- lookup{qr, err}
	}()

	dsQR, dsErr := deps.DNS.LookupRRWithMeta(ctx, domain, qtypeDS)
	if dsErr != nil || dsQR.failed() {
		// A failed DS lookup is not "no DS".
		markUnmeasured(&res, "DS", domain, dsQR, dsErr)
		return res
	}
	applyDS(&res, dsQR.RRs)

	observed, unavailable := ProbeAD(ctx, domain, deps.DNS)

	zone := domain
	if !res.DSPresent && observed {
		if apex, apexDS, ok := enclosingSignedZone(ctx, domain, deps.DNS); ok {
			zone = apex
			res.ZoneApex = apex
			applyDS(&res, apexDS)
		}
	}

	var dnskeyQR QueryResult
	var dnskeyErr error
	if zone == domain {
		k := <-ownKey
		dnskeyQR, dnskeyErr = k.qr, k.err
	} else {
		dnskeyQR, dnskeyErr = deps.DNS.LookupRRWithMeta(ctx, zone, qtypeDNSKEY)
	}
	res.DNSKEYPresent = hasDNSKEY(dnskeyQR.RRs)
	// One provider can hold a DS and answer DNSKEY with nothing for a zone that
	// has keys (cdc.gov), so "no DNSKEY" under a DS is asked from the other too.
	if res.DSPresent && !res.DNSKEYPresent && dnskeyErr == nil && !dnskeyQR.failed() {
		if again, err := deps.DNS.LookupRRWithMeta(dnsask.WithSecondOpinion(ctx), zone, qtypeDNSKEY); err == nil {
			dnskeyQR = again
			res.DNSKEYPresent = hasDNSKEY(dnskeyQR.RRs)
		}
	}
	// The DNSKEY answer is validated data of the zone itself. Its AD bit counts
	// when the TXT probe carried none.
	if !observed && !unavailable && dnskeyErr == nil && dnskeyQR.AD && res.DNSKEYPresent {
		observed = true
	}

	if res.DSPresent && !res.DNSKEYPresent && !observed {
		switch {
		case dnskeyErr == nil && dnskeyQR.Status == rcodeSERVFAIL && !unavailable:
			// RFC 4035 §5.5: a validating resolver answers SERVFAIL when it cannot
			// build the chain from the DS to the zone's keys. The same RCODE covers
			// nameservers that do not answer. Either way the zone does not resolve.
			// A resolver that does not validate (AD n/a) gives no such verdict, so
			// its SERVFAIL is a failed lookup.
			res.ValidationFailed = true
			res.ResolverDetail = truncateDetail(dnskeyQR.Detail)
		case dnskeyErr != nil || dnskeyQR.failed():
			markUnmeasured(&res, "DNSKEY", zone, dnskeyQR, dnskeyErr)
			return res
		}
	}

	// Some signed zones get the AD bit from one provider only.
	if res.DSPresent && !observed && !unavailable && !res.ValidationFailed {
		observed, _ = ProbeAD(dnsask.WithSecondOpinion(ctx), domain, deps.DNS)
	}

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

func hasDNSKEY(rrs []RR) bool {
	return slices.ContainsFunc(rrs, func(rr RR) bool { return rfc4034.DNSKEYPresent(rr.Data) })
}

// applyDS records the DS RRset and its syntax and algorithm verdicts.
func applyDS(res *report.DNSSECResult, rrs []RR) {
	res.DSPresent = len(rrs) > 0
	res.DSRecords = nil
	allDSOK := res.DSPresent
	for _, rr := range rrs {
		res.DSRecords = append(res.DSRecords, rr.Data)
		if !rfc4034.ParseDS(rr.Data).SyntaxOK {
			allDSOK = false
		}
	}
	res.SyntaxOK = allDSOK && res.DSPresent
	res.InsecureOnly = insecureOnlyDS(res.DSPresent, res.DSRecords)
}

// enclosingSignedZone walks from the parent of name towards the root and returns
// the first ancestor that publishes a DS record. It is called only after the AD bit
// was observed on name. Every zone cut on a validated path carries a DS, and name
// itself has none, so that ancestor is the apex of the signed zone holding name.
func enclosingSignedZone(ctx context.Context, name string, dns DNS) (apex string, ds []RR, ok bool) {
	labels := strings.Split(name, ".")
	for i := 1; i < len(labels); i++ {
		parent := strings.Join(labels[i:], ".")
		qr, err := dns.LookupRRWithMeta(ctx, parent, qtypeDS)
		if err != nil || qr.failed() {
			return "", nil, false
		}
		if len(qr.RRs) > 0 {
			return parent, qr.RRs, true
		}
	}
	return "", nil, false
}

func markUnmeasured(res *report.DNSSECResult, rrType, name string, qr QueryResult, err error) {
	res.Unmeasured = true
	res.Status = report.CheckStatusUnmeasured
	res.Message = "DNSSEC could not be measured (DNS lookup failed)"
	reason := fmt.Sprintf("dns rcode %d", qr.Status)
	if err != nil {
		reason = err.Error()
	}
	res.Issues = append(res.Issues, fmt.Sprintf("DNS lookup failed: %s for %s: %s", rrType, name, reason))
}

// truncateDetail keeps a resolver comment short enough for a report line.
func truncateDetail(s string) string {
	s = strings.TrimSpace(s)
	const max = 200
	if len(s) > max {
		return s[:max] + "…"
	}
	return s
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
