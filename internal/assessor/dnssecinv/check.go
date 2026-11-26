// Package dnssecinv collects the DNSSEC inventory of a signed zone: DNSKEY set, DS linkage, NSEC3 parameters, CDS and CDNSKEY.
package dnssecinv

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"sync"

	"seclens/internal/assessor/dnsrr"
	"seclens/internal/assessor/rfc4034"
	"seclens/internal/report"
)

// Bounds on data that comes from DNS.
const (
	maxKeys    = 32  // DNSKEYs listed in the report
	maxDS      = 16  // DS records tested
	maxRaw     = 8   // CDS and CDNSKEY records kept
	maxRawLen  = 256 // bytes of any raw RDATA kept
	maxRecords = 128 // records read from any one answer
)

// Request is the input for one collection.
type Request struct {
	Domain string
	// DNSSEC is the scored result already computed for Domain. It may be nil.
	DNSSEC *report.DNSSECResult
}

// Deps are the boundaries Check needs. Check opens no socket of its own.
type Deps struct {
	DNS  dnsrr.Lookup
	Gate dnsrr.Gate
}

// outcome is one lookup. ok is false for a transport error or an RCODE other
// than NOERROR and NXDOMAIN: a failed lookup is never evidence of absence.
type outcome struct {
	rrs []dnsrr.RR
	ok  bool
}

func fetch(ctx context.Context, dns dnsrr.Lookup, name string, qtype uint16) outcome {
	if ctx.Err() != nil {
		return outcome{}
	}
	res, err := dns.LookupRR(ctx, name, qtype)
	if err != nil || (res.Status != dnsrr.RcodeNoError && res.Status != dnsrr.RcodeNXDomain) {
		return outcome{}
	}
	// Resolvers rotate RRsets. Sort before cutting so that the same data
	// always yields the same records.
	rrs := slices.Clone(res.RRs)
	slices.SortStableFunc(rrs, func(a, b dnsrr.RR) int { return strings.Compare(a.Data, b.Data) })
	if len(rrs) > maxRecords {
		rrs = rrs[:maxRecords]
	}
	return outcome{rrs: rrs, ok: true}
}

// Check collects the result for one domain. It is unscored.
//
// Query budget: an unsigned zone costs one query (DNSKEY) when the scored
// result is supplied, two (DNSKEY and DS) when it is not. Only a zone that
// publishes a DNSKEY or a DS goes on to NSEC3PARAM, CDS and CDNSKEY: four
// queries for a signed and chained zone, five when DS has to be asked here.
// DS is asked here when no scored result is supplied or its DS lookup failed.
func Check(ctx context.Context, req Request, deps Deps) report.DNSSECDetailResult {
	domain := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(req.Domain), "."))
	if deps.Gate == nil || !deps.Gate.ValidShape(domain) || !deps.Gate.Allowed(domain) {
		return report.DNSSECDetailResult{Status: "info", Message: msgGated}
	}
	if deps.DNS == nil {
		return report.DNSSECDetailResult{Status: "info", Message: msgNoResolver}
	}

	var dnskeyOut, dsOut outcome
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		dnskeyOut = fetch(ctx, deps.DNS, domain, dnsrr.TypeDNSKEY)
	}()
	if req.DNSSEC == nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			dsOut = fetch(ctx, deps.DNS, domain, dnsrr.TypeDS)
		}()
	}
	wg.Wait()

	// The parent DS RRset comes from the scored result. Its DSLookupError tells
	// an absent DS from a failed DS lookup: a clean absence is taken as it is,
	// and only after a failed lookup is DS asked once more here. A parent that
	// cannot hold a DS was never asked and needs no question.
	scoredDS := req.DNSSEC != nil && (req.DNSSEC.DSPresent || len(req.DNSSEC.DSRecords) > 0)
	requeried := false
	if req.DNSSEC != nil && !scoredDS && req.DNSSEC.DSLookupError != "" {
		dsOut = fetch(ctx, deps.DNS, domain, dnsrr.TypeDS)
		requeried = true
	}
	var dsKnown bool
	var dsRecords []string
	switch {
	case scoredDS:
		dsKnown, dsRecords = true, req.DNSSEC.DSRecords
	case req.DNSSEC != nil && !requeried:
		// The scored check saw a clean absence, or no DS is possible.
		dsKnown = true
	case dsOut.ok:
		dsKnown = true
		for _, rr := range dsOut.rrs {
			dsRecords = append(dsRecords, rr.Data)
		}
	}
	dsPresent := len(dsRecords) > 0 || scoredDS

	switch {
	case dnskeyOut.ok && len(dnskeyOut.rrs) == 0 && dsKnown && !dsPresent:
		return report.DNSSECDetailResult{Status: "info", Message: msgUnsigned}
	case dnskeyOut.ok && len(dnskeyOut.rrs) == 0 && !dsKnown:
		// No keys, and the DS lookup failed: nothing says whether the zone is signed.
		return report.DNSSECDetailResult{Status: "info", Message: msgDSLookupFailed}
	case !dnskeyOut.ok && !dsPresent:
		return report.DNSSECDetailResult{Status: "info", Message: msgLookupFailed}
	}

	res := report.DNSSECDetailResult{DSMatchesKey: "unknown", Denial: "unknown"}
	// The report lists at most maxKeys keys. The DS linkage tests all of them:
	// the answer itself is already bounded by maxRecords.
	keys, malformed := parseKeys(dnskeyOut.rrs)
	listed, capped := keys, len(keys) > maxKeys
	if capped {
		listed = keys[:maxKeys]
	}
	for _, k := range listed {
		res.Keys = append(res.Keys, k.info())
	}
	if dsPresent {
		link := linkDS(domain, dsRecords, keys, dnskeyOut.ok && malformed == 0 && len(dnskeyOut.rrs) < maxRecords)
		res.DSKeyTags, res.DSMatchesKey = link.tags, link.matches
	}

	if !dnskeyOut.ok || len(dnskeyOut.rrs) == 0 {
		// DS published, DNSKEY not obtained. The scored check reports a missing
		// DNSKEY; here nothing can be linked.
		res.Status = "info"
		res.Message = msgNoKeys
		if !dnskeyOut.ok {
			res.Message = msgLookupFailed
		}
		return res
	}

	var nsec3Out, cdsOut, cdnskeyOut outcome
	for _, job := range []struct {
		dst   *outcome
		qtype uint16
	}{{&nsec3Out, dnsrr.TypeNSEC3PARAM}, {&cdsOut, dnsrr.TypeCDS}, {&cdnskeyOut, dnsrr.TypeCDNSKEY}} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			*job.dst = fetch(ctx, deps.DNS, domain, job.qtype)
		}()
	}
	wg.Wait()

	var warns, notes []string
	var nsec3Malformed int
	if nsec3Out.ok {
		res.NSEC3, nsec3Malformed = pickNSEC3(nsec3Out.rrs)
		switch {
		case res.NSEC3 != nil:
			res.Denial = "nsec3"
		case nsec3Malformed == 0:
			res.Denial = "nsec"
		}
	}
	cds, cdnskey := scanCDS(cdsOut.rrs, false), scanCDS(cdnskeyOut.rrs, true)
	res.CDS, res.CDNSKEY = cds.raw, cdnskey.raw

	// Findings, most important first.
	failed := res.DSMatchesKey == "no"
	if failed {
		warns = append(warns, findDSMismatch)
	}
	if !dsPresent && dsKnown && (req.DNSSEC == nil || req.DNSSEC.TLDSupported) {
		warns = append(warns, findNotChained)
	}
	warns = append(warns, nsec3Findings(res.NSEC3, nsec3Malformed)...)
	warns = append(warns, keyFindings(res.Keys, dsAlgorithms(dsRecords))...)
	if malformed > 0 {
		warns = append(warns, fmt.Sprintf(findMalformedKeys, malformed))
	}
	if capped {
		warns = append(warns, findKeysCapped)
	}
	for _, k := range res.Keys {
		if k.Revoked {
			notes = append(notes, fmt.Sprintf(findRevoked, k.KeyTag))
		}
	}
	if cds.delete {
		notes = append(notes, findCDSDelete)
	}
	if cdnskey.delete {
		notes = append(notes, findCDNSKEYDelete)
	}
	if cds.other || cdnskey.other {
		notes = append(notes, findCDSPublished)
	}

	res.Findings = append(warns, notes...)
	switch {
	case failed:
		res.Status, res.Message = "fail", msgFail
	case len(warns) > 0:
		res.Status, res.Message = "warn", msgWarn
	default:
		res.Status, res.Message = "pass", msgSound
	}
	return res
}

func nsec3Findings(n *report.NSEC3Info, malformed int) []string {
	var out []string
	if malformed > 0 {
		out = append(out, findNSEC3Malform)
	}
	if n == nil {
		return out
	}
	if n.HashAlgorithm != 1 {
		out = append(out, fmt.Sprintf(findNSEC3HashAlg, n.HashAlgorithm))
	}
	if n.Iterations > 0 {
		out = append(out, fmt.Sprintf(findNSEC3Iter, n.Iterations))
	}
	if n.SaltLength > 0 {
		out = append(out, fmt.Sprintf(findNSEC3Salt, n.SaltLength))
	}
	return out
}

// dsAlgorithms is the set of algorithms the DS RRset names. The scored check
// already warns about those, so keyFindings does not repeat them.
func dsAlgorithms(dsRecords []string) map[uint8]bool {
	out := map[uint8]bool{}
	for _, raw := range dsRecords {
		if p := rfc4034.ParseDS(raw); p.SyntaxOK {
			out[p.Algorithm] = true
		}
	}
	return out
}

// keyFindings reports RSA keys below 1024 bits and deprecated algorithms.
func keyFindings(keys []report.DNSKEYInfo, skipAlg map[uint8]bool) []string {
	var out []string
	seen := map[uint8]bool{}
	var algs []uint8
	for _, k := range keys {
		if k.Flags&flagZone == 0 {
			continue
		}
		if isRSA(k.Algorithm) && k.Bits > 0 && k.Bits < 1024 {
			out = append(out, fmt.Sprintf(findRSASmall, k.KeyTag, k.Bits))
		}
		if !seen[k.Algorithm] {
			seen[k.Algorithm] = true
			algs = append(algs, k.Algorithm)
		}
	}
	slices.Sort(algs)
	for _, a := range algs {
		if skipAlg[a] {
			continue
		}
		if w := rfc4034.AlgorithmWarning(a); w != "" {
			out = append(out, w)
		}
	}
	return out
}

func isRSA(alg uint8) bool {
	switch alg {
	case rfc4034.AlgRSAMD5, rfc4034.AlgRSASHA1, rfc4034.AlgRSASHA1NSEC3SHA1, rfc4034.AlgRSASHA256, rfc4034.AlgRSASHA512:
		return true
	}
	return false
}
