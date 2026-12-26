package rfc7672

import (
	"context"
	"fmt"
	"strings"
)

const (
	qtypeTLSA  = 52
	qtypeCNAME = 5
	qtypeA     = 1
)

const maxTLSACNAMEDepth = 5

// TLSAOwnerName returns the SMTP TLSA owner name per RFC 7672 §3.1: _25._tcp.<host>.
func TLSAOwnerName(host string) string {
	host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if host == "" {
		return ""
	}
	return "_25._tcp." + host
}

// fetchTLSA looks up TLSA records at owner, optionally following CNAME chains (max depth 5).
func fetchTLSA(ctx context.Context, dns DNS, owner string) (QueryResult, error) {
	return lookupTLSAFollow(ctx, dns, owner, 0)
}

func lookupTLSAFollow(ctx context.Context, dns DNS, name string, depth int) (QueryResult, error) {
	if depth > maxTLSACNAMEDepth {
		return QueryResult{}, fmt.Errorf("tlsa cname depth exceeded")
	}
	name = strings.TrimSuffix(name, ".")
	qr, err := dns.LookupRRWithMeta(ctx, name, qtypeTLSA)
	if err != nil {
		return QueryResult{}, err
	}
	if qr.failed() {
		// RFC 7672 §2.2: a lookup error is not "no TLSA".
		return qr, fmt.Errorf("tlsa lookup for %s: dns rcode %d", name, qr.Status)
	}
	if len(qr.RRs) > 0 || qr.NoAlias {
		return qr, nil
	}
	cnameQR, err := dns.LookupRRWithMeta(ctx, name, qtypeCNAME)
	if err != nil {
		return qr, nil
	}
	for _, rr := range cnameQR.RRs {
		target := strings.TrimSuffix(strings.TrimSpace(rr.Data), ".")
		if target == "" || strings.EqualFold(target, name) {
			continue
		}
		sub, err := lookupTLSAFollow(ctx, dns, target, depth+1)
		if err != nil {
			return sub, err
		}
		// The TLSA RRset is secure only when the alias that leads to it is secure too (RFC 7672 §2.2).
		sub.AD = sub.AD && cnameQR.AD
		sub.ADUnavailable = sub.ADUnavailable || cnameQR.ADUnavailable
		return sub, nil
	}
	return qr, nil
}

// hostZoneInsecure reports whether the MX host's address records were answered
// without DNSSEC validation. RFC 7672 §2.2.2: a client looks up A/AAAA first and
// does not search for TLSA when that answer is "insecure", because some unsigned
// zones fail TLSA queries. Only a definite answer without AD counts. A failed
// address lookup or a resolver without AD support leaves the question open.
func hostZoneInsecure(ctx context.Context, dns DNS, host string) bool {
	qr, err := dns.LookupRRWithMeta(ctx, host, qtypeA)
	if err != nil || qr.failed() || qr.ADUnavailable {
		return false
	}
	return !qr.AD
}
