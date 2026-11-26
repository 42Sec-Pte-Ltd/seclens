// Package mxhygiene collects address and naming hygiene of the MX exchanges of a domain.
package mxhygiene

import (
	"context"
	"net"
	"strings"

	"seclens/internal/assessor/dnsrr"
	"seclens/internal/report"
)

const (
	// maxHosts bounds the exchanges assessed per domain: 10 hosts x 3 queries = 30 queries at most.
	maxHosts = 10
	// maxInFlight bounds concurrent DNS queries.
	maxInFlight = 8
)

// Request is the input for one collection.
type Request struct {
	Domain string
	// MXs is the full MX RRset as published, before any address filtering.
	MXs []report.MXRecord
}

// Deps are the boundaries Check needs. Check opens no socket of its own.
type Deps struct {
	DNS  dnsrr.Lookup
	Gate dnsrr.Gate
	// IsPrivateOrLocal classifies an address as not publicly routable. Nil treats every address as public.
	IsPrivateOrLocal func(ip net.IP) bool
}

// Check collects the result for one domain. It is unscored.
// It asks A, AAAA and CNAME for each assessed exchange (at most 30 queries).
func Check(ctx context.Context, req Request, deps Deps) report.MXHygieneResult {
	domain := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(req.Domain), "."))
	if deps.Gate == nil || !deps.Gate.ValidShape(domain) || !deps.Gate.Allowed(domain) {
		return report.MXHygieneResult{Status: "info", Message: "skipped (input gated)"}
	}

	mxs, omitted := selectHosts(req.MXs)
	if len(mxs) == 0 {
		return report.MXHygieneResult{Status: "info", Message: "No MX hosts to assess"}
	}
	return summarize(assess(ctx, mxs, deps), omitted, deps.IsPrivateOrLocal)
}
