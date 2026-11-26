// Package reportdest checks where DMARC and TLS-RPT reports are sent and whether those destinations accept them.
package reportdest

import (
	"context"

	"seclens/internal/assessor/bimi"
	"seclens/internal/assessor/dnsrr"
	"seclens/internal/report"
)

// Request is the input for one collection.
type Request struct {
	Domain string
	// DMARC and TLSRPT are the results already computed for Domain. Either may be nil.
	DMARC  *report.DMARCResult
	TLSRPT *report.TLSRPTResult
}

// Deps are the boundaries Check needs. Check opens no socket of its own.
type Deps struct {
	DNS  dnsrr.Lookup
	Gate dnsrr.Gate
}

// Check collects the result for one domain. It is unscored.
//
// Query budget: one TXT per distinct external DMARC destination (policy
// domain plus host) and one MX per distinct mailto host, at most 16 in all
// with authorization lookups first and at most 8 in flight. Destinations
// beyond the budget are reported as unknown. https endpoints are never fetched.
func Check(ctx context.Context, req Request, deps Deps) report.ReportDestResult {
	domain := dnsrr.TrimDot(req.Domain)
	if deps.Gate == nil || !deps.Gate.ValidShape(domain) || !deps.Gate.Allowed(domain) {
		return report.ReportDestResult{Status: "info", Message: "skipped (input gated)"}
	}
	dests, notes := buildDestinations(req, deps.Gate)
	if len(dests) == 0 {
		return report.ReportDestResult{Status: "info", Message: "No report destinations published", Findings: notes}
	}
	if deps.DNS == nil {
		return report.ReportDestResult{Status: "info", Message: "skipped (no resolver)", Destinations: dests, Findings: notes}
	}

	policy := domain
	if req.DMARC != nil && req.DMARC.PolicyDomain != "" {
		policy = dnsrr.TrimDot(req.DMARC.PolicyDomain)
	}
	policyOrg := bimi.OrganizationalDomain(policy)
	domainOrg := bimi.OrganizationalDomain(domain)

	var authNames, mxHosts []string
	seenAuth, seenMX := map[string]bool{}, map[string]bool{}
	for i := range dests {
		d := &dests[i]
		if d.Source == sourceTLSRPTRUA {
			d.External = bimi.OrganizationalDomain(d.Domain) != domainOrg
		} else {
			d.External = bimi.OrganizationalDomain(d.Domain) != policyOrg
			if d.External {
				d.AuthorizationName = authName(policy, d.Domain)
				d.Authorization = "unknown"
				if len(d.AuthorizationName) <= maxNameLen && !seenAuth[d.AuthorizationName] {
					seenAuth[d.AuthorizationName] = true
					authNames = append(authNames, d.AuthorizationName)
				}
			}
		}
		if d.Scheme == "mailto" {
			d.MX = "unknown"
			if !seenMX[d.Domain] {
				seenMX[d.Domain] = true
				mxHosts = append(mxHosts, d.Domain)
			}
		}
	}
	if len(authNames) > maxQueries {
		authNames = authNames[:maxQueries]
	}
	if room := maxQueries - len(authNames); len(mxHosts) > room {
		mxHosts = mxHosts[:room]
	}

	auths := make([]authResult, len(authNames))
	mxs := make([]string, len(mxHosts))
	skippedAuth := runParallel(ctx, len(authNames), func(i int) { auths[i] = lookupAuth(ctx, deps.DNS, authNames[i]) })
	skippedMX := runParallel(ctx, len(mxHosts), func(i int) { mxs[i] = lookupMX(ctx, deps.DNS, mxHosts[i]) })

	authByName := map[string]authResult{}
	for i, n := range authNames {
		if !skippedAuth[i] {
			authByName[n] = auths[i]
		}
	}
	mxByHost := map[string]string{}
	for i, h := range mxHosts {
		if !skippedMX[i] {
			mxByHost[h] = mxs[i]
		}
	}
	unchecked := false
	for i := range dests {
		d := &dests[i]
		if d.AuthorizationName != "" {
			if a, ok := authByName[d.AuthorizationName]; ok {
				d.Authorization, d.AuthorizationRaw = a.state, a.raw
			} else {
				unchecked = true
			}
		}
		if d.MX == "unknown" {
			if m, ok := mxByHost[d.Domain]; ok {
				d.MX = m
			} else {
				unchecked = true
			}
		}
	}
	if unchecked {
		notes = append(notes, "Some destinations were not checked because the query budget or the time limit was reached.")
	}
	return evaluate(dests, notes)
}

// destination states
const (
	stateGood = iota
	stateBad
	stateUnknown
)

func stateOf(d report.ReportDestination) int {
	switch {
	case d.Authorization == "missing" || d.Authorization == "invalid" || d.MX == "nxdomain" || d.MX == "null":
		return stateBad
	case d.Authorization == "unknown" || d.MX == "unknown":
		return stateUnknown
	}
	return stateGood
}

// evaluate derives status, message and findings. A source is broken (fail)
// when it has a definite defect and no destination that works; a defect next
// to a working destination, or an unknown outcome, is a warn.
func evaluate(dests []report.ReportDestination, notes []string) report.ReportDestResult {
	type tally struct{ good, bad, unknown int }
	tallies := map[string]*tally{}
	var order []string
	for _, d := range dests {
		t := tallies[d.Source]
		if t == nil {
			t = &tally{}
			tallies[d.Source] = t
			order = append(order, d.Source)
		}
		switch stateOf(d) {
		case stateGood:
			t.good++
		case stateBad:
			t.bad++
		default:
			t.unknown++
		}
	}
	status, msg := "pass", "No problems found with report destinations"
	anyBad, anyUnknown, broken := false, false, false
	for _, s := range order {
		t := tallies[s]
		anyBad = anyBad || t.bad > 0
		anyUnknown = anyUnknown || t.unknown > 0
		broken = broken || (t.bad > 0 && t.good == 0 && t.unknown == 0)
	}
	switch {
	case broken:
		status, msg = "fail", "Report destinations will not receive reports"
	case anyBad:
		status, msg = "warn", "Some report destinations will not receive reports"
	case anyUnknown:
		status, msg = "warn", "Some report destinations could not be verified"
	}
	return report.ReportDestResult{Status: status, Message: msg, Destinations: dests, Findings: findings(dests, notes)}
}

func findings(dests []report.ReportDestination, notes []string) []string {
	var auth, host, null, unknown []string
	for _, d := range dests {
		l := sourceLabel(d.Source)
		switch d.Authorization {
		case "missing":
			auth = append(auth, "The "+l+" destination "+d.Domain+" has no authorization record at "+d.AuthorizationName+", so compliant report generators ignore it.")
		case "invalid":
			auth = append(auth, "The "+l+" destination "+d.Domain+" has TXT records at "+d.AuthorizationName+" but none starts with v=DMARC1, so compliant report generators ignore it.")
		case "unknown":
			unknown = append(unknown, "The authorization for the "+l+" destination "+d.Domain+" could not be verified because the lookup of "+d.AuthorizationName+" failed.")
		}
		switch d.MX {
		case "nxdomain":
			host = append(host, "The "+l+" destination host "+d.Domain+" does not exist (NXDOMAIN), so reports sent there bounce.")
		case "null":
			null = append(null, "The "+l+" destination host "+d.Domain+" publishes a null MX, so it accepts no mail and reports sent there bounce.")
		case "unknown":
			unknown = append(unknown, "The MX lookup for the "+l+" destination host "+d.Domain+" failed, so its ability to receive mail is unknown.")
		}
	}
	var out []string
	for _, g := range [][]string{auth, host, null, unknown, notes} {
		out = append(out, dedupeStrings(g)...)
	}
	return dedupeStrings(out)
}
