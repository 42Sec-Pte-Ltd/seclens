package mxhygiene

import (
	"fmt"
	"net"

	"seclens/internal/report"
)

// summarize turns the assessed hosts into the unscored result.
//
// Status: fail only when every assessed exchange was looked up and is known
// not to resolve; warn for any naming or address problem; info when a failed
// lookup leaves the picture incomplete; otherwise pass. An exchange that is
// not a hostname was never looked up, so on its own it is a warn, not a fail.
// IPv6 is a neutral fact, never a defect.
func summarize(states []*hostState, omitted int, private func(net.IP) bool) report.MXHygieneResult {
	var res report.MXHygieneResult
	var notHost, missing, priv, alias, unknown []string
	var malformed, v6 int
	for _, st := range states {
		h := st.info
		res.Hosts = append(res.Hosts, h)
		malformed += st.malformed
		if st.notHost {
			notHost = append(notHost, fmt.Sprintf("MX host %s is not a hostname.", h.Host))
			continue
		}
		switch {
		case h.Resolves:
			if h.Private {
				priv = append(priv, fmt.Sprintf("MX host %s resolves only to private or non-routable addresses.", h.Host))
			}
		case st.a == failed || st.aaaa == failed:
			unknown = append(unknown, fmt.Sprintf("Could not determine whether MX host %s resolves because a lookup failed.", h.Host))
		case h.CNAME == "" && (st.a == nxdomain || st.aaaa == nxdomain):
			missing = append(missing, fmt.Sprintf("MX host %s does not exist (NXDOMAIN).", h.Host))
		default:
			missing = append(missing, fmt.Sprintf("MX host %s does not resolve to any address.", h.Host))
		}
		if h.CNAME != "" {
			alias = append(alias, fmt.Sprintf("MX host %s is an alias (CNAME) for %s.", h.Host, h.CNAME))
		}
		if publicV6(st, private) {
			v6++
		}
	}

	for _, group := range [][]string{notHost, missing, priv, alias, unknown} {
		res.Findings = append(res.Findings, group...)
	}
	if malformed > 0 {
		res.Findings = append(res.Findings, "Some MX address records could not be parsed.")
	}
	if omitted > 0 {
		res.Findings = append(res.Findings, fmt.Sprintf("%d additional MX host(s) were not assessed (limit %d).", omitted, maxHosts))
	}

	// The IPv6 fact is stated only when no AAAA lookup failed.
	n := len(states)
	res.IPv6Ready = v6 == n
	res.IPv6Partial = v6 > 0 && v6 < n
	if !aaaaFailed(states) {
		switch {
		case res.IPv6Ready:
			res.Findings = append(res.Findings, "All assessed MX hosts publish an IPv6 address.")
		case res.IPv6Partial:
			res.Findings = append(res.Findings, fmt.Sprintf("%d of %d assessed MX hosts publish an IPv6 address.", v6, n))
		default:
			res.Findings = append(res.Findings, "No assessed MX host publishes an IPv6 address.")
		}
	}

	issues := len(notHost) + len(missing) + len(priv) + len(alias)
	switch {
	case len(missing) == len(states):
		res.Status, res.Message = "fail", "No MX host resolves to an address"
	case issues > 0:
		res.Status, res.Message = "warn", "MX hosts have naming or address issues"
	case len(unknown) > 0:
		res.Status, res.Message = "info", "MX hosts could not be fully assessed"
	default:
		res.Status, res.Message = "pass", "MX hosts resolve to public addresses"
	}
	return res
}

func aaaaFailed(states []*hostState) bool {
	for _, st := range states {
		if !st.notHost && st.aaaa == failed {
			return true
		}
	}
	return false
}
