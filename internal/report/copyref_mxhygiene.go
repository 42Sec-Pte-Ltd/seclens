package report

import "regexp"

// mxHygieneCopy is the copy and reference table for the MX hygiene collector.
// Codes use the "mxhygiene." prefix: "mxhygiene.message.<slug>" and "mxhygiene.finding.<slug>".
var mxHygieneCopy = collectorCopy{
	check: "MXHygiene",
	specs: []SpecRef{RFC(5321, ""), RFC(2181, "10.3")},
	exact: map[string]string{
		"skipped (input gated)":                          "mxhygiene.message.skipped",
		"No MX hosts to assess":                          "mxhygiene.message.none",
		"MX hosts could not be fully assessed":           "mxhygiene.message.incomplete",
		"MX hosts resolve to public addresses":           "mxhygiene.message.ok",
		"MX hosts have naming or address issues":         "mxhygiene.message.issues",
		"No MX host resolves to an address":              "mxhygiene.message.unresolvable",
		"No assessed MX host publishes an IPv6 address.": "mxhygiene.finding.ipv6-none",
		"All assessed MX hosts publish an IPv6 address.": "mxhygiene.finding.ipv6-all",
		"Some MX address records could not be parsed.":   "mxhygiene.finding.malformed-address",
	},
	patterns: []findingPattern{
		{regexp.MustCompile(`^MX host (\S+) is not a hostname\.$`), "mxhygiene.finding.not-hostname", mxHostParam},
		{regexp.MustCompile(`^MX host (\S+) does not exist \(NXDOMAIN\)\.$`), "mxhygiene.finding.nxdomain", mxHostParam},
		{regexp.MustCompile(`^MX host (\S+) does not resolve to any address\.$`), "mxhygiene.finding.no-address", mxHostParam},
		{regexp.MustCompile(`^MX host (\S+) resolves only to private or non-routable addresses\.$`), "mxhygiene.finding.private-only", mxHostParam},
		{regexp.MustCompile(`^MX host (\S+) is an alias \(CNAME\) for (\S+)\.$`), "mxhygiene.finding.alias", func(m []string) map[string]any {
			return map[string]any{"host": m[1], "target": m[2]}
		}},
		{regexp.MustCompile(`^Could not determine whether MX host (\S+) resolves because a lookup failed\.$`), "mxhygiene.finding.lookup-failed", mxHostParam},
		{regexp.MustCompile(`^(\d+) of (\d+) assessed MX hosts publish an IPv6 address\.$`), "mxhygiene.finding.ipv6-some", func(m []string) map[string]any {
			return map[string]any{"count": atoi(m[1]), "total": atoi(m[2])}
		}},
		{regexp.MustCompile(`^(\d+) additional MX host\(s\) were not assessed \(limit (\d+)\)\.$`), "mxhygiene.finding.omitted", func(m []string) map[string]any {
			return map[string]any{"count": atoi(m[1]), "limit": atoi(m[2])}
		}},
	},
	findingSpecs: map[string][]SpecRef{
		"mxhygiene.finding.alias": {RFC(2181, "10.3")},
	},
}

func mxHostParam(m []string) map[string]any {
	return map[string]any{"host": m[1]}
}
