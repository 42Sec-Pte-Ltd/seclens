package report

import "regexp"

// clientAccessCopy is the copy and reference table for the Mail client access collector.
// Codes use the "clientaccess." prefix: "clientaccess.message.<slug>" and "clientaccess.finding.<slug>".
var clientAccessCopy = collectorCopy{
	check: "ClientAccess",
	specs: []SpecRef{RFC(6186, ""), RFC(8314, "")},
	exact: map[string]string{
		"skipped (input gated)":                                            "clientaccess.message.skipped",
		"No mail client SRV records published":                             "clientaccess.message.none",
		"Mail client SRV lookup incomplete":                                "clientaccess.message.incomplete",
		"Mail client SRV records published":                                "clientaccess.message.published",
		"Mail client SRV records published with issues":                    "clientaccess.message.issues",
		"Mail client SRV records declare every listed service not offered": "clientaccess.message.not-offered",
		"_submission._tcp is published without _submissions._tcp; RFC 8314 prefers implicit TLS, although port 587 can still upgrade with STARTTLS.": "clientaccess.finding.submission-starttls-only",
		"_imap._tcp is published without _imaps._tcp; RFC 8314 prefers implicit TLS, although port 143 can still upgrade with STARTTLS.":             "clientaccess.finding.imap-starttls-only",
		"_pop3._tcp is published without _pop3s._tcp; RFC 8314 prefers implicit TLS, although port 110 can still upgrade with STARTTLS.":             "clientaccess.finding.pop3-starttls-only",
	},
	patterns: []findingPattern{
		{regexp.MustCompile(`^(\d+) SRV record\(s\) at (\S+) could not be used\.$`), "clientaccess.finding.unusable-records", func(m []string) map[string]any {
			return map[string]any{"count": atoi(m[1]), "name": m[2]}
		}},
		{regexp.MustCompile(`^(_[a-z0-9]+\._tcp) advertises port (\d+), which is the (STARTTLS or cleartext|implicit TLS) port of that protocol\.$`), "clientaccess.finding.port-mismatch", func(m []string) map[string]any {
			return map[string]any{"label": m[1], "port": atoi(m[2]), "portKind": m[3]}
		}},
		{regexp.MustCompile(`^SRV lookup failed for (\d+) of (\d+) service labels\.$`), "clientaccess.finding.lookup-failed", func(m []string) map[string]any {
			return map[string]any{"failed": atoi(m[1]), "total": atoi(m[2])}
		}},
	},
	findingSpecs: map[string][]SpecRef{
		"clientaccess.finding.submission-starttls-only": {RFC(8314, "4.5.2")},
		"clientaccess.finding.imap-starttls-only":       {RFC(8314, "4.5.2")},
		"clientaccess.finding.pop3-starttls-only":       {RFC(8314, "4.5.2")},
		"clientaccess.finding.unusable-records":         {RFC(2782, "")},
		"clientaccess.finding.port-mismatch":            {RFC(8314, "3")},
	},
}
