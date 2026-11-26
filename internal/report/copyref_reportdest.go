package report

import "regexp"

// reportDestCopy is the copy and reference table for the Report destinations collector.
// Codes use the "reportdest." prefix: "reportdest.message.<slug>" and "reportdest.finding.<slug>".
var reportDestCopy = collectorCopy{
	check: "ReportDestinations",
	specs: []SpecRef{RFC(7489, "7.1"), RFC(9989, "11.6"), RFC(9990, "4"), RFC(8460, ""), RFC(7505, "")},
	exact: map[string]string{
		"skipped (input gated)":                             "reportdest.message.skipped-gated",
		"skipped (no resolver)":                             "reportdest.message.skipped-no-resolver",
		"No report destinations published":                  "reportdest.message.none",
		"No problems found with report destinations":        "reportdest.message.ok",
		"Report destinations will not receive reports":      "reportdest.message.broken",
		"Some report destinations will not receive reports": "reportdest.message.partial",
		"Some report destinations could not be verified":    "reportdest.message.unverified",
		"Some destinations were not checked because the query budget or the time limit was reached.": "reportdest.finding.query-limit",
	},
	patterns: []findingPattern{
		{regexp.MustCompile(`^The (DMARC rua|DMARC ruf|TLS-RPT rua) destination (\S+) has no authorization record at (\S+), so compliant report generators ignore it\.$`), "reportdest.finding.auth-missing", func(m []string) map[string]any {
			return map[string]any{"source": reportDestSource(m[1]), "host": m[2], "name": m[3]}
		}},
		{regexp.MustCompile(`^The (DMARC rua|DMARC ruf|TLS-RPT rua) destination (\S+) has TXT records at (\S+) but none starts with v=DMARC1, so compliant report generators ignore it\.$`), "reportdest.finding.auth-invalid", func(m []string) map[string]any {
			return map[string]any{"source": reportDestSource(m[1]), "host": m[2], "name": m[3]}
		}},
		{regexp.MustCompile(`^The authorization for the (DMARC rua|DMARC ruf|TLS-RPT rua) destination (\S+) could not be verified because the lookup of (\S+) failed\.$`), "reportdest.finding.auth-unknown", func(m []string) map[string]any {
			return map[string]any{"source": reportDestSource(m[1]), "host": m[2], "name": m[3]}
		}},
		{regexp.MustCompile(`^The (DMARC rua|DMARC ruf|TLS-RPT rua) destination host (\S+) does not exist \(NXDOMAIN\), so reports sent there bounce\.$`), "reportdest.finding.host-nxdomain", func(m []string) map[string]any {
			return map[string]any{"source": reportDestSource(m[1]), "host": m[2]}
		}},
		{regexp.MustCompile(`^The (DMARC rua|DMARC ruf|TLS-RPT rua) destination host (\S+) publishes a null MX, so it accepts no mail and reports sent there bounce\.$`), "reportdest.finding.null-mx", func(m []string) map[string]any {
			return map[string]any{"source": reportDestSource(m[1]), "host": m[2]}
		}},
		{regexp.MustCompile(`^The MX lookup for the (DMARC rua|DMARC ruf|TLS-RPT rua) destination host (\S+) failed, so its ability to receive mail is unknown\.$`), "reportdest.finding.mx-unknown", func(m []string) map[string]any {
			return map[string]any{"source": reportDestSource(m[1]), "host": m[2]}
		}},
		{regexp.MustCompile(`^The (DMARC rua|DMARC ruf|TLS-RPT rua) URI (.+) has no usable destination host\.$`), "reportdest.finding.no-host", func(m []string) map[string]any {
			return map[string]any{"source": reportDestSource(m[1]), "uri": m[2]}
		}},
		{regexp.MustCompile(`^Only the first (\d+) (DMARC rua|DMARC ruf|TLS-RPT rua) destinations were checked\.$`), "reportdest.finding.truncated", func(m []string) map[string]any {
			return map[string]any{"limit": atoi(m[1]), "source": reportDestSource(m[2])}
		}},
	},
	findingSpecs: map[string][]SpecRef{
		"reportdest.finding.auth-missing": {RFC(7489, "7.1"), RFC(9990, "4")},
		"reportdest.finding.auth-invalid": {RFC(7489, "7.1"), RFC(9990, "4")},
		"reportdest.finding.auth-unknown": {RFC(7489, "7.1"), RFC(9990, "4")},
		"reportdest.finding.null-mx":      {RFC(7505, "3")},
	},
}

// reportDestSource maps the English source label back to the source key.
func reportDestSource(label string) string {
	switch label {
	case "DMARC rua":
		return "dmarc-rua"
	case "DMARC ruf":
		return "dmarc-ruf"
	}
	return "tlsrpt-rua"
}
