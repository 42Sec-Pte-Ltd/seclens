package report

import (
	"fmt"
	"io"
)

// ReportDestResult is the unscored check of where DMARC and TLS-RPT reports
// are sent and whether those destinations accept them. It never changes the score.
type ReportDestResult struct {
	Status       string // pass, warn, fail, or info
	Message      string
	Destinations []ReportDestination

	Findings    []string
	MessageRef  *CopyRef  `json:"messageRef,omitempty"`
	FindingRefs []CopyRef `json:"findingRefs,omitempty"`
}

// ReportDestination is one reporting URI from a DMARC or TLS-RPT record.
type ReportDestination struct {
	Source string // dmarc-rua, dmarc-ruf, or tlsrpt-rua
	URI    string
	Scheme string // mailto or https
	Domain string // host part of the URI
	// External is true when the destination is outside the organizational
	// domain of the policy that names it.
	External bool
	// AuthorizationName is the TXT owner name a DMARC report generator queries
	// before it sends to an external destination. Empty when not applicable.
	AuthorizationName string
	// Authorization is "authorized", "missing", "invalid", "n/a", or "unknown".
	Authorization    string
	AuthorizationRaw string
	// MX is "present", "absent" (no MX; SMTP may still fall back to address
	// records), "null", "nxdomain", "n/a", or "unknown" for a mailto destination.
	MX string
}

func (x *ReportDestResult) printText(w io.Writer) {
	if x == nil {
		return
	}
	const maxLines = 12
	var details []string
	for i, d := range x.Destinations {
		if i == maxLines {
			details = append(details, fmt.Sprintf("... and %d more", len(x.Destinations)-maxLines))
			break
		}
		line := fmt.Sprintf("%s %s", d.Source, d.URI)
		if d.External {
			line += " (external, authorization: " + d.Authorization + ")"
		}
		if d.Scheme == "mailto" {
			line += " MX: " + d.MX
		}
		details = append(details, line)
	}
	printInfoSection(w, "Report destinations", x.Status, x.Message, details, x.Findings)
}
