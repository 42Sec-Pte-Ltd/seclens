package report

import (
	"io"
	"strings"
)

// CAAResult is the unscored CAA collection (RFC 8659). It never changes the score.
type CAAResult struct {
	Status  string // pass, warn, fail, or info
	Message string
	// RRSetName is the name whose CAA RRset applies: the closest ancestor that publishes one.
	// Empty when no name on the path publishes CAA.
	RRSetName string
	Queried   []string
	Records   []CAARecord
	Issue     []string // issuer domains for the issue property
	IssueWild []string // issuer domains for the issuewild property
	IssueMail []string // issuer domains for the issuemail property (RFC 9495, S/MIME)
	IssueVMC  []string // issuer domains for the issuevmc property (BIMI mark certificates)
	IODEF     []string // incident report URLs

	Findings    []string
	MessageRef  *CopyRef  `json:"messageRef,omitempty"`
	FindingRefs []CopyRef `json:"findingRefs,omitempty"`
}

// CAARecord is one parsed CAA resource record.
type CAARecord struct {
	Flags    uint8
	Critical bool // issuer-critical flag (bit 0 of Flags, value 128)
	Tag      string
	Value    string
	Raw      string
}

func (x *CAAResult) printText(w io.Writer) {
	if x == nil {
		return
	}
	var details []string
	if x.RRSetName != "" {
		details = append(details, "RRset: "+x.RRSetName)
	}
	if len(x.Queried) > 0 {
		details = append(details, "Queried: "+strings.Join(x.Queried, ", "))
	}
	for _, p := range []struct {
		label string
		vals  []string
	}{
		{"issue", x.Issue},
		{"issuewild", x.IssueWild},
		{"issuemail", x.IssueMail},
		{"issuevmc", x.IssueVMC},
		{"iodef", x.IODEF},
	} {
		if len(p.vals) > 0 {
			details = append(details, p.label+": "+strings.Join(p.vals, ", "))
		}
	}
	printInfoSection(w, "CAA", x.Status, x.Message, details, x.Findings)
}
