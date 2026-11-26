package report

import (
	"fmt"
	"io"
	"strings"
)

// MXHygieneResult is the unscored address and naming hygiene of the MX hosts.
// It never changes the score.
type MXHygieneResult struct {
	Status  string // pass, warn, fail, or info
	Message string
	Hosts   []MXHostInfo
	// IPv6Ready is true when every assessed MX host publishes a public AAAA address.
	IPv6Ready bool
	// IPv6Partial is true when some but not all assessed MX hosts publish a public AAAA address.
	IPv6Partial bool

	Findings    []string
	MessageRef  *CopyRef  `json:"messageRef,omitempty"`
	FindingRefs []CopyRef `json:"findingRefs,omitempty"`
}

// MXHostInfo is the DNS view of one MX exchange.
type MXHostInfo struct {
	Host     string
	Pref     uint16
	IPv4     []string
	IPv6     []string
	CNAME    string // non-empty when the exchange name is an alias
	Resolves bool   // at least one A or AAAA address
	Private  bool   // every address is private, loopback, or otherwise not publicly routable
}

func (x *MXHygieneResult) printText(w io.Writer) {
	if x == nil {
		return
	}
	var details []string
	for _, h := range x.Hosts {
		line := fmt.Sprintf("%d %s", h.Pref, h.Host)
		if h.CNAME != "" {
			line += " (alias of " + h.CNAME + ")"
		}
		if addrs := append(append([]string{}, h.IPv4...), h.IPv6...); len(addrs) > 0 {
			line += ": " + strings.Join(addrs, " ")
		} else {
			line += ": no address"
		}
		if h.Private {
			line += " (private)"
		}
		details = append(details, line)
	}
	printInfoSection(w, "MX hygiene", x.Status, x.Message, details, x.Findings)
}
