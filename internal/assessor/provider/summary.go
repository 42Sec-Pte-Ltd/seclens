package provider

import (
	"fmt"
	"sort"
	"strings"

	"seclens/internal/report"
)

// summarize builds the one-line message and the findings for res.
func summarize(res *report.ProvidersResult) (string, []string) {
	inbound := names(res.Inbound, "")
	ids := map[string]bool{}
	for _, g := range [][]report.ProviderMatch{res.Inbound, res.Senders, res.Reporting, res.DNSHosting} {
		for _, m := range g {
			ids[m.ID] = true
		}
	}

	var msg string
	switch {
	case len(ids) == 0:
		msg = "No providers identified"
	case len(inbound) > 0:
		msg = "Inbound mail via " + strings.Join(inbound, ", ")
	case len(ids) == 1:
		msg = "1 provider identified"
	default:
		msg = fmt.Sprintf("%d providers identified", len(ids))
	}

	var findings []string
	if mb := names(res.Inbound, "mailbox"); len(mb) > 1 {
		findings = append(findings, "Inbound mail is split across more than one mailbox provider: "+strings.Join(mb, ", ")+".")
	}
	// A gateway in front is reported only when the mailbox provider is not itself an MX target.
	gw := names(res.Inbound, "gateway")
	if len(gw) > 0 && len(names(res.Inbound, "mailbox")) == 0 {
		if mb := senderMailboxes(res.Senders); len(mb) > 0 {
			findings = append(findings, fmt.Sprintf(
				"Inbound mail is received by a secure email gateway (%s) and SPF authorises a mailbox provider (%s).",
				strings.Join(gw, ", "), strings.Join(mb, ", ")))
		}
	}
	return msg, findings
}

// names returns the sorted distinct display names of ms, restricted to
// category when it is not empty.
func names(ms []report.ProviderMatch, category string) []string {
	seen := map[string]bool{}
	var out []string
	for _, m := range ms {
		if (category != "" && m.Category != category) || seen[m.Name] {
			continue
		}
		seen[m.Name] = true
		out = append(out, m.Name)
	}
	sort.Strings(out)
	return out
}

// senderMailboxes lists mailbox providers authorised through SPF.
func senderMailboxes(ms []report.ProviderMatch) []string {
	var spf []report.ProviderMatch
	for _, m := range ms {
		if m.Source == srcSPF {
			spf = append(spf, m)
		}
	}
	return names(spf, "mailbox")
}
