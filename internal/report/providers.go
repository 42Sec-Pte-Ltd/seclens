package report

import (
	"io"
	"strings"
)

// ProvidersResult attributes the published records of a domain to known
// service providers. It is derived from the other results and opens no
// connection. It never changes the score.
type ProvidersResult struct {
	Status     string // info, or warn when the attribution itself is a finding
	Message    string
	Inbound    []ProviderMatch // from MX exchanges
	Senders    []ProviderMatch // from SPF include and redirect targets and DKIM selectors
	Reporting  []ProviderMatch // from DMARC rua/ruf and TLS-RPT rua destinations
	DNSHosting []ProviderMatch // from NS names

	Findings    []string
	MessageRef  *CopyRef  `json:"messageRef,omitempty"`
	FindingRefs []CopyRef `json:"findingRefs,omitempty"`
}

// ProviderMatch is one catalog entry matched by published records.
type ProviderMatch struct {
	ID       string   // stable catalog id, for example "google-workspace"
	Name     string   // display name
	Category string   // mailbox, gateway, esp, dmarc-reporting, dns-hosting, ...
	Source   string   // mx, spf, dkim, dmarc-rua, dmarc-ruf, tlsrpt-rua, or ns
	Evidence []string // the published names that matched
}

func (x *ProvidersResult) printText(w io.Writer) {
	if x == nil {
		return
	}
	var details []string
	for _, g := range []struct {
		label   string
		matches []ProviderMatch
	}{
		{"Inbound", x.Inbound},
		{"Senders", x.Senders},
		{"Reporting", x.Reporting},
		{"DNS hosting", x.DNSHosting},
	} {
		if len(g.matches) == 0 {
			continue
		}
		parts := make([]string, len(g.matches))
		for i, m := range g.matches {
			parts[i] = m.Name + " (" + m.Source + ": " + strings.Join(m.Evidence, ", ") + ")"
		}
		details = append(details, g.label+": "+strings.Join(parts, "; "))
	}
	printInfoSection(w, "Providers", x.Status, x.Message, details, x.Findings)
}
