package report

import "regexp"

// providersCopy is the copy and reference table for the Providers collector.
// Codes use the "providers." prefix: "providers.message.<slug>" and "providers.finding.<slug>".
// Attribution is catalog-based and not defined by a standard, so there are no
// specification references.
var providersCopy = collectorCopy{
	check: "Providers",
	specs: []SpecRef{},
	exact: map[string]string{
		"No providers identified": "providers.message.none",
		"1 provider identified":   "providers.message.one",
	},
	patterns: []findingPattern{
		{regexp.MustCompile(`^Inbound mail via (.+)$`), "providers.message.inbound", func(m []string) map[string]any {
			return map[string]any{"providers": m[1]}
		}},
		{regexp.MustCompile(`^(\d+) providers identified$`), "providers.message.count", func(m []string) map[string]any {
			return map[string]any{"count": atoi(m[1])}
		}},
		{regexp.MustCompile(`^Inbound mail is split across more than one mailbox provider: (.+)\.$`), "providers.finding.inbound-split", func(m []string) map[string]any {
			return map[string]any{"providers": m[1]}
		}},
		{regexp.MustCompile(`^Inbound mail is received by a secure email gateway \((.+)\) and SPF authorises a mailbox provider \((.+)\)\.$`), "providers.finding.gateway-fronts-mailbox", func(m []string) map[string]any {
			return map[string]any{"gateways": m[1], "mailboxProviders": m[2]}
		}},
	},
	findingSpecs: map[string][]SpecRef{},
}
