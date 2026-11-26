package provider

import (
	"testing"

	"seclens/internal/report"
)

// TestCopyContract checks that every message and finding the collector can
// emit has a code.
func TestCopyContract(t *testing.T) {
	reports := map[string]*report.Report{
		"none":    {},
		"nil-ish": nil,
		"inbound": {MXs: []report.MXRecord{{Host: "aspmx.l.google.com"}}},
		"one":     {Nameservers: []string{"a.ns.cloudflare.com"}},
		"many":    fullReport(),
		"split":   {MXs: []report.MXRecord{{Host: "aspmx.l.google.com"}, {Host: "a.mail.protection.outlook.com"}}},
		"gateway": {MXs: []report.MXRecord{{Host: "mx1.x.pphosted.com"}}, SPF: &report.SPFResult{Includes: []string{"_spf.google.com"}}},
	}
	for name, r := range reports {
		res := Attribute(r)
		holder := &report.Report{Providers: &res}
		report.AttachCopyRefs(holder)
		if res.MessageRef == nil || res.MessageRef.Code == "" {
			t.Errorf("%s: message %q has no code", name, res.Message)
		}
		if len(res.FindingRefs) != len(res.Findings) {
			t.Errorf("%s: %d refs for %d findings", name, len(res.FindingRefs), len(res.Findings))
		}
		for i, ref := range res.FindingRefs {
			if ref.Code == "" {
				t.Errorf("%s: finding %q has no code", name, res.Findings[i])
			}
		}
	}
}
