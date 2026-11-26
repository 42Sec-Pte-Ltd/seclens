package report

import (
	"fmt"
	"io"
)

// Unscored collectors.
//
// A collector gathers additional public evidence about a domain. Like BIMI, a
// collector result is informational: ComputeScore and ComputeApplicableMax
// never read it. Collectors run only when the caller opts in, so a report
// produced without them is byte-for-byte what it was before they existed.
//
// Every collector result carries the same five contract fields:
//
//	Status      string    // "pass", "warn", "fail", or "info"
//	Message     string    // one-line English summary
//	Findings    []string  // English sentences, most important first
//	MessageRef  *CopyRef  // filled by AttachCopyRefs
//	FindingRefs []CopyRef // filled by AttachCopyRefs, parallel to Findings

// collectorCopy is the copy and reference table for one collector.
// Sentences stay next to the result type that the collector owns.
type collectorCopy struct {
	// check is the Report field name and the References.Checks key, for example "CAA".
	check string
	// specs are the documents the collector assesses against.
	specs []SpecRef
	// exact maps an unchanged English sentence to a stable code.
	exact map[string]string
	// patterns classify sentences that carry values.
	patterns []findingPattern
	// findingSpecs maps a code to the sections that justify it.
	findingSpecs map[string][]SpecRef
}

// collectorCopies lists every collector table.
var collectorCopies = []*collectorCopy{
	&caaCopy,
	&clientAccessCopy,
	&mxHygieneCopy,
	&dnssecDetailCopy,
	&reportDestCopy,
	&providersCopy,
}

// classify resolves a sentence of this collector. The collector's own table is
// consulted first, so two collectors may use the same sentence (for example
// "skipped (input gated)") and each still gets its own code. A sentence the
// collector reuses from a scored check falls back to the shared tables.
func (c *collectorCopy) classify(text string) (CopyRef, bool) {
	if text == "" {
		return CopyRef{}, false
	}
	for _, p := range c.patterns {
		m := p.re.FindStringSubmatch(text)
		if m == nil {
			continue
		}
		return CopyRef{Code: p.code, Params: p.params(m)}, true
	}
	if code, ok := c.exact[text]; ok {
		return CopyRef{Code: code}, true
	}
	return classifyFinding(text)
}

func (c *collectorCopy) message(text string) *CopyRef {
	ref, ok := c.classify(text)
	if !ok {
		return nil
	}
	return &ref
}

func (c *collectorCopy) list(items []string) []CopyRef {
	if len(items) == 0 {
		return nil
	}
	out := make([]CopyRef, len(items))
	for i, item := range items {
		if ref, ok := c.classify(item); ok {
			out[i] = ref
		}
	}
	return out
}

// printInfoSection renders one unscored collector in the text report.
// details are indented fact lines. findings are rendered as a dash list.
func printInfoSection(w io.Writer, title, status, message string, details, findings []string) {
	fmt.Fprintf(w, "\n%s (informational, not scored)\n", title)
	fmt.Fprintf(w, "  Status: %s\n", status)
	if message != "" {
		fmt.Fprintf(w, "  Summary: %s\n", message)
	}
	for _, d := range details {
		fmt.Fprintf(w, "  %s\n", d)
	}
	for _, f := range findings {
		fmt.Fprintf(w, "  - %s\n", f)
	}
}

// printCollectors renders every collector result that is present.
func (r Report) printCollectors(w io.Writer) {
	if r.Providers != nil {
		r.Providers.printText(w)
	}
	if r.MXHygiene != nil {
		r.MXHygiene.printText(w)
	}
	if r.ReportDestinations != nil {
		r.ReportDestinations.printText(w)
	}
	if r.DNSSECDetail != nil {
		r.DNSSECDetail.printText(w)
	}
	if r.CAA != nil {
		r.CAA.printText(w)
	}
	if r.ClientAccess != nil {
		r.ClientAccess.printText(w)
	}
}

// attachCollectorCopyRefs fills message and finding codes on collector results.
func attachCollectorCopyRefs(r *Report) {
	if r.CAA != nil {
		r.CAA.MessageRef = caaCopy.message(r.CAA.Message)
		r.CAA.FindingRefs = caaCopy.list(r.CAA.Findings)
	}
	if r.ClientAccess != nil {
		r.ClientAccess.MessageRef = clientAccessCopy.message(r.ClientAccess.Message)
		r.ClientAccess.FindingRefs = clientAccessCopy.list(r.ClientAccess.Findings)
	}
	if r.MXHygiene != nil {
		r.MXHygiene.MessageRef = mxHygieneCopy.message(r.MXHygiene.Message)
		r.MXHygiene.FindingRefs = mxHygieneCopy.list(r.MXHygiene.Findings)
	}
	if r.DNSSECDetail != nil {
		r.DNSSECDetail.MessageRef = dnssecDetailCopy.message(r.DNSSECDetail.Message)
		r.DNSSECDetail.FindingRefs = dnssecDetailCopy.list(r.DNSSECDetail.Findings)
	}
	if r.ReportDestinations != nil {
		r.ReportDestinations.MessageRef = reportDestCopy.message(r.ReportDestinations.Message)
		r.ReportDestinations.FindingRefs = reportDestCopy.list(r.ReportDestinations.Findings)
	}
	if r.Providers != nil {
		r.Providers.MessageRef = providersCopy.message(r.Providers.Message)
		r.Providers.FindingRefs = providersCopy.list(r.Providers.Findings)
	}
}
