package report

import (
	"fmt"
	"io"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// SpecRef points at the document, and where known the section, that a check
// or a finding is assessed against.
type SpecRef struct {
	Doc     string `json:"doc"`               // for example "RFC 7208"
	Section string `json:"section,omitempty"` // for example "4.6.4"
	Title   string `json:"title,omitempty"`   // document title
	URL     string `json:"url,omitempty"`     // deep link to the section when Section is set
}

// RFC builds a reference to an RFC. section may be empty.
// The title is filled by BuildReferences from the document table.
func RFC(number int, section string) SpecRef {
	ref := SpecRef{
		Doc:     fmt.Sprintf("RFC %d", number),
		Section: section,
		URL:     fmt.Sprintf("https://www.rfc-editor.org/rfc/rfc%d.html", number),
	}
	if section != "" {
		ref.URL += "#section-" + section
	}
	return ref
}

// Draft builds a document-level reference to an Internet-Draft by its
// datatracker name, for example "draft-brand-indicators-for-message-identification".
func Draft(name string) SpecRef {
	return SpecRef{Doc: name, URL: "https://datatracker.ietf.org/doc/" + name + "/"}
}

// References links a report to the standards behind it.
// Checks is keyed by the Report field name ("SPF", "DMARC", "CAA", ...).
// Findings is keyed by the CopyRef code of a message or finding in this report.
type References struct {
	Checks   map[string][]SpecRef `json:"checks,omitempty"`
	Findings map[string][]SpecRef `json:"findings,omitempty"`
}

// citedSentence is one English sentence of the report with its code.
type citedSentence struct {
	code string
	text string
}

// BuildReferences returns the references for the results present in r.
// Call it after AttachCopyRefs. It returns nil when there is nothing to cite.
// It never modifies r.
func BuildReferences(r *Report) *References {
	if r == nil {
		return nil
	}
	out := &References{}
	for _, c := range checkTable {
		if c.present(r) {
			if refs := finish(c.specs, false); len(refs) > 0 {
				if out.Checks == nil {
					out.Checks = map[string][]SpecRef{}
				}
				out.Checks[c.name] = refs
			}
		}
	}
	for _, c := range collectorCopies {
		if _, covered := collectorPresence[c.check]; !covered || !collectorPresence[c.check](r) {
			continue
		}
		if refs := finish(c.specs, false); len(refs) > 0 {
			if out.Checks == nil {
				out.Checks = map[string][]SpecRef{}
			}
			out.Checks[c.check] = refs
		}
	}

	acc := map[string][]SpecRef{}
	for _, s := range sentences(r) {
		acc[s.code] = append(acc[s.code], curatedFindingSpecs[s.code]...)
		for _, c := range collectorCopies {
			acc[s.code] = append(acc[s.code], c.findingSpecs[s.code]...)
		}
		acc[s.code] = append(acc[s.code], extractRFCRefs(s.text)...)
	}
	for code, refs := range acc {
		if done := finish(refs, true); len(done) > 0 {
			if out.Findings == nil {
				out.Findings = map[string][]SpecRef{}
			}
			out.Findings[code] = done
		}
	}
	if out.Checks == nil && out.Findings == nil {
		return nil
	}
	return out
}

// sentences lists every coded sentence of the report: message, issue, finding
// and error, scored checks and collectors alike. Refs are parallel to their
// sentences; a length mismatch is ignored rather than guessed at.
func sentences(r *Report) []citedSentence {
	var out []citedSentence
	add := func(text string, ref *CopyRef) {
		if ref != nil && ref.Code != "" {
			out = append(out, citedSentence{ref.Code, text})
		}
	}
	list := func(texts []string, refs []CopyRef) {
		for i := 0; i < len(texts) && i < len(refs); i++ {
			add(texts[i], &refs[i])
		}
	}
	add(r.Message, r.MessageRef)
	list(r.Errors, r.ErrorRefs)
	for _, v := range resultViews(r) {
		add(v.message, v.messageRef)
		list(v.items, v.refs)
	}
	return out
}

// resultView is the sentence-bearing part of one check result.
type resultView struct {
	message    string
	messageRef *CopyRef
	items      []string
	refs       []CopyRef
}

func resultViews(r *Report) []resultView {
	var v []resultView
	if x := r.NullMX; x != nil {
		v = append(v, resultView{x.Message, x.MessageRef, x.Issues, x.IssueRefs})
	}
	if x := r.SPF; x != nil {
		v = append(v, resultView{x.Message, x.MessageRef, x.Issues, x.IssueRefs})
	}
	if x := r.DMARC; x != nil {
		v = append(v, resultView{x.Message, x.MessageRef, x.Issues, x.IssueRefs})
	}
	if x := r.DKIM; x != nil {
		v = append(v, resultView{x.Message, x.MessageRef, x.Issues, x.IssueRefs})
	}
	if x := r.MTASTS; x != nil {
		v = append(v, resultView{x.Message, x.MessageRef, x.Issues, x.IssueRefs})
	}
	if x := r.TLSRPT; x != nil {
		v = append(v, resultView{x.Message, x.MessageRef, x.Issues, x.IssueRefs})
	}
	if x := r.DANE; x != nil {
		v = append(v, resultView{x.Message, x.MessageRef, x.Issues, x.IssueRefs})
	}
	if x := r.DNSSEC; x != nil {
		v = append(v, resultView{x.Message, x.MessageRef, x.Issues, x.IssueRefs})
	}
	if x := r.BIMI; x != nil {
		v = append(v, resultView{x.Message, x.MessageRef, x.Findings, x.FindingRefs})
	}
	if x := r.CAA; x != nil {
		v = append(v, resultView{x.Message, x.MessageRef, x.Findings, x.FindingRefs})
	}
	if x := r.ClientAccess; x != nil {
		v = append(v, resultView{x.Message, x.MessageRef, x.Findings, x.FindingRefs})
	}
	if x := r.MXHygiene; x != nil {
		v = append(v, resultView{x.Message, x.MessageRef, x.Findings, x.FindingRefs})
	}
	if x := r.DNSSECDetail; x != nil {
		v = append(v, resultView{x.Message, x.MessageRef, x.Findings, x.FindingRefs})
	}
	if x := r.ReportDestinations; x != nil {
		v = append(v, resultView{x.Message, x.MessageRef, x.Findings, x.FindingRefs})
	}
	if x := r.Providers; x != nil {
		v = append(v, resultView{x.Message, x.MessageRef, x.Findings, x.FindingRefs})
	}
	return v
}

// sentenceRFC finds "RFC 7208 §4.6.4", "RFC 7672 section 2.1" and bare "RFC 7505".
var sentenceRFC = regexp.MustCompile(`RFC (\d{3,5})(?: (?:§|section )([0-9]+(?:\.[0-9]+)*|[A-Z](?:\.[0-9]+)*))?`)

// extractRFCRefs returns the documents a sentence names itself.
func extractRFCRefs(text string) []SpecRef {
	var out []SpecRef
	for _, m := range sentenceRFC.FindAllStringSubmatch(text, -1) {
		n, err := strconv.Atoi(m[1])
		if err != nil {
			continue
		}
		out = append(out, RFC(n, m[2]))
	}
	return out
}

// finish normalises, de-duplicates and orders refs. Checks keep the order
// the table gives them; findings are sorted so that merging sources never
// changes the output.
func finish(in []SpecRef, sorted bool) []SpecRef {
	norm := make([]SpecRef, 0, len(in))
	seen := map[[2]string]bool{}
	for _, ref := range in {
		if ref.Doc == "" {
			continue
		}
		ref = normalise(ref)
		k := [2]string{ref.Doc, ref.Section}
		if seen[k] {
			continue
		}
		seen[k] = true
		norm = append(norm, ref)
	}
	// A reference is redundant when the same document is also cited at a
	// deeper section (or any section, for a document-level reference).
	out := norm[:0:0]
	for _, ref := range norm {
		redundant := false
		for _, other := range norm {
			if other.Doc != ref.Doc || other.Section == ref.Section {
				continue
			}
			if ref.Section == "" || strings.HasPrefix(other.Section, ref.Section+".") {
				redundant = true
				break
			}
		}
		if !redundant {
			out = append(out, ref)
		}
	}
	if sorted {
		sort.SliceStable(out, func(i, j int) bool { return refLess(out[i], out[j]) })
	}
	return out
}

// normalise fills the title and fixes the anchor of an appendix, which the
// RFC HTML names "appendix-A.6" rather than "section-A.6".
func normalise(ref SpecRef) SpecRef {
	if t, ok := docTitles[ref.Doc]; ok {
		ref.Title = t
	}
	if n, ok := rfcNumber(ref.Doc); ok && ref.Section != "" && ref.Section[0] >= 'A' && ref.Section[0] <= 'Z' {
		ref.URL = fmt.Sprintf("https://www.rfc-editor.org/rfc/rfc%d.html#appendix-%s", n, ref.Section)
	}
	return ref
}

func rfcNumber(doc string) (int, bool) {
	rest, ok := strings.CutPrefix(doc, "RFC ")
	if !ok {
		return 0, false
	}
	n, err := strconv.Atoi(rest)
	return n, err == nil
}

func refLess(a, b SpecRef) bool {
	na, aok := rfcNumber(a.Doc)
	nb, bok := rfcNumber(b.Doc)
	switch {
	case aok && bok && na != nb:
		return na < nb
	case aok != bok:
		return aok
	case !aok && a.Doc != b.Doc:
		return a.Doc < b.Doc
	}
	return sectionLess(a.Section, b.Section)
}

// sectionLess orders numeric sections numerically, appendices after them.
func sectionLess(a, b string) bool {
	pa, pb := strings.Split(a, "."), strings.Split(b, ".")
	for i := 0; i < len(pa) && i < len(pb); i++ {
		if pa[i] == pb[i] {
			continue
		}
		x, ex := strconv.Atoi(pa[i])
		y, ey := strconv.Atoi(pb[i])
		switch {
		case ex == nil && ey == nil:
			return x < y
		case ex == nil:
			return true
		case ey == nil:
			return false
		}
		return pa[i] < pb[i]
	}
	return len(pa) < len(pb)
}

// docURL is the document-level link of a reference.
func docURL(ref SpecRef) string {
	if before, _, ok := strings.Cut(ref.URL, "#"); ok {
		return before
	}
	return ref.URL
}

func (x *References) printText(w io.Writer) {
	if x == nil {
		return
	}
	docs := map[string]SpecRef{}
	collect := func(m map[string][]SpecRef) {
		for _, refs := range m {
			for _, ref := range refs {
				docs[ref.Doc] = ref
			}
		}
	}
	collect(x.Checks)
	collect(x.Findings)
	if len(docs) == 0 {
		return
	}
	list := make([]SpecRef, 0, len(docs))
	for _, ref := range docs {
		list = append(list, SpecRef{Doc: ref.Doc})
	}
	sort.Slice(list, func(i, j int) bool { return refLess(list[i], list[j]) })
	fmt.Fprint(w, "\nReferences:\n")
	for _, d := range list {
		ref := docs[d.Doc]
		line := "  " + ref.Doc
		if ref.Title != "" {
			line += "  " + ref.Title
		}
		if u := docURL(ref); u != "" {
			line += "  " + u
		}
		fmt.Fprintln(w, line)
	}
}
