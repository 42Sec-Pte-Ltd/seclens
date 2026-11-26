package report

import (
	"bytes"
	"encoding/json"
	"reflect"
	"regexp"
	"sort"
	"strings"
	"testing"
)

var (
	sectionForm = regexp.MustCompile(`^([0-9]+(\.[0-9]+)*|[A-Z](\.[0-9]+)*)$`)
	urlForm     = regexp.MustCompile(`^https://(www\.rfc-editor\.org/rfc/rfc[0-9]+\.html|datatracker\.ietf\.org/doc/[a-z0-9-]+/)(#(section|appendix)-[A-Za-z0-9.]+)?$`)
)

// knownCodes lists every code of the shared copy tables.
func knownCodes() map[string]bool {
	codes := map[string]bool{}
	for _, c := range exactFindings {
		codes[c] = true
	}
	for _, p := range findingPatterns {
		codes[p.code] = true
	}
	return codes
}

func checkRefShape(t *testing.T, where string, ref SpecRef) {
	t.Helper()
	if ref.Doc == "" {
		t.Errorf("%s: empty doc in %+v", where, ref)
	}
	if ref.Section != "" && !sectionForm.MatchString(ref.Section) {
		t.Errorf("%s: malformed section %q", where, ref.Section)
	}
	if !urlForm.MatchString(normalise(ref).URL) {
		t.Errorf("%s: malformed URL %q", where, normalise(ref).URL)
	}
}

func TestCuratedTableIntegrity(t *testing.T) {
	codes := knownCodes()
	for code, refs := range curatedFindingSpecs {
		if !codes[code] {
			t.Errorf("curated code %q is in neither exactFindings nor findingPatterns", code)
		}
		if len(refs) == 0 {
			t.Errorf("curated code %q has no references", code)
		}
		for _, ref := range refs {
			checkRefShape(t, code, ref)
		}
	}
	for _, c := range checkTable {
		for _, ref := range c.specs {
			checkRefShape(t, c.name, ref)
		}
	}
}

// citedDocs lists every document cited anywhere in the package.
func citedDocs() []string {
	set := map[string]bool{}
	add := func(refs []SpecRef) {
		for _, r := range refs {
			set[r.Doc] = true
		}
	}
	for _, refs := range curatedFindingSpecs {
		add(refs)
	}
	for _, c := range checkTable {
		add(c.specs)
	}
	for _, c := range collectorCopies {
		add(c.specs)
		for _, refs := range c.findingSpecs {
			add(refs)
		}
	}
	out := make([]string, 0, len(set))
	for d := range set {
		out = append(out, d)
	}
	sort.Strings(out)
	return out
}

// TestEveryCitedDocumentHasTitle fails with the list of documents that the
// collector tables cite and docTitles does not know. Add them to docTitles
// in specref_docs.go after reading the title in the RFC Editor index.
func TestEveryCitedDocumentHasTitle(t *testing.T) {
	var missing []string
	for _, d := range citedDocs() {
		if docTitles[d] == "" {
			missing = append(missing, d)
		}
	}
	if len(missing) > 0 {
		t.Errorf("documents cited without a title, add them to docTitles in specref_docs.go: %s", strings.Join(missing, ", "))
	}
}

func TestLikelyCollectorDocumentsHaveTitles(t *testing.T) {
	for _, n := range []string{"1035", "1870", "2181", "2782", "3110", "3207", "3597", "4033", "4034", "4035", "4509", "5155", "5321", "6186", "6376", "6531", "6698", "7208", "7344", "7489", "7505", "7671", "7672", "8078", "8301", "8314", "8460", "8461", "8463", "8620", "8624", "8659", "8689", "9276", "9495", "9906", "9989"} {
		if docTitles["RFC "+n] == "" {
			t.Errorf("RFC %s has no title", n)
		}
	}
}

func TestCollectorPresenceCoversCollectorCopies(t *testing.T) {
	for _, c := range collectorCopies {
		if collectorPresence[c.check] == nil {
			t.Errorf("collectorCopies entry %q has no entry in collectorPresence (specref_checks.go)", c.check)
		}
	}
}

func TestExtractRFCRefs(t *testing.T) {
	tests := []struct {
		text string
		want []SpecRef
	}{
		{"too many DNS lookups (23 > 10) — PermError per RFC 7208 §4.6.4", []SpecRef{RFC(7208, "4.6.4")}},
		{"Valid null MX (RFC 7505: single MX)", []SpecRef{RFC(7505, "")}},
		{"RFC 8461 section 3.3 and RFC 7672 §2.1.", []SpecRef{RFC(8461, "3.3"), RFC(7672, "2.1")}},
		{"see RFC 9989 §A.6", []SpecRef{RFC(9989, "A.6")}},
		{"no document named here", nil},
		{"RFC without number", nil},
	}
	for _, tc := range tests {
		got := extractRFCRefs(tc.text)
		if !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%q: got %+v want %+v", tc.text, got, tc.want)
		}
	}
}

func TestFinishDedupPruneAndOrder(t *testing.T) {
	in := []SpecRef{
		RFC(7672, ""), RFC(7672, "2.1"), RFC(7672, "2.1.1"), RFC(7672, "2.1.1"),
		RFC(7208, "4.6.4"), RFC(7208, ""), RFC(9989, "A.6"), RFC(7208, "4.10"),
	}
	got := finish(in, true)
	var keys []string
	for _, r := range got {
		keys = append(keys, r.Doc+"|"+r.Section)
	}
	want := []string{"RFC 7208|4.6.4", "RFC 7208|4.10", "RFC 7672|2.1.1", "RFC 9989|A.6"}
	if !reflect.DeepEqual(keys, want) {
		t.Fatalf("got %v want %v", keys, want)
	}
	if got[0].Title == "" {
		t.Error("title not filled")
	}
	if want := "https://www.rfc-editor.org/rfc/rfc9989.html#appendix-A.6"; got[3].URL != want {
		t.Errorf("appendix URL %q want %q", got[3].URL, want)
	}
}

func sampleReport() *Report {
	r := &Report{
		Domain: "example.com",
		SPF: &SPFResult{
			Message: "SPF present but has issues",
			Issues: []string{
				"too many DNS lookups (23 > 10) — PermError per RFC 7208 §4.6.4",
				"?all (neutral) gives almost no protection",
			},
		},
		DMARC: &DMARCResult{
			Message: "DMARC present but not fully enforcing",
			Issues:  []string{"pct=50 — only 50% of mail is subject to the policy (common during rollout)"},
		},
		NullMX: &NullMXResult{Message: "Valid null MX (RFC 7505: single MX with preference 0 pointing to .)"},
		DANE: &DANEResult{
			Message: "No DANE TLSA records found for MX hosts",
			Issues:  []string{"TLSA records without DNSSEC validation provide no security benefit (RFC 7672 §2.1 requires DNSSEC)"},
		},
	}
	AttachCopyRefs(r)
	return r
}

func sectionsOf(refs []SpecRef) []string {
	var out []string
	for _, r := range refs {
		out = append(out, r.Doc+"|"+r.Section)
	}
	return out
}

func TestBuildReferencesScoredChecks(t *testing.T) {
	got := BuildReferences(sampleReport())
	if got == nil {
		t.Fatal("nil references")
	}
	for _, name := range []string{"SPF", "DMARC", "NullMX", "DANE"} {
		if len(got.Checks[name]) == 0 {
			t.Errorf("no check refs for %s", name)
		}
	}
	for _, name := range []string{"DKIM", "MTASTS", "BIMI", "CAA"} {
		if _, ok := got.Checks[name]; ok {
			t.Errorf("check %s cited although absent", name)
		}
	}
	if d := got.Checks["DMARC"]; d[0].Doc != "RFC 9989" || d[1].Doc != "RFC 7489" || d[0].Title == "" {
		t.Errorf("DMARC check refs %+v", d)
	}
	if got, want := sectionsOf(got.Findings["spf.issue.lookups"]), []string{"RFC 7208|4.6.4"}; !reflect.DeepEqual(got, want) {
		t.Errorf("lookups %v want %v", got, want)
	}
	// the sentence cites RFC 7672 §2.1, the curated table the deeper 2.1.1
	if got, want := sectionsOf(got.Findings["dane.issue.tlsa-records-without-dnssec-validation"]), []string{"RFC 7672|2.1.1"}; !reflect.DeepEqual(got, want) {
		t.Errorf("tlsa %v want %v", got, want)
	}
	// extraction only: no curated section for the message
	if got, want := sectionsOf(got.Findings["nullmx.message.valid-null-mx-rfc-7505"]), []string{"RFC 7505|3"}; !reflect.DeepEqual(got, want) {
		t.Errorf("null mx %v want %v", got, want)
	}
	if _, ok := got.Findings["dkim.issue.rsa-floor"]; ok {
		t.Error("code absent from the report was emitted")
	}
	for k, refs := range got.Findings {
		for _, ref := range refs {
			checkRefShape(t, k, ref)
		}
	}
}

func TestBuildReferencesNilAndEmpty(t *testing.T) {
	if BuildReferences(nil) != nil {
		t.Error("nil report")
	}
	if BuildReferences(&Report{}) != nil {
		t.Error("empty report")
	}
	// A result without codes still cites its documents.
	got := BuildReferences(&Report{SPF: &SPFResult{}})
	if got == nil || len(got.Checks["SPF"]) == 0 || got.Findings != nil {
		t.Errorf("uncoded SPF: %+v", got)
	}
	// Mismatched parallel slices must not panic.
	BuildReferences(&Report{SPF: &SPFResult{Issues: []string{"a"}, IssueRefs: []CopyRef{{Code: "x"}, {Code: "y"}}}})
}

// fakeCopy replaces nothing: it is appended to collectorCopies for one test.
func withFakeCollector(t *testing.T, c *collectorCopy) {
	t.Helper()
	saved := collectorCopies
	collectorCopies = append(append([]*collectorCopy(nil), saved...), c)
	t.Cleanup(func() { collectorCopies = saved })
}

func TestBuildReferencesCollectorMerge(t *testing.T) {
	withFakeCollector(t, &collectorCopy{
		check: "CAA",
		specs: []SpecRef{RFC(8659, ""), RFC(9495, "")},
		findingSpecs: map[string][]SpecRef{
			"fake.finding.one": {RFC(8659, "4"), RFC(8659, "4")},
		},
	})
	r := &Report{CAA: &CAAResult{
		Message:     "fake message",
		Findings:    []string{"fake sentence per RFC 8659 §4 and RFC 6844", "fake sentence per RFC 8659"},
		MessageRef:  &CopyRef{Code: "fake.message.one"},
		FindingRefs: []CopyRef{{Code: "fake.finding.one"}, {Code: "fake.finding.one"}},
	}}
	got := BuildReferences(r)
	if got == nil {
		t.Fatal("nil")
	}
	if got, want := sectionsOf(got.Checks["CAA"]), []string{"RFC 8659|", "RFC 9495|"}; !reflect.DeepEqual(got, want) {
		t.Errorf("checks %v want %v", got, want)
	}
	if got, want := sectionsOf(got.Findings["fake.finding.one"]), []string{"RFC 6844|", "RFC 8659|4"}; !reflect.DeepEqual(got, want) {
		t.Errorf("merged %v want %v", got, want)
	}
	if _, ok := got.Findings["fake.message.one"]; ok {
		t.Error("message without any reference emitted")
	}
	if BuildReferences(&Report{}) != nil {
		t.Error("collector cited although its result is absent")
	}
}

func TestBuildReferencesDeterministicAndPure(t *testing.T) {
	r := sampleReport()
	before, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	first, _ := json.Marshal(BuildReferences(r))
	for i := 0; i < 20; i++ {
		again, _ := json.Marshal(BuildReferences(r))
		if !bytes.Equal(first, again) {
			t.Fatalf("run %d differs", i)
		}
	}
	after, _ := json.Marshal(r)
	if !bytes.Equal(before, after) {
		t.Error("BuildReferences modified the report")
	}
	if r.References != nil {
		t.Error("BuildReferences set Report.References")
	}
}

func TestReferencesPrintText(t *testing.T) {
	var nilRefs *References
	var buf bytes.Buffer
	nilRefs.printText(&buf)
	(&References{}).printText(&buf)
	if buf.Len() != 0 {
		t.Fatalf("output for nothing: %q", buf.String())
	}
	x := BuildReferences(sampleReport())
	x.printText(&buf)
	out := buf.String()
	if !strings.Contains(out, "\nReferences:\n") {
		t.Fatalf("no heading: %q", out)
	}
	lines := strings.Split(strings.TrimSpace(out), "\n")[1:]
	if len(lines) != 7 { // 6698, 7208, 7489, 7505, 7671, 7672, 9989
		t.Fatalf("lines %d: %q", len(lines), out)
	}
	var docs []string
	for _, l := range lines {
		if strings.Count(l, "#") > 0 {
			t.Errorf("per-section link in %q", l)
		}
		docs = append(docs, strings.Fields(l)[0]+" "+strings.Fields(l)[1])
	}
	if !sort.StringsAreSorted(docs) {
		t.Errorf("not sorted: %v", docs)
	}
	if !strings.Contains(out, "  RFC 7208  Sender Policy Framework (SPF) for Authorizing Use of Domains in Email, Version 1  https://www.rfc-editor.org/rfc/rfc7208.html\n") {
		t.Errorf("line format: %q", out)
	}
}

func TestPrintTextUntitledDocument(t *testing.T) {
	var buf bytes.Buffer
	(&References{Checks: map[string][]SpecRef{"X": {RFC(99999, "1")}}}).printText(&buf)
	if want := "\nReferences:\n  RFC 99999  https://www.rfc-editor.org/rfc/rfc99999.html\n"; buf.String() != want {
		t.Errorf("got %q want %q", buf.String(), want)
	}
}
