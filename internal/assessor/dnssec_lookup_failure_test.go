package assessor

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"seclens/internal/assessor/rfc7672"
	"seclens/internal/report"
)

const (
	lfTestDS     = "30909 8 2 AABBCCDDEEFF00112233445566778899AABBCCDDEEFF00112233445566778899"
	lfTestDNSKEY = "257 3 13 AwEAAexample"

	lfDSFailedMessage     = "DNSSEC lookup error (DS query failed; signing status unknown)"
	lfDNSKEYFailedMessage = "DNSSEC not fully verified (DS present; DNSKEY lookup failed)"
	lfDSFailedIssue       = "DS lookup failed — DNSSEC status could not be determined; this does not show that the domain is unsigned"
	lfDNSKEYFailedIssue   = "DNSKEY lookup failed — DNSSEC chain could not be verified; this does not show that the zone has no DNSKEY"
	lfAbsentMessage       = "DNSSEC not detected (DS record absent)"
	lfADProbeFailedMsg    = "DNSSEC not fully verified (DS + DNSKEY present; AD probe failed)"
	lfADProbeFailedIssue  = "AD probe failed — resolver validation could not be observed; this does not show that the resolver left the AD bit unset"
)

// dnssecFailureDoH serves a mail domain under a signed TLD. dnssec decides the
// answer for the DS and DNSKEY queries of the assessed domain; returning false
// falls through to the default NOERROR answer without records.
//
// Each test uses its own TLD: the parent-zone cache is keyed by the shared
// production DNS adapter and lives for the whole test binary.
func dnssecFailureDoH(t *testing.T, domain string, dnssec func(w http.ResponseWriter, qtype string) bool) {
	t.Helper()
	dnssecFailureDoHWithTXT(t, domain, dnssec, nil)
}

// dnssecFailureDoHWithTXT is dnssecFailureDoH with the apex TXT answer, which
// the AD probe reads, replaced by txt when txt is set.
func dnssecFailureDoHWithTXT(t *testing.T, domain string, dnssec func(w http.ResponseWriter, qtype string) bool, txt func(w http.ResponseWriter)) {
	t.Helper()
	dnssecFailureDoHFixture(t, domain, dnssec, txt, "")
}

// dnssecFailureDoHFixture is the full fixture. tlsa, when set, is the TLSA
// RDATA published for the one MX host, so the domain advertises DANE.
func dnssecFailureDoHFixture(t *testing.T, domain string, dnssec func(w http.ResponseWriter, qtype string) bool, txt func(w http.ResponseWriter), tlsa string) {
	t.Helper()
	tld := domain[strings.LastIndex(domain, ".")+1:]
	mx := "mx." + domain
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		name := strings.TrimSuffix(r.URL.Query().Get("name"), ".")
		qtype := r.URL.Query().Get("type")
		switch {
		case name == domain && (qtype == "43" || qtype == "48") && dnssec(w, qtype):
		case name == domain && qtype == "15":
			writeDoH(w, 0, false, []map[string]any{rrJSON(domain, 15, "10 "+mx+".")})
		case name == mx && qtype == "1":
			writeDoH(w, 0, false, []map[string]any{rrJSON(mx, 1, "1.2.3.4")})
		case name == tld && qtype == "43":
			writeDoH(w, 0, true, []map[string]any{rrJSON(tld, 43, lfTestDS)})
		case name == "_25._tcp."+mx && qtype == "52" && tlsa != "":
			writeDoH(w, 0, true, []map[string]any{rrJSON(name, 52, tlsa)})
		case name == domain && qtype == "16" && txt != nil:
			txt(w)
		case name == domain && qtype == "16":
			writeDoH(w, 0, true, []map[string]any{rrJSON(domain, 16, "v=spf1 -all")})
		default:
			writeDoH(w, 0, false, nil)
		}
	}))
	t.Cleanup(srv.Close)
	installTestDoH(t, srv)
}

func assessForDNSSEC(t *testing.T, domain string) report.Report {
	t.Helper()
	r, err := Assess(context.Background(), domain, AssessmentOpts{Timeout: 20 * time.Second, NoMTASTSFetch: true})
	if err != nil {
		t.Fatal(err)
	}
	if r.DNSSEC == nil {
		t.Fatalf("fan-in did not finish, errors=%v", r.Errors)
	}
	if r.Profile != ProfileMail || !r.DNSSEC.TLDSupported {
		t.Fatalf("fixture: profile=%s TLDSupported=%v", r.Profile, r.DNSSEC.TLDSupported)
	}
	return r
}

func textOf(r report.Report) string {
	var buf bytes.Buffer
	r.PrintText(&buf)
	return buf.String()
}

func errorRef(r report.Report, text string) (report.CopyRef, bool) {
	for i, e := range r.Errors {
		if e == text && i < len(r.ErrorRefs) {
			return r.ErrorRefs[i], true
		}
	}
	return report.CopyRef{}, false
}

// A resolver that answers SERVFAIL for DS must not turn the domain into
// "DS record absent". The failure is visible in the check row, the issues,
// the JSON and Report.Errors, and the check earns no points.
func TestAssess_DNSSEC_DSLookupSERVFAIL(t *testing.T) {
	const domain = "example.lfdsservfail"
	dnssecFailureDoH(t, domain, func(w http.ResponseWriter, qtype string) bool {
		if qtype == "43" {
			writeDoH(w, 2, false, nil)
		} else {
			writeDoH(w, 0, true, []map[string]any{rrJSON(domain, 48, lfTestDNSKEY)})
		}
		return true
	})

	r := assessForDNSSEC(t, domain)
	d := r.DNSSEC

	if d.Status != "fail" || d.Message != lfDSFailedMessage {
		t.Fatalf("status=%q message=%q", d.Status, d.Message)
	}
	if d.DSPresent || d.DSLookupError != "SERVFAIL" || d.DNSKEYLookupError != "" || !d.DNSKEYPresent {
		t.Fatalf("result=%+v", d)
	}
	if !hasString(d.Issues, lfDSFailedIssue) {
		t.Fatalf("issues=%v", d.Issues)
	}
	for _, iss := range d.Issues {
		if strings.Contains(iss, "no DS record") {
			t.Fatalf("failed DS lookup reported as absent DS: %v", d.Issues)
		}
	}
	if d.EarnedPoints != 0 || d.MaxPoints != MaxPointsDNSSEC {
		t.Fatalf("points=%d/%d want 0/%d", d.EarnedPoints, d.MaxPoints, MaxPointsDNSSEC)
	}

	const wantErr = "DNSSEC DS lookup failed: SERVFAIL"
	if !hasString(r.Errors, wantErr) {
		t.Fatalf("errors=%v want %q", r.Errors, wantErr)
	}
	ref, ok := errorRef(r, wantErr)
	if !ok || ref.Code != "report.error.dnssec-lookup-failed" || ref.Params["rrtype"] != "DS" || ref.Params["reason"] != "SERVFAIL" {
		t.Fatalf("error ref=%+v ok=%v", ref, ok)
	}
	if d.MessageRef == nil || d.MessageRef.Code != "dnssec.message.ds-lookup-failed" {
		t.Fatalf("message ref=%+v", d.MessageRef)
	}
	if len(d.IssueRefs) != len(d.Issues) || d.IssueRefs[0].Code != "dnssec.issue.ds-lookup-failed" {
		t.Fatalf("issue refs=%+v issues=%v", d.IssueRefs, d.Issues)
	}

	text := textOf(r)
	for _, want := range []string{lfDSFailedMessage, "! " + wantErr} {
		if !strings.Contains(text, want) {
			t.Fatalf("text report lacks %q:\n%s", want, text)
		}
	}
	if strings.Contains(text, "DS record absent") {
		t.Fatalf("text report claims an absent DS:\n%s", text)
	}
	if raw := string(r.ToJSON()); !strings.Contains(raw, `"dsLookupError": "SERVFAIL"`) {
		t.Fatalf("JSON lacks dsLookupError: %s", raw)
	}
}

// A transport failure (HTTP 500 from the resolver) on DNSKEY with DS present
// keeps the DS-only tier and says the DNSKEY lookup failed, not that it is missing.
func TestAssess_DNSSEC_DNSKEYLookupErrorWithDS(t *testing.T) {
	const domain = "example.lfkeyerror"
	dnssecFailureDoH(t, domain, func(w http.ResponseWriter, qtype string) bool {
		if qtype == "48" {
			http.Error(w, "upstream broke", http.StatusInternalServerError)
		} else {
			writeDoH(w, 0, true, []map[string]any{rrJSON(domain, 43, lfTestDS)})
		}
		return true
	})

	r := assessForDNSSEC(t, domain)
	d := r.DNSSEC

	if d.Status != "warn" || d.Message != lfDNSKEYFailedMessage {
		t.Fatalf("status=%q message=%q", d.Status, d.Message)
	}
	if !d.DSPresent || d.DNSKEYPresent || d.DSLookupError != "" {
		t.Fatalf("result=%+v", d)
	}
	if !strings.Contains(d.DNSKEYLookupError, "doh status 500") || strings.ContainsAny(d.DNSKEYLookupError, "\r\n") {
		t.Fatalf("DNSKEYLookupError=%q", d.DNSKEYLookupError)
	}
	if !hasString(d.Issues, lfDNSKEYFailedIssue) {
		t.Fatalf("issues=%v", d.Issues)
	}
	for _, iss := range d.Issues {
		if strings.Contains(iss, "no DNSKEY at zone apex") {
			t.Fatalf("failed DNSKEY lookup reported as missing DNSKEY: %v", d.Issues)
		}
	}
	if d.EarnedPoints != MaxPointsDNSSEC/2 || d.MaxPoints != MaxPointsDNSSEC {
		t.Fatalf("points=%d/%d want %d/%d", d.EarnedPoints, d.MaxPoints, MaxPointsDNSSEC/2, MaxPointsDNSSEC)
	}

	wantErr := "DNSSEC DNSKEY lookup failed: " + d.DNSKEYLookupError
	if !hasString(r.Errors, wantErr) {
		t.Fatalf("errors=%v want %q", r.Errors, wantErr)
	}
	ref, ok := errorRef(r, wantErr)
	if !ok || ref.Code != "report.error.dnssec-lookup-failed" || ref.Params["rrtype"] != "DNSKEY" {
		t.Fatalf("error ref=%+v ok=%v", ref, ok)
	}
	if d.MessageRef == nil || d.MessageRef.Code != "dnssec.message.dnskey-lookup-failed" {
		t.Fatalf("message ref=%+v", d.MessageRef)
	}
	if !strings.Contains(textOf(r), lfDNSKEYFailedMessage) {
		t.Fatalf("text report lacks the DNSKEY failure:\n%s", textOf(r))
	}
}

// Unchanged: NOERROR without records is a clean absence. Mail raises it to warn,
// it earns nothing, and it is not an assessment error.
func TestAssess_DNSSEC_CleanAbsenceUnchanged(t *testing.T) {
	const domain = "example.lfabsent"
	dnssecFailureDoH(t, domain, func(http.ResponseWriter, string) bool { return false })

	r := assessForDNSSEC(t, domain)
	d := r.DNSSEC

	if d.Status != "warn" || d.Message != lfAbsentMessage {
		t.Fatalf("status=%q message=%q", d.Status, d.Message)
	}
	if d.DSPresent || d.DSLookupError != "" || d.DNSKEYLookupError != "" {
		t.Fatalf("result=%+v", d)
	}
	if !hasString(d.Issues, "no DS record — domain is not DNSSEC-signed (or parent not publishing delegation)") {
		t.Fatalf("issues=%v", d.Issues)
	}
	if d.EarnedPoints != 0 || d.MaxPoints != MaxPointsDNSSEC {
		t.Fatalf("points=%d/%d", d.EarnedPoints, d.MaxPoints)
	}
	if strings.Contains(strings.Join(r.Errors, "\n"), "DNSSEC") {
		t.Fatalf("clean absence must not be an assessment error: %v", r.Errors)
	}
	if raw := string(r.ToJSON()); strings.Contains(raw, "LookupError") {
		t.Fatalf("clean absence carries a lookup error key: %s", raw)
	}
}

// Unchanged: a healthy signed zone passes with full points and no error.
func TestAssess_DNSSEC_SignedZoneUnchanged(t *testing.T) {
	const domain = "example.lfsigned"
	dnssecFailureDoH(t, domain, func(w http.ResponseWriter, qtype string) bool {
		if qtype == "43" {
			writeDoH(w, 0, true, []map[string]any{rrJSON(domain, 43, lfTestDS)})
		} else {
			writeDoH(w, 0, true, []map[string]any{rrJSON(domain, 48, lfTestDNSKEY)})
		}
		return true
	})

	r := assessForDNSSEC(t, domain)
	d := r.DNSSEC

	if d.Status != "pass" || d.Message != "DNSSEC enabled (DS + DNSKEY published; resolver AD observed)" {
		t.Fatalf("status=%q message=%q", d.Status, d.Message)
	}
	if !d.DSPresent || !d.DNSKEYPresent || d.DSLookupError != "" || d.DNSKEYLookupError != "" {
		t.Fatalf("result=%+v", d)
	}
	if d.EarnedPoints != MaxPointsDNSSEC || d.MaxPoints != MaxPointsDNSSEC {
		t.Fatalf("points=%d/%d", d.EarnedPoints, d.MaxPoints)
	}
	if strings.Contains(strings.Join(r.Errors, "\n"), "DNSSEC") {
		t.Fatalf("errors=%v", r.Errors)
	}
	if raw := string(r.ToJSON()); strings.Contains(raw, "LookupError") {
		t.Fatalf("healthy zone carries a lookup error key: %s", raw)
	}
}

// signedDNSSECAnswers answers DS and DNSKEY for a signed zone with the AD bit set.
func signedDNSSECAnswers(domain string) func(w http.ResponseWriter, qtype string) bool {
	return func(w http.ResponseWriter, qtype string) bool {
		if qtype == "43" {
			writeDoH(w, 0, true, []map[string]any{rrJSON(domain, 43, lfTestDS)})
		} else {
			writeDoH(w, 0, true, []map[string]any{rrJSON(domain, 48, lfTestDNSKEY)})
		}
		return true
	}
}

// A resolver that answers SERVFAIL to the AD probe gave no answer to read the
// bit from. The check must not say the resolver left AD unset: it reports the
// failed probe in the check row, the issues, the JSON and Report.Errors, and
// keeps the DS tier.
func TestAssess_DNSSEC_ADProbeSERVFAIL(t *testing.T) {
	const domain = "example.lfadservfail"
	dnssecFailureDoHWithTXT(t, domain, signedDNSSECAnswers(domain), func(w http.ResponseWriter) {
		writeDoH(w, 2, false, nil)
	})

	r := assessForDNSSEC(t, domain)
	d := r.DNSSEC

	if d.Status != "warn" || d.Message != lfADProbeFailedMsg {
		t.Fatalf("status=%q message=%q", d.Status, d.Message)
	}
	if !d.DSPresent || !d.DNSKEYPresent || d.DSLookupError != "" || d.DNSKEYLookupError != "" {
		t.Fatalf("result=%+v", d)
	}
	if d.ADCheck != report.ADCheckFailed || d.ADProbeError != "SERVFAIL" || d.ResolverAD || d.AD {
		t.Fatalf("adCheck=%q adProbeError=%q resolverAD=%v ad=%v", d.ADCheck, d.ADProbeError, d.ResolverAD, d.AD)
	}
	issueAt := -1
	for i, iss := range d.Issues {
		if iss == lfADProbeFailedIssue {
			issueAt = i
		}
		if strings.Contains(iss, "did not return AD") {
			t.Fatalf("failed AD probe reported as an unset AD bit: %v", d.Issues)
		}
	}
	if issueAt < 0 {
		t.Fatalf("issues=%v", d.Issues)
	}
	if d.EarnedPoints != MaxPointsDNSSEC/2 || d.MaxPoints != MaxPointsDNSSEC {
		t.Fatalf("points=%d/%d want %d/%d", d.EarnedPoints, d.MaxPoints, MaxPointsDNSSEC/2, MaxPointsDNSSEC)
	}

	const wantErr = "DNSSEC AD probe failed: SERVFAIL"
	if !hasString(r.Errors, wantErr) {
		t.Fatalf("errors=%v want %q", r.Errors, wantErr)
	}
	ref, ok := errorRef(r, wantErr)
	if !ok || ref.Code != "report.error.dnssec-ad-probe-failed" || ref.Params["reason"] != "SERVFAIL" {
		t.Fatalf("error ref=%+v ok=%v", ref, ok)
	}
	if d.MessageRef == nil || d.MessageRef.Code != "dnssec.message.ad-probe-failed" {
		t.Fatalf("message ref=%+v", d.MessageRef)
	}
	if len(d.IssueRefs) != len(d.Issues) || d.IssueRefs[issueAt].Code != "dnssec.issue.ad-probe-failed" {
		t.Fatalf("issue refs=%+v issues=%v", d.IssueRefs, d.Issues)
	}

	text := textOf(r)
	for _, want := range []string{lfADProbeFailedMsg, "! " + wantErr} {
		if !strings.Contains(text, want) {
			t.Fatalf("text report lacks %q:\n%s", want, text)
		}
	}
	raw := string(r.ToJSON())
	for _, want := range []string{`"adCheck": "failed"`, `"adProbeError": "SERVFAIL"`} {
		if !strings.Contains(raw, want) {
			t.Fatalf("JSON lacks %s: %s", want, raw)
		}
	}
}

// Unchanged: when the TXT probe gets no response at all, the DS fallback still
// supplies the AD bit, so the zone passes with full points and no error.
func TestAssess_DNSSEC_ADProbeTXTErrorFallsBackToDS(t *testing.T) {
	const domain = "example.lfadfallback"
	dnssecFailureDoHWithTXT(t, domain, signedDNSSECAnswers(domain), func(w http.ResponseWriter) {
		http.Error(w, "upstream broke", http.StatusInternalServerError)
	})

	r := assessForDNSSEC(t, domain)
	d := r.DNSSEC

	if r.SPF == nil || !strings.Contains(r.SPF.Message, "lookup error") {
		t.Fatalf("fixture: the apex TXT query must fail, spf=%+v", r.SPF)
	}
	if d.Status != "pass" || d.ADCheck != report.ADCheckObserved || d.ADProbeError != "" {
		t.Fatalf("status=%q message=%q adCheck=%q adProbeError=%q", d.Status, d.Message, d.ADCheck, d.ADProbeError)
	}
	if d.EarnedPoints != MaxPointsDNSSEC {
		t.Fatalf("points=%d/%d", d.EarnedPoints, d.MaxPoints)
	}
	if strings.Contains(strings.Join(r.Errors, "\n"), "DNSSEC") {
		t.Fatalf("errors=%v", r.Errors)
	}
	if raw := string(r.ToJSON()); strings.Contains(raw, "adProbeError") {
		t.Fatalf("completed probe carries adProbeError: %s", raw)
	}
}

// The no-mail profile keeps its 15-point DNSSEC bucket when the DS lookup
// failed. Unknown is not "TLD does not support DNSSEC", so nothing is redistributed.
func TestNullMXProfileScoring_DNSSECLookupFailureNotRedistributed(t *testing.T) {
	r := report.Report{
		Profile: "null_mx",
		MXs:     []report.MXRecord{{Pref: 0, Host: "."}},
		NullMX:  &report.NullMXResult{Status: "pass"},
		SPF:     &report.SPFResult{Present: true, Raw: "v=spf1 -all", Status: "pass"},
		DMARC:   &report.DMARCResult{Policy: "reject", Status: "pass", SyntaxOK: true},
		DNSSEC: &report.DNSSECResult{
			TLDSupported: true, DSLookupError: "SERVFAIL", Status: "fail", Message: lfDSFailedMessage,
		},
	}
	PopulateCheckScores(&r)

	if r.NullMX.MaxPoints != MaxPointsNullMXRecord || r.SPF.MaxPoints != MaxPointsNullMXSPF || r.DMARC.MaxPoints != MaxPointsNullMXDMARC {
		t.Fatalf("buckets redistributed: nullmx=%d spf=%d dmarc=%d", r.NullMX.MaxPoints, r.SPF.MaxPoints, r.DMARC.MaxPoints)
	}
	if r.DNSSEC.EarnedPoints != 0 || r.DNSSEC.MaxPoints != MaxPointsNullMXDNSSEC {
		t.Fatalf("DNSSEC points=%d/%d want 0/%d", r.DNSSEC.EarnedPoints, r.DNSSEC.MaxPoints, MaxPointsNullMXDNSSEC)
	}
	if got := ComputeScore(r); got != 85 {
		t.Fatalf("ComputeScore=%d want 85", got)
	}
}

// DANE needs the validated chain for its full tier. With the DS state unknown
// it stays on the TLSA-published tier, as it did before.
func TestDANE_DNSSECLookupFailureKeepsHalfTier(t *testing.T) {
	dane := &report.DANEResult{
		AdvertisedFor: []string{"mx.example.com"},
		MXCovered:     true,
		SyntaxOK:      true,
		Status:        "warn",
	}
	rfc7672.EnrichWithDNSSEC(dane, &report.DNSSECResult{
		TLDSupported: true, DSLookupError: "SERVFAIL", DNSKEYPresent: true, ResolverAD: true, ADCheck: report.ADCheckObserved,
	})
	if dane.DNSSECValidated || dane.Status != "warn" {
		t.Fatalf("validated=%v status=%s", dane.DNSSECValidated, dane.Status)
	}
	if earned, max := scoreDANE(dane); earned != MaxPointsDANE/2 || max != MaxPointsDANE {
		t.Fatalf("DANE points=%d/%d", earned, max)
	}
}

// The AD state is unknown after a failed probe, so DANE stays on the
// TLSA-published tier, as it did when the failed probe was reported as absent.
func TestDANE_DNSSECADProbeFailureKeepsHalfTier(t *testing.T) {
	dane := &report.DANEResult{
		AdvertisedFor: []string{"mx.example.com"},
		MXCovered:     true,
		SyntaxOK:      true,
		Status:        "warn",
	}
	rfc7672.EnrichWithDNSSEC(dane, &report.DNSSECResult{
		TLDSupported: true, DSPresent: true, DNSKEYPresent: true, SyntaxOK: true,
		ADCheck: report.ADCheckFailed, ADProbeError: "SERVFAIL",
	})
	if dane.DNSSECValidated || dane.Status != "warn" {
		t.Fatalf("validated=%v status=%s", dane.DNSSECValidated, dane.Status)
	}
	if earned, max := scoreDANE(dane); earned != MaxPointsDANE/2 || max != MaxPointsDANE {
		t.Fatalf("DANE points=%d/%d", earned, max)
	}
}

// With TLSA published for every MX and the DS lookup failed, the DNSSEC state
// is unknown. DANE keeps its TLSA-published tier and says the lookup failed:
// it does not say the resolver left AD unset or that the TLSA records are unvalidated.
func TestAssess_DANE_DNSSECLookupFailureWording(t *testing.T) {
	const (
		domain      = "example.lfdanedsfail"
		wantMessage = "DANE TLSA advertised but DNSSEC validation unknown (DNSSEC lookup failed)"
		wantIssue   = "DNSSEC lookup failed — DNSSEC validation of the TLSA records could not be determined; this does not show that the domain is unsigned"
	)
	dnssecFailureDoHFixture(t, domain, func(w http.ResponseWriter, qtype string) bool {
		if qtype == "43" {
			writeDoH(w, 2, false, nil)
		} else {
			writeDoH(w, 0, true, []map[string]any{rrJSON(domain, 48, lfTestDNSKEY)})
		}
		return true
	}, nil, "3 1 1 "+strings.Repeat("AB", 32))

	r := assessForDNSSEC(t, domain)
	if r.DNSSEC.DSLookupError != "SERVFAIL" {
		t.Fatalf("fixture: DS lookup must fail, dnssec=%+v", r.DNSSEC)
	}
	d := r.DANE
	if d == nil || len(d.AdvertisedFor) != 1 || !d.MXCovered || !d.SyntaxOK {
		t.Fatalf("fixture: TLSA must cover the MX, dane=%+v", d)
	}

	if d.Status != "warn" || d.Message != wantMessage || d.DNSSECValidated {
		t.Fatalf("status=%q message=%q validated=%v", d.Status, d.Message, d.DNSSECValidated)
	}
	issueAt := -1
	for i, iss := range d.Issues {
		if iss == wantIssue {
			issueAt = i
		}
		if strings.Contains(iss, "without DNSSEC validation") {
			t.Fatalf("unknown DNSSEC state reported as unvalidated TLSA: %v", d.Issues)
		}
	}
	if issueAt < 0 {
		t.Fatalf("issues=%v", d.Issues)
	}
	if d.EarnedPoints != MaxPointsDANE/2 || d.MaxPoints != MaxPointsDANE {
		t.Fatalf("points=%d/%d want %d/%d", d.EarnedPoints, d.MaxPoints, MaxPointsDANE/2, MaxPointsDANE)
	}
	if d.MessageRef == nil || d.MessageRef.Code != "dane.message.dnssec-lookup-failed" {
		t.Fatalf("message ref=%+v", d.MessageRef)
	}
	if len(d.IssueRefs) != len(d.Issues) || d.IssueRefs[issueAt].Code != "dane.issue.dnssec-lookup-failed" {
		t.Fatalf("issue refs=%+v issues=%v", d.IssueRefs, d.Issues)
	}
	text := textOf(r)
	if !strings.Contains(text, wantMessage) || strings.Contains(text, "resolver AD not observed") {
		t.Fatalf("text report:\n%s", text)
	}
}
