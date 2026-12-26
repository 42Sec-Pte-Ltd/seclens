package assessor

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"seclens/internal/report"
)

// mailDomainDoH answers MX for domain and delegates every other query to rest.
func mailDomainDoH(domain string, rest func(w http.ResponseWriter, name, qtype string)) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		name := strings.TrimSuffix(r.URL.Query().Get("name"), ".")
		qtype := r.URL.Query().Get("type")
		if name == domain && qtype == "15" {
			writeDoH(w, 0, false, []map[string]any{rrJSON(domain, 15, "10 mx."+domain+".")})
			return
		}
		rest(w, name, qtype)
	}))
}

func reportJSONKeys(t *testing.T, r report.Report) map[string]json.RawMessage {
	t.Helper()
	b, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]json.RawMessage
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	return m
}

// RFC 7208 §4.4, RFC 9989 §4.10.1: a resolver failure is not a missing record.
// The report says which checks were not measured and carries no score.
func TestAssess_ResolverFailureIsIncompleteNotMissing(t *testing.T) {
	// The TLD verdict of the DNSSEC check is cached per process. Each test here uses
	// a TLD of its own so the order of tests cannot change what it sees.
	const domain = "servfail.dnsfailure"
	srv := mailDomainDoH(domain, func(w http.ResponseWriter, name, qtype string) {
		writeDoH(w, 2, false, nil)
	})
	defer srv.Close()
	installTestDoH(t, srv)

	r, err := Assess(context.Background(), domain, AssessmentOpts{Timeout: 20 * time.Second})
	if err != nil {
		t.Fatal(err)
	}

	if r.Status != report.StatusIncomplete || r.Message != report.MessageIncomplete {
		t.Fatalf("status=%q message=%q errors=%v", r.Status, r.Message, r.Errors)
	}
	if r.Band != "" || r.Score != 0 {
		t.Fatalf("an incomplete report must not be graded: score=%d band=%q", r.Score, r.Band)
	}
	keys := reportJSONKeys(t, r)
	for _, k := range []string{"Score", "band", "ApplicableMax"} {
		if _, ok := keys[k]; ok {
			t.Fatalf("JSON of an incomplete report carries %q", k)
		}
	}

	if r.SPF == nil || !r.SPF.Unmeasured || r.SPF.Status != report.CheckStatusUnmeasured {
		t.Fatalf("SPF=%+v", r.SPF)
	}
	if r.SPF.Message == "No SPF record found" {
		t.Fatal("SERVFAIL was reported as a missing SPF record")
	}
	if r.DMARC == nil || !r.DMARC.Unmeasured || r.DMARC.Message == "No DMARC record published" {
		t.Fatalf("DMARC=%+v", r.DMARC)
	}
	if r.MTASTS == nil || !r.MTASTS.Unmeasured {
		t.Fatalf("MTA-STS=%+v", r.MTASTS)
	}
	if r.TLSRPT == nil || !r.TLSRPT.Unmeasured {
		t.Fatalf("TLS-RPT=%+v", r.TLSRPT)
	}
	if r.DKIM == nil || !r.DKIM.Unmeasured {
		t.Fatalf("DKIM=%+v", r.DKIM)
	}
	if r.DNSSEC == nil || !r.DNSSEC.Unmeasured {
		t.Fatalf("DNSSEC=%+v", r.DNSSEC)
	}
	errs := strings.Join(r.Errors, "\n")
	for _, want := range []string{"SPF not measured", "DMARC not measured", "DNSSEC not measured"} {
		if !strings.Contains(errs, want) {
			t.Fatalf("errors lack %q: %v", want, r.Errors)
		}
	}
	for _, c := range []struct {
		name         string
		earned, want int
	}{
		{"SPF", r.SPF.EarnedPoints, 0}, {"DMARC", r.DMARC.EarnedPoints, 0}, {"DNSSEC", r.DNSSEC.EarnedPoints, 0},
	} {
		if c.earned != c.want {
			t.Fatalf("%s earned %d points without a measurement", c.name, c.earned)
		}
	}
}

// A healthy resolver still yields a scored report. NXDOMAIN and NODATA are answers.
func TestAssess_NegativeAnswersStayScored(t *testing.T) {
	const domain = "plain.scoredzone"
	srv := mailDomainDoH(domain, func(w http.ResponseWriter, name, qtype string) {
		switch {
		case name == domain && qtype == "16":
			writeDoH(w, 0, false, []map[string]any{rrJSON(domain, 16, `"v=spf1 -all"`)})
		case name == "_dmarc."+domain && qtype == "16":
			writeDoH(w, 0, false, []map[string]any{rrJSON(name, 16, `"v=DMARC1; p=reject; rua=mailto:d@`+domain+`"`)})
		case name == "scoredzone" && qtype == "43":
			writeDoH(w, 0, true, []map[string]any{rrJSON(name, 43, "2371 13 2 E9D6FAE1DAD409B0EE20831B6B70C03C773E41A8")})
		case strings.HasPrefix(name, "_"):
			writeDoH(w, 3, false, nil)
		default:
			writeDoH(w, 0, false, nil)
		}
	})
	defer srv.Close()
	installTestDoH(t, srv)

	r, err := Assess(context.Background(), domain, AssessmentOpts{Timeout: 20 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	if r.Status != "" || r.Band == "" {
		t.Fatalf("status=%q band=%q errors=%v", r.Status, r.Band, r.Errors)
	}
	if got := UnmeasuredChecks(r); len(got) != 0 {
		t.Fatalf("unmeasured=%v", got)
	}
	if r.SPF.EarnedPoints != 20 || r.DMARC.EarnedPoints != 25 || r.Score != 45 {
		t.Fatalf("spf=%d dmarc=%d score=%d", r.SPF.EarnedPoints, r.DMARC.EarnedPoints, r.Score)
	}
	if _, ok := reportJSONKeys(t, r)["Score"]; !ok {
		t.Fatal("a complete report must carry Score")
	}
}

// One lookup that never returns must not discard the checks that finished, and must
// not turn the report into "Score 0 / Poor".
func TestAssess_TimeoutKeepsFinishedChecks(t *testing.T) {
	const domain = "slow.timeoutzone"
	srv := mailDomainDoH(domain, func(w http.ResponseWriter, name, qtype string) {
		switch {
		case name == "_mta-sts."+domain:
			time.Sleep(4 * time.Second) // past the assessment timeout below
			writeDoH(w, 0, false, nil)
		case name == domain && qtype == "16":
			writeDoH(w, 0, false, []map[string]any{rrJSON(domain, 16, `"v=spf1 -all"`)})
		case name == "_dmarc."+domain && qtype == "16":
			writeDoH(w, 0, false, []map[string]any{rrJSON(name, 16, `"v=DMARC1; p=reject; rua=mailto:d@`+domain+`"`)})
		case strings.HasPrefix(name, "_"):
			writeDoH(w, 3, false, nil)
		default:
			writeDoH(w, 0, false, nil)
		}
	})
	defer srv.Close()
	installTestDoH(t, srv)

	start := time.Now()
	r, err := Assess(context.Background(), domain, AssessmentOpts{Timeout: 1500 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	if elapsed := time.Since(start); elapsed > 3*time.Second {
		t.Fatalf("Assess returned after %s with a 1.5 s timeout", elapsed)
	}

	if r.Status != report.StatusIncomplete || r.Band != "" {
		t.Fatalf("status=%q band=%q", r.Status, r.Band)
	}
	if r.SPF == nil || r.SPF.Unmeasured || !r.SPF.Present || r.SPF.AllQualifier != "-" || r.SPF.EarnedPoints != 20 {
		t.Fatalf("finished SPF check was dropped: %+v", r.SPF)
	}
	if r.DMARC == nil || r.DMARC.Unmeasured || r.DMARC.Policy != "reject" || r.DMARC.EarnedPoints != 25 {
		t.Fatalf("finished DMARC check was dropped: %+v", r.DMARC)
	}
	if r.MTASTS == nil || !r.MTASTS.Unmeasured || r.MTASTS.Status != report.CheckStatusUnmeasured {
		t.Fatalf("MTA-STS=%+v", r.MTASTS)
	}
	if got := UnmeasuredChecks(r); len(got) != 1 || got[0] != "MTA-STS" {
		t.Fatalf("unmeasured=%v, want only MTA-STS", got)
	}
	errs := strings.Join(r.Errors, "\n")
	if !strings.Contains(errs, "assessment timed out") || !strings.Contains(errs, "MTA-STS not measured") {
		t.Fatalf("errors=%v", r.Errors)
	}
}

// Without an MX answer the profile is unknown. The report must not be graded.
func TestAssess_MXLookupFailureIsIncomplete(t *testing.T) {
	const domain = "mxfail.example"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("name") == domain && r.URL.Query().Get("type") == "15" {
			writeDoH(w, 2, false, nil)
			return
		}
		writeDoH(w, 0, false, nil)
	}))
	defer srv.Close()
	installTestDoH(t, srv)

	r, err := Assess(context.Background(), domain, AssessmentOpts{Timeout: 20 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	if r.Status != report.StatusIncomplete || r.Band != "" {
		t.Fatalf("status=%q band=%q errors=%v", r.Status, r.Band, r.Errors)
	}
	// No MX set, no host to look TLSA up for: "no resolvable MX hosts" would be a guess.
	if r.DANE == nil || !r.DANE.Unmeasured {
		t.Fatalf("DANE=%+v", r.DANE)
	}
}

// FinalizeScores is what a stored report is re-scored with. An incomplete report
// must stay ungraded there too.
func TestFinalizeScores_UnscoredReportsStayUngraded(t *testing.T) {
	for name, r := range map[string]report.Report{
		"incomplete": {
			Domain: "example.com", Profile: ProfileMail, Status: report.StatusIncomplete,
			SPF:   &report.SPFResult{Present: true, AllQualifier: "-", Status: "pass"},
			DMARC: &report.DMARCResult{Unmeasured: true, Status: report.CheckStatusUnmeasured},
		},
		"nxdomain": {Domain: "example.com", Profile: ProfileNXDOMAIN, Status: report.StatusNXDOMAIN},
	} {
		t.Run(name, func(t *testing.T) {
			r.Score, r.Band = 77, "Good" // stale values from an older write
			FinalizeScores(&r)
			if r.Score != 0 || r.Band != "" {
				t.Fatalf("score=%d band=%q", r.Score, r.Band)
			}
			if name == "incomplete" && r.SPF.EarnedPoints != 20 {
				t.Fatalf("the measured check keeps its points: %d", r.SPF.EarnedPoints)
			}
		})
	}
}

func TestUnmeasuredChecks_FollowsProfile(t *testing.T) {
	unmeasuredDKIM := &report.DKIMResult{Unmeasured: true}
	mail := report.Report{Profile: ProfileMail, DKIM: unmeasuredDKIM}
	if got := UnmeasuredChecks(mail); len(got) != 1 || got[0] != "DKIM" {
		t.Fatalf("mail profile: %v", got)
	}
	// DKIM is not scored without mail, so a stale DKIM object does not make the report incomplete.
	noMail := report.Report{Profile: ProfileNullMX, HasNullMX: true, DKIM: unmeasuredDKIM}
	if got := UnmeasuredChecks(noMail); len(got) != 0 {
		t.Fatalf("null_mx profile: %v", got)
	}
}

// A failed MX lookup is not "no mail": the report says so in a structured field.
func TestAssess_MXLookupFailureIsFlagged(t *testing.T) {
	const domain = "mxfail.mxfailtld"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeDoH(w, 2, false, nil)
	}))
	defer srv.Close()
	installTestDoH(t, srv)

	r, err := Assess(context.Background(), domain, AssessmentOpts{Timeout: 20 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	if !r.MXLookupFailed || r.IsMailEnabled {
		t.Fatalf("MXLookupFailed=%v IsMailEnabled=%v errors=%v", r.MXLookupFailed, r.IsMailEnabled, r.Errors)
	}
	if _, ok := reportJSONKeys(t, r)["mxLookupFailed"]; !ok {
		t.Fatal("mxLookupFailed missing from JSON")
	}
	var buf strings.Builder
	r.PrintText(&buf)
	if !strings.Contains(buf.String(), "Mail enabled: unknown (MX lookup failed)") {
		t.Fatalf("text output: %s", buf.String())
	}
}

func TestAssess_MXLookupOKOmitsFlag(t *testing.T) {
	r := report.Report{Domain: "ok.example"}
	b, _ := json.Marshal(r)
	if strings.Contains(string(b), "mxLookupFailed") {
		t.Fatalf("flag must be omitted when false: %s", b)
	}
}
