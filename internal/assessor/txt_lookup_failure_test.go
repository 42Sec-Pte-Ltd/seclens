package assessor

import (
	"context"
	"encoding/binary"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"seclens/internal/report"
)

// LookupTXT treats a failure RCODE as an error, as LookupMX does, so a check
// cannot read SERVFAIL as "no record". NOERROR and NXDOMAIN stay answers.
func TestDoHLookupTXT_RcodeOutcomes(t *testing.T) {
	cases := []struct {
		name    string
		body    string
		wantErr string
		wantTXT int
	}{
		{name: "records", body: txtAnswerBody, wantTXT: 1},
		{name: "NOERROR without records", body: `{"Status":0,"AD":false}`},
		{name: "NXDOMAIN", body: `{"Status":3,"AD":false}`},
		{name: "SERVFAIL", body: `{"Status":2,"AD":false}`, wantErr: "txt doh rcode 2"},
		{name: "REFUSED", body: `{"Status":5,"AD":false}`, wantErr: "txt doh rcode 5"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := newFakeDoH(t, tc.body, http.StatusOK)
			defer srv.Close()
			c := newTestPoolClient(srv.URL)

			txts, err := c.LookupTXT(context.Background(), "example.com")
			if tc.wantErr == "" {
				if err != nil || len(txts) != tc.wantTXT {
					t.Fatalf("txts=%v err=%v, want %d records and no error", txts, err, tc.wantTXT)
				}
				return
			}
			if err == nil || err.Error() != tc.wantErr || len(txts) != 0 {
				t.Fatalf("txts=%v err=%v, want error %q", txts, err, tc.wantErr)
			}
		})
	}
}

// Unchanged: LookupTXTMeta hands the RCODE to callers that classify by it (DKIM).
func TestDoHLookupTXTMeta_ServfailKeepsRcode(t *testing.T) {
	srv := newFakeDoH(t, `{"Status":2,"AD":false}`, http.StatusOK)
	defer srv.Close()
	txts, rcode, err := newTestPoolClient(srv.URL).LookupTXTMeta(context.Background(), "example.com")
	if err != nil || rcode != 2 || len(txts) != 0 {
		t.Fatalf("txts=%v rcode=%d err=%v", txts, rcode, err)
	}
}

func TestTxtFromRcode(t *testing.T) {
	cases := []struct {
		txts    []string
		rcode   int
		wantErr string
	}{
		{txts: []string{"v=spf1 -all"}, rcode: 0},
		{rcode: 0},
		{rcode: 3},
		{rcode: 1, wantErr: "txt doh rcode 1"},
		{rcode: 2, wantErr: "txt doh rcode 2"},
		{rcode: 5, wantErr: "txt doh rcode 5"},
		// Data wins over the RCODE: an answer that carries TXT is an answer.
		{txts: []string{"v=spf1 -all"}, rcode: 2},
	}
	for _, tc := range cases {
		got, err := txtFromRcode(tc.txts, tc.rcode)
		if tc.wantErr == "" {
			if err != nil || len(got) != len(tc.txts) {
				t.Errorf("txtFromRcode(%v, %d)=%v, %v", tc.txts, tc.rcode, got, err)
			}
			continue
		}
		if err == nil || err.Error() != tc.wantErr || got != nil {
			t.Errorf("txtFromRcode(%v, %d)=%v, %v want error %q", tc.txts, tc.rcode, got, err, tc.wantErr)
		}
	}
}

// The system and host:port resolvers follow the same rule as DoH.
func TestStubClientLookupTXT_RcodeOutcomes(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()

	go func() {
		buf := make([]byte, 1500)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			query := append([]byte(nil), buf[:n]...)
			if len(query) < 12 {
				continue
			}
			name, qend, err := decodeDNSName(query, 12)
			if err != nil || qend+4 > len(query) {
				continue
			}
			question := query[12 : qend+4]
			var resp []byte
			switch {
			case name == "servfail.example":
				resp = dnsResponse(query[:2], question, 2, nil)
			case name == "missing.example":
				resp = dnsResponse(query[:2], question, 3, nil)
			case name == "empty.example":
				resp = dnsResponse(query[:2], question, 0, nil)
			case binary.BigEndian.Uint16(query[qend:qend+2]) == 16:
				resp = dnsResponse(query[:2], question, 0, txtAnswer())
			default:
				resp = dnsResponse(query[:2], question, 0, nil)
			}
			_, _ = pc.WriteTo(resp, addr)
		}
	}()

	c := &stubClient{addr: pc.LocalAddr().String()}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	if txts, err := c.LookupTXT(ctx, "example.com"); err != nil || len(txts) != 1 {
		t.Fatalf("records: txts=%v err=%v", txts, err)
	}
	for _, name := range []string{"missing.example", "empty.example"} {
		if txts, err := c.LookupTXT(ctx, name); err != nil || len(txts) != 0 {
			t.Fatalf("%s: txts=%v err=%v, want a clean empty answer", name, txts, err)
		}
	}
	if txts, err := c.LookupTXT(ctx, "servfail.example"); err == nil || err.Error() != "txt doh rcode 2" || len(txts) != 0 {
		t.Fatalf("SERVFAIL: txts=%v err=%v", txts, err)
	}
	if _, rcode, err := c.LookupTXTMeta(ctx, "servfail.example"); err != nil || rcode != 2 {
		t.Fatalf("LookupTXTMeta SERVFAIL: rcode=%d err=%v", rcode, err)
	}
}

// txtFailureDoH serves a mail domain. txt decides the answer for every TXT
// query; returning false falls through to NOERROR without records.
func txtFailureDoH(t *testing.T, domain string, txt func(w http.ResponseWriter, name string) bool) {
	t.Helper()
	mx := "mx." + domain
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		name := strings.TrimSuffix(r.URL.Query().Get("name"), ".")
		qtype := r.URL.Query().Get("type")
		switch {
		case qtype == "16" && txt(w, name):
		case name == domain && qtype == "15":
			writeDoH(w, 0, false, []map[string]any{rrJSON(domain, 15, "10 "+mx+".")})
		case name == mx && qtype == "1":
			writeDoH(w, 0, false, []map[string]any{rrJSON(mx, 1, "1.2.3.4")})
		default:
			writeDoH(w, 0, false, nil)
		}
	}))
	t.Cleanup(srv.Close)
	installTestDoH(t, srv)
}

func assessMail(t *testing.T, domain string) report.Report {
	t.Helper()
	r, err := Assess(context.Background(), domain, AssessmentOpts{Timeout: 20 * time.Second, NoMTASTSFetch: true})
	if err != nil {
		t.Fatal(err)
	}
	if r.Profile != ProfileMail || r.SPF == nil || r.DMARC == nil || r.TLSRPT == nil || r.MTASTS == nil {
		t.Fatalf("fixture: profile=%s errors=%v", r.Profile, r.Errors)
	}
	return r
}

// A resolver that answers SERVFAIL for the SPF, DMARC, TLS-RPT and MTA-STS
// names must not turn them into "no record". Each check fails with a lookup
// error, earns nothing, and the failure is visible in the text report and the JSON.
func TestAssess_TXTLookupSERVFAIL(t *testing.T) {
	const (
		domain = "example.txtservfail"
		reason = "txt doh rcode 2"
	)
	failing := map[string]bool{
		domain:                 true,
		"_dmarc." + domain:     true,
		"_smtp._tls." + domain: true,
		"_mta-sts." + domain:   true,
	}
	txtFailureDoH(t, domain, func(w http.ResponseWriter, name string) bool {
		if !failing[name] {
			return false
		}
		writeDoH(w, 2, false, nil)
		return true
	})

	r := assessMail(t, domain)

	checks := []struct {
		name       string
		status     string
		message    string
		ref        *report.CopyRef
		wantCode   string
		earned     int
		absentText string
	}{
		{"SPF", r.SPF.Status, r.SPF.Message, r.SPF.MessageRef, "spf.message.lookup-error", r.SPF.EarnedPoints, "No SPF record found"},
		{"DMARC", r.DMARC.Status, r.DMARC.Message, r.DMARC.MessageRef, "dmarc.message.lookup-error", r.DMARC.EarnedPoints, "No DMARC record published"},
		{"TLS-RPT", r.TLSRPT.Status, r.TLSRPT.Message, r.TLSRPT.MessageRef, "tlsrpt.message.lookup-error", r.TLSRPT.EarnedPoints, "No TLS-RPT record"},
		{"MTA-STS", r.MTASTS.Status, r.MTASTS.Message, r.MTASTS.MessageRef, "mtasts.message.lookup-error", r.MTASTS.EarnedPoints, "No MTA-STS DNS advertisement"},
	}
	text := textOf(r)
	for _, c := range checks {
		wantMessage := c.name + " lookup error: " + reason
		if c.status != "fail" || c.message != wantMessage {
			t.Errorf("%s: status=%q message=%q, want fail %q", c.name, c.status, c.message, wantMessage)
		}
		if c.ref == nil || c.ref.Code != c.wantCode || c.ref.Params["reason"] != reason {
			t.Errorf("%s: message ref=%+v", c.name, c.ref)
		}
		if c.earned != 0 {
			t.Errorf("%s: earned %d points for an unknown state", c.name, c.earned)
		}
		if !strings.Contains(text, wantMessage) {
			t.Errorf("%s: text report lacks %q", c.name, wantMessage)
		}
		if strings.Contains(text, c.absentText) {
			t.Errorf("%s: text report claims an absent record (%q)", c.name, c.absentText)
		}
	}
	if t.Failed() {
		t.Fatalf("text report:\n%s", text)
	}

	if r.SPF.Present || r.DMARC.Present || r.TLSRPT.Present || r.MTASTS.DNSAdvertised {
		t.Fatalf("a failed lookup must not mark a record present: spf=%v dmarc=%v tlsrpt=%v mtasts=%v",
			r.SPF.Present, r.DMARC.Present, r.TLSRPT.Present, r.MTASTS.DNSAdvertised)
	}
	if r.TLSRPT.LookupError != reason || r.MTASTS.LookupError != reason {
		t.Fatalf("lookupError: tlsrpt=%q mtasts=%q", r.TLSRPT.LookupError, r.MTASTS.LookupError)
	}
	for name, issues := range map[string][]string{"SPF": r.SPF.Issues, "TLS-RPT": r.TLSRPT.Issues, "MTA-STS": r.MTASTS.Issues} {
		if !hasString(issues, "DNS lookup failed") {
			t.Errorf("%s: issues=%v", name, issues)
		}
	}
	for name, refs := range map[string][]report.CopyRef{"TLS-RPT": r.TLSRPT.IssueRefs, "MTA-STS": r.MTASTS.IssueRefs} {
		if len(refs) != 1 || refs[0].Code != "report.issue.dns-lookup-failed" {
			t.Errorf("%s: issue refs=%+v", name, refs)
		}
	}
	if raw := string(r.ToJSON()); strings.Count(raw, `"lookupError": "`+reason+`"`) != 2 {
		t.Fatalf("JSON must carry lookupError for TLS-RPT and MTA-STS: %s", raw)
	}
}

// Unchanged: NOERROR without records is a clean absence for all four checks.
func TestAssess_TXTCleanAbsenceUnchanged(t *testing.T) {
	const domain = "example.txtabsent"
	txtFailureDoH(t, domain, func(http.ResponseWriter, string) bool { return false })

	r := assessMail(t, domain)

	// Mail raises a missing SPF and DMARC to fail and a missing MTA-STS to warn.
	for _, c := range []struct{ name, status, message, wantStatus, wantMessage string }{
		{"SPF", r.SPF.Status, r.SPF.Message, "fail", "No SPF record found"},
		{"DMARC", r.DMARC.Status, r.DMARC.Message, "fail", "No DMARC record published"},
		{"TLS-RPT", r.TLSRPT.Status, r.TLSRPT.Message, "info", "No TLS-RPT record (_smtp._tls)"},
		{"MTA-STS", r.MTASTS.Status, r.MTASTS.Message, "warn", "No MTA-STS DNS advertisement (v=STSv1)"},
	} {
		if c.status != c.wantStatus || c.message != c.wantMessage {
			t.Errorf("%s: status=%q message=%q, want %q %q", c.name, c.status, c.message, c.wantStatus, c.wantMessage)
		}
	}
	if r.TLSRPT.LookupError != "" || r.MTASTS.LookupError != "" {
		t.Fatalf("lookupError: tlsrpt=%q mtasts=%q", r.TLSRPT.LookupError, r.MTASTS.LookupError)
	}
	if raw := string(r.ToJSON()); strings.Contains(raw, "lookupError") {
		t.Fatalf("clean absence carries lookupError: %s", raw)
	}
}

// A failed lookup of an include target is "DNS lookup failed", not an include
// without an SPF record. Transport errors already took this path; SERVFAIL joins them.
func TestAssess_SPFIncludeSERVFAIL(t *testing.T) {
	const (
		domain  = "example.txtincludefail"
		include = "spf.provider.txtincludefail"
	)
	txtFailureDoH(t, domain, func(w http.ResponseWriter, name string) bool {
		switch name {
		case domain:
			writeDoH(w, 0, false, []map[string]any{rrJSON(domain, 16, "v=spf1 include:"+include+" -all")})
		case include:
			writeDoH(w, 2, false, nil)
		default:
			return false
		}
		return true
	})

	r := assessMail(t, domain)

	const wantIssue = "include " + include + " issues: DNS lookup failed"
	if !r.SPF.Present || r.SPF.Status != "fail" || !hasString(r.SPF.Issues, wantIssue) {
		t.Fatalf("present=%v status=%q issues=%v", r.SPF.Present, r.SPF.Status, r.SPF.Issues)
	}
}

// A resolver that answers SERVFAIL for the TLSA name of the only MX and for
// every DKIM selector must not produce "No DANE TLSA records" or "No DKIM keys
// discovered". Both checks fail with a lookup error and earn nothing.
func TestAssess_TLSAAndDKIMLookupSERVFAIL(t *testing.T) {
	const domain = "example.tlsadkimservfail"
	mx := "mx." + domain
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		name := strings.TrimSuffix(r.URL.Query().Get("name"), ".")
		qtype := r.URL.Query().Get("type")
		switch {
		case name == domain && qtype == "15":
			writeDoH(w, 0, false, []map[string]any{rrJSON(domain, 15, "10 "+mx+".")})
		case name == mx && qtype == "1":
			writeDoH(w, 0, false, []map[string]any{rrJSON(mx, 1, "1.2.3.4")})
		case name == "_25._tcp."+mx && qtype == "52":
			writeDoH(w, 2, false, nil)
		case strings.HasSuffix(name, "._domainkey."+domain) && qtype == "16":
			writeDoH(w, 2, false, nil)
		default:
			writeDoH(w, 0, false, nil)
		}
	}))
	t.Cleanup(srv.Close)
	installTestDoH(t, srv)

	r := assessMail(t, domain)
	if r.DANE == nil || r.DKIM == nil {
		t.Fatalf("fixture: dane=%v dkim=%v errors=%v", r.DANE, r.DKIM, r.Errors)
	}
	text := textOf(r)

	const daneMessage = "DANE lookup error: tlsa doh rcode 2"
	d := r.DANE
	if d.Status != "fail" || d.Message != daneMessage || d.LookupError != "tlsa doh rcode 2" || len(d.AdvertisedFor) != 0 {
		t.Fatalf("DANE: status=%q message=%q result=%+v", d.Status, d.Message, d)
	}
	if len(d.LookupFailedFor) != 1 || d.LookupFailedFor[0] != mx || !hasString(d.Issues, "DNS lookup failed") {
		t.Fatalf("DANE: failedFor=%v issues=%v", d.LookupFailedFor, d.Issues)
	}
	if d.MessageRef == nil || d.MessageRef.Code != "dane.message.lookup-error" || d.MessageRef.Params["reason"] != "tlsa doh rcode 2" {
		t.Fatalf("DANE: message ref=%+v", d.MessageRef)
	}
	if d.EarnedPoints != 0 || d.MaxPoints != MaxPointsDANE {
		t.Fatalf("DANE: points=%d/%d", d.EarnedPoints, d.MaxPoints)
	}

	const dkimMessage = "DKIM lookup error: txt doh rcode 2"
	k := r.DKIM
	if k.Status != "fail" || k.Message != dkimMessage || k.LookupError != "txt doh rcode 2" || len(k.SelectorsFound) != 0 {
		t.Fatalf("DKIM: status=%q message=%q result=%+v", k.Status, k.Message, k)
	}
	if k.MessageRef == nil || k.MessageRef.Code != "dkim.message.lookup-error" || !hasString(k.Issues, "DNS lookup failed") {
		t.Fatalf("DKIM: message ref=%+v issues=%v", k.MessageRef, k.Issues)
	}
	if k.EarnedPoints != 0 || k.MaxPoints != MaxPointsDKIM {
		t.Fatalf("DKIM: points=%d/%d", k.EarnedPoints, k.MaxPoints)
	}

	for _, want := range []string{daneMessage, dkimMessage} {
		if !strings.Contains(text, want) {
			t.Fatalf("text report lacks %q:\n%s", want, text)
		}
	}
	for _, not := range []string{"No DANE TLSA records found", "No DKIM keys discovered"} {
		if strings.Contains(text, not) {
			t.Fatalf("text report claims absence (%q):\n%s", not, text)
		}
	}
}
