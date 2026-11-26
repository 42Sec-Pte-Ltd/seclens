package rfc4035

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"

	"seclens/internal/report"
)

// failingDNS answers from answers and returns a transport error for the
// name/qtype pairs listed in errs. Everything else is NXDOMAIN.
type failingDNS struct {
	answers map[string]map[uint16]QueryResult
	errs    map[string]map[uint16]error
}

func (f *failingDNS) LookupRRWithMeta(_ context.Context, name string, qtype uint16) (QueryResult, error) {
	name = stringsTrimSuffixDot(name)
	if err := f.errs[name][qtype]; err != nil {
		return QueryResult{}, err
	}
	if qr, ok := f.answers[name][qtype]; ok {
		return qr, nil
	}
	return QueryResult{Status: rcodeNXDOMAIN}, nil
}

const (
	lfParentDS = "2371 13 2 AABBCCDDEEFF00112233445566778899AABBCCDDEEFF00112233445566778899"
	lfDS       = "2371 13 2 E9D6FAE1DAD409B0EE20831B6B70C03C773E41A8"
	lfDNSKEY   = "257 3 13 AwEAAc6h7Rfk3A1D0u1i0vYrK8mH3uG8o0o0o0o0o0o0o0o0o0o0o0o0o0o0"

	absentMessage = "DNSSEC not detected (DS record absent)"
	noDSIssue     = "no DS record — domain is not DNSSEC-signed (or parent not publishing delegation)"
	noDNSKEYIssue = "DS record present but no DNSKEY at zone apex — incomplete DNSSEC chain"
)

func hasIssue(issues []string, want string) bool {
	for _, i := range issues {
		if i == want {
			return true
		}
	}
	return false
}

// TestCheck_LookupOutcomes pins the three outcomes of the DS and DNSKEY
// queries: records, clean absence (NOERROR without records or NXDOMAIN) and a
// failed lookup (transport error or any other RCODE).
func TestCheck_LookupOutcomes(t *testing.T) {
	const domain = "signed.example.com"
	signedTXT := QueryResult{AD: true, RRs: []RR{{Data: "v=spf1 -all"}}}
	parent := map[uint16]QueryResult{qtypeDS: {RRs: []RR{{Data: lfParentDS}}}}

	cases := []struct {
		name    string
		answers map[uint16]QueryResult
		errs    map[uint16]error

		wantStatus     string
		wantMessage    string
		wantDS         bool
		wantDNSKEY     bool
		wantDSErr      string
		wantDNSKEYErr  string
		wantIssues     []string
		wantNoIssues   []string
		wantReportErrs []string
	}{
		{
			name:           "DS transport error",
			answers:        map[uint16]QueryResult{qtypeDNSKEY: {RRs: []RR{{Data: lfDNSKEY}}}, qtypeTXT: signedTXT},
			errs:           map[uint16]error{qtypeDS: errors.New("doh http: context deadline exceeded")},
			wantStatus:     "fail",
			wantMessage:    dsLookupFailedMessage,
			wantDNSKEY:     true,
			wantDSErr:      "doh http: context deadline exceeded",
			wantIssues:     []string{dsLookupFailedIssue},
			wantNoIssues:   []string{noDSIssue, dnskeyLookupFailedIssue},
			wantReportErrs: []string{"DNSSEC DS lookup failed: doh http: context deadline exceeded"},
		},
		{
			name: "DS SERVFAIL",
			answers: map[uint16]QueryResult{
				qtypeDS:     {Status: rcodeSERVFAIL},
				qtypeDNSKEY: {RRs: []RR{{Data: lfDNSKEY}}},
				qtypeTXT:    signedTXT,
			},
			wantStatus:     "fail",
			wantMessage:    dsLookupFailedMessage,
			wantDNSKEY:     true,
			wantDSErr:      "SERVFAIL",
			wantIssues:     []string{dsLookupFailedIssue},
			wantNoIssues:   []string{noDSIssue},
			wantReportErrs: []string{"DNSSEC DS lookup failed: SERVFAIL"},
		},
		{
			name: "DS REFUSED",
			answers: map[uint16]QueryResult{
				qtypeDS: {Status: 5},
			},
			wantStatus:     "fail",
			wantMessage:    dsLookupFailedMessage,
			wantDSErr:      "REFUSED",
			wantIssues:     []string{dsLookupFailedIssue},
			wantNoIssues:   []string{noDSIssue},
			wantReportErrs: []string{"DNSSEC DS lookup failed: REFUSED"},
		},
		{
			name:           "DS and DNSKEY both fail",
			errs:           map[uint16]error{qtypeDS: errors.New("upstream down"), qtypeDNSKEY: errors.New("upstream down")},
			wantStatus:     "fail",
			wantMessage:    dsLookupFailedMessage,
			wantDSErr:      "upstream down",
			wantDNSKEYErr:  "upstream down",
			wantIssues:     []string{dsLookupFailedIssue, dnskeyLookupFailedIssue},
			wantNoIssues:   []string{noDSIssue, noDNSKEYIssue},
			wantReportErrs: []string{"DNSSEC DS lookup failed: upstream down", "DNSSEC DNSKEY lookup failed: upstream down"},
		},
		{
			name:           "DNSKEY transport error with DS present",
			answers:        map[uint16]QueryResult{qtypeDS: {AD: true, RRs: []RR{{Data: lfDS}}}, qtypeTXT: signedTXT},
			errs:           map[uint16]error{qtypeDNSKEY: errors.New("doh status 429: rate limited")},
			wantStatus:     "warn",
			wantMessage:    dnskeyLookupFailedMessage,
			wantDS:         true,
			wantDNSKEYErr:  "doh status 429: rate limited",
			wantIssues:     []string{dnskeyLookupFailedIssue},
			wantNoIssues:   []string{noDNSKEYIssue, noDSIssue},
			wantReportErrs: []string{"DNSSEC DNSKEY lookup failed: doh status 429: rate limited"},
		},
		{
			name: "DNSKEY SERVFAIL with DS present",
			answers: map[uint16]QueryResult{
				qtypeDS:     {AD: true, RRs: []RR{{Data: lfDS}}},
				qtypeDNSKEY: {Status: rcodeSERVFAIL},
				qtypeTXT:    signedTXT,
			},
			wantStatus:     "warn",
			wantMessage:    dnskeyLookupFailedMessage,
			wantDS:         true,
			wantDNSKEYErr:  "SERVFAIL",
			wantIssues:     []string{dnskeyLookupFailedIssue},
			wantNoIssues:   []string{noDNSKEYIssue},
			wantReportErrs: []string{"DNSSEC DNSKEY lookup failed: SERVFAIL"},
		},
		{
			name:         "clean absence NODATA",
			answers:      map[uint16]QueryResult{qtypeDS: {Status: rcodeNOERROR}, qtypeDNSKEY: {Status: rcodeNOERROR}, qtypeTXT: {}},
			wantStatus:   "info",
			wantMessage:  absentMessage,
			wantIssues:   []string{noDSIssue},
			wantNoIssues: []string{dsLookupFailedIssue, dnskeyLookupFailedIssue},
		},
		{
			name:         "clean absence NXDOMAIN",
			answers:      map[uint16]QueryResult{qtypeDS: {Status: rcodeNXDOMAIN}, qtypeDNSKEY: {Status: rcodeNXDOMAIN}},
			wantStatus:   "info",
			wantMessage:  absentMessage,
			wantIssues:   []string{noDSIssue},
			wantNoIssues: []string{dsLookupFailedIssue, dnskeyLookupFailedIssue},
		},
		{
			// DS is cleanly absent, so the domain is unsigned at the parent whatever
			// the apex publishes: the failed DNSKEY lookup is recorded and nothing else changes.
			name:          "DNSKEY failure with DS cleanly absent",
			answers:       map[uint16]QueryResult{qtypeDS: {Status: rcodeNOERROR}, qtypeTXT: {}},
			errs:          map[uint16]error{qtypeDNSKEY: errors.New("timeout")},
			wantStatus:    "info",
			wantMessage:   absentMessage,
			wantDNSKEYErr: "timeout",
			wantIssues:    []string{noDSIssue},
			wantNoIssues:  []string{dnskeyLookupFailedIssue},
		},
		{
			name: "DS present and DNSKEY cleanly absent",
			answers: map[uint16]QueryResult{
				qtypeDS:     {AD: true, RRs: []RR{{Data: lfDS}}},
				qtypeDNSKEY: {Status: rcodeNOERROR},
				qtypeTXT:    signedTXT,
			},
			wantStatus:   "warn",
			wantMessage:  "DNSSEC partially configured (DS + resolver AD observed; DNSKEY missing)",
			wantDS:       true,
			wantIssues:   []string{noDNSKEYIssue},
			wantNoIssues: []string{dnskeyLookupFailedIssue},
		},
		{
			name: "healthy signed zone",
			answers: map[uint16]QueryResult{
				qtypeDS:     {AD: true, RRs: []RR{{Data: lfDS}}},
				qtypeDNSKEY: {RRs: []RR{{Data: lfDNSKEY}}},
				qtypeTXT:    signedTXT,
			},
			wantStatus:   "pass",
			wantMessage:  "DNSSEC enabled (DS + DNSKEY published; resolver AD observed)",
			wantDS:       true,
			wantDNSKEY:   true,
			wantNoIssues: []string{dsLookupFailedIssue, dnskeyLookupFailedIssue, noDSIssue, noDNSKEYIssue},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dns := &failingDNS{
				answers: map[string]map[uint16]QueryResult{"com": parent, domain: tc.answers},
				errs:    map[string]map[uint16]error{domain: tc.errs},
			}
			res := Check(context.Background(), Request{Domain: domain}, Deps{DNS: dns, Gate: allowGate{}})

			if !res.TLDSupported {
				t.Fatal("fixture: TLD must support DNSSEC")
			}
			if res.Status != tc.wantStatus || res.Message != tc.wantMessage {
				t.Fatalf("status=%q message=%q, want %q %q", res.Status, res.Message, tc.wantStatus, tc.wantMessage)
			}
			if res.DSPresent != tc.wantDS || res.DNSKEYPresent != tc.wantDNSKEY {
				t.Fatalf("DSPresent=%v DNSKEYPresent=%v, want %v %v", res.DSPresent, res.DNSKEYPresent, tc.wantDS, tc.wantDNSKEY)
			}
			if res.DSLookupError != tc.wantDSErr || res.DNSKEYLookupError != tc.wantDNSKEYErr {
				t.Fatalf("DSLookupError=%q DNSKEYLookupError=%q, want %q %q", res.DSLookupError, res.DNSKEYLookupError, tc.wantDSErr, tc.wantDNSKEYErr)
			}
			for _, want := range tc.wantIssues {
				if !hasIssue(res.Issues, want) {
					t.Errorf("issue %q missing from %v", want, res.Issues)
				}
			}
			for _, not := range tc.wantNoIssues {
				if hasIssue(res.Issues, not) {
					t.Errorf("issue %q must not be reported, got %v", not, res.Issues)
				}
			}
			if got := LookupErrors(&res); !reflect.DeepEqual(got, tc.wantReportErrs) {
				t.Errorf("LookupErrors=%q want %q", got, tc.wantReportErrs)
			}
			if tc.wantDSErr != "" {
				if res.FullyValidated() {
					t.Error("unknown DS state must not count as validated")
				}
				if strings.Contains(res.Message, "absent") || strings.Contains(strings.Join(res.Issues, "\n"), "not DNSSEC-signed") {
					t.Errorf("failed DS lookup presented as unsigned: message=%q issues=%v", res.Message, res.Issues)
				}
			}
		})
	}
}

// A joined multi-provider error spans lines. The stored reason is one line so
// it fits a Report.Errors entry and the text report.
func TestCheck_LookupErrorIsOneLine(t *testing.T) {
	const domain = "signed.example.com"
	dns := &failingDNS{
		answers: map[string]map[uint16]QueryResult{"com": {qtypeDS: {RRs: []RR{{Data: lfParentDS}}}}},
		errs: map[string]map[uint16]error{domain: {
			qtypeDS: errors.Join(errors.New("doh http: timeout"), errors.New("doh status 502: bad gateway")),
		}},
	}
	res := Check(context.Background(), Request{Domain: domain}, Deps{DNS: dns, Gate: allowGate{}})
	if want := "doh http: timeout doh status 502: bad gateway"; res.DSLookupError != want {
		t.Fatalf("DSLookupError=%q want %q", res.DSLookupError, want)
	}
}

func TestLookupFailureReason(t *testing.T) {
	cases := []struct {
		qr   QueryResult
		err  error
		want string
	}{
		{QueryResult{Status: 1}, nil, "FORMERR"},
		{QueryResult{Status: rcodeSERVFAIL}, nil, "SERVFAIL"},
		{QueryResult{Status: 4}, nil, "NOTIMP"},
		{QueryResult{Status: 5}, nil, "REFUSED"},
		{QueryResult{Status: 9}, nil, "RCODE 9"},
		{QueryResult{}, errors.New("  boom \n again "), "boom again"},
		{QueryResult{}, errors.New(""), "lookup error"},
	}
	for _, tc := range cases {
		if got := lookupFailureReason(tc.qr, tc.err); got != tc.want {
			t.Errorf("lookupFailureReason(%+v, %v)=%q want %q", tc.qr, tc.err, got, tc.want)
		}
	}
}

// The new fields are additive: a result without a failed lookup marshals
// without them, and a stored report without them reads back as "no failure".
func TestDNSSECResult_LookupErrorJSONIsAdditive(t *testing.T) {
	clean, err := json.Marshal(report.DNSSECResult{TLDSupported: true, DSPresent: true, DNSKEYPresent: true})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(clean), "LookupError") || strings.Contains(string(clean), "adProbeError") {
		t.Fatalf("clean result carries a lookup error key: %s", clean)
	}

	failed, err := json.Marshal(report.DNSSECResult{
		TLDSupported: true, DSLookupError: "SERVFAIL", DNSKEYLookupError: "REFUSED",
		ADCheck: report.ADCheckFailed, ADProbeError: "FORMERR",
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"dsLookupError":"SERVFAIL"`, `"dnskeyLookupError":"REFUSED"`, `"adCheck":"failed"`, `"adProbeError":"FORMERR"`} {
		if !strings.Contains(string(failed), want) {
			t.Fatalf("%s missing from %s", want, failed)
		}
	}

	var stored report.DNSSECResult
	if err := json.Unmarshal([]byte(`{"DSPresent":false,"TLDSupported":true,"Status":"info"}`), &stored); err != nil {
		t.Fatal(err)
	}
	if stored.DSLookupError != "" || stored.DNSKEYLookupError != "" || stored.ADProbeError != "" || LookupErrors(&stored) != nil {
		t.Fatalf("stored report without the fields must read as no failure: %+v", stored)
	}

	// A report stored before the "failed" outcome existed keeps its meaning.
	var storedAbsent report.DNSSECResult
	if err := json.Unmarshal([]byte(`{"DSPresent":true,"DNSKEYPresent":true,"TLDSupported":true,"adCheck":"absent"}`), &storedAbsent); err != nil {
		t.Fatal(err)
	}
	ApplyStatus(&storedAbsent)
	if storedAbsent.ADCheck != report.ADCheckAbsent || storedAbsent.Message != adAbsentMessage || storedAbsent.FullyValidated() {
		t.Fatalf("stored absent AD changed meaning: %+v", storedAbsent)
	}
}

func TestApplyStatus_LookupFailure(t *testing.T) {
	ds := &report.DNSSECResult{TLDSupported: true, DSLookupError: "SERVFAIL"}
	ApplyStatus(ds)
	if ds.Status != "fail" || ds.Message != dsLookupFailedMessage {
		t.Fatalf("DS failure: status=%q message=%q", ds.Status, ds.Message)
	}

	// An unsupported TLD is decided before any DS query, so it stays not applicable.
	na := &report.DNSSECResult{TLDSupported: false, DSLookupError: "SERVFAIL"}
	ApplyStatus(na)
	if na.Status != "info" || na.Message != notApplicableMessage {
		t.Fatalf("unsupported TLD: status=%q message=%q", na.Status, na.Message)
	}

	// GOST-only DS is a finding about the published records and outranks the unknown DNSKEY.
	gost := &report.DNSSECResult{TLDSupported: true, DSPresent: true, InsecureOnly: true, DNSKEYLookupError: "SERVFAIL"}
	ApplyStatus(gost)
	if gost.Status != "warn" || !strings.Contains(gost.Message, "GOST") {
		t.Fatalf("insecure-only DS: status=%q message=%q", gost.Status, gost.Message)
	}

	// GOST-only DS outranks the unknown AD state as well.
	gostAD := &report.DNSSECResult{TLDSupported: true, DSPresent: true, DNSKEYPresent: true, InsecureOnly: true, ADCheck: report.ADCheckFailed, ADProbeError: "SERVFAIL"}
	ApplyStatus(gostAD)
	if gostAD.Status != "warn" || !strings.Contains(gostAD.Message, "GOST") {
		t.Fatalf("insecure-only DS with failed AD probe: status=%q message=%q", gostAD.Status, gostAD.Message)
	}

	ad := &report.DNSSECResult{TLDSupported: true, DSPresent: true, DNSKEYPresent: true, SyntaxOK: true, ADCheck: report.ADCheckFailed, ADProbeError: "SERVFAIL"}
	ApplyStatus(ad)
	if ad.Status != "warn" || ad.Message != adProbeFailedMessage || ad.FullyValidated() {
		t.Fatalf("AD probe failure: status=%q message=%q validated=%v", ad.Status, ad.Message, ad.FullyValidated())
	}

	if LookupErrors(nil) != nil {
		t.Fatal("LookupErrors(nil) must be nil")
	}
}

// TestProbeAD_Outcomes pins the four outcomes of the AD probe: observed, absent
// (an answer without the bit), n/a (the resolver cannot report it) and failed
// (no probe completed). Before, a failed probe was returned as absent.
func TestProbeAD_Outcomes(t *testing.T) {
	const domain = "probe.example.com"
	boom := errors.New("doh http: timeout")
	spf := []RR{{Data: "v=spf1 -all"}}
	ds := []RR{{Data: lfDS}}

	cases := []struct {
		name          string
		txt, ds       QueryResult
		txtErr, dsErr error
		wantAD        bool
		wantNA        bool
		wantFailure   string
	}{
		{name: "TXT answer with AD", txt: QueryResult{AD: true, RRs: spf}, wantAD: true},
		{name: "TXT NODATA with AD", txt: QueryResult{AD: true}, wantAD: true},
		{name: "TXT answer without AD", txt: QueryResult{RRs: spf}},
		{name: "TXT on a resolver without AD", txt: QueryResult{ADUnavailable: true, RRs: spf}, wantNA: true},
		{
			// A parent-side DS with AD must not stand in for a zone the resolver answers SERVFAIL for.
			name: "TXT SERVFAIL does not fall back to DS",
			txt:  QueryResult{Status: rcodeSERVFAIL}, ds: QueryResult{AD: true, RRs: ds},
			wantFailure: "SERVFAIL",
		},
		{name: "TXT REFUSED", txt: QueryResult{Status: 5}, ds: QueryResult{AD: true, RRs: ds}, wantFailure: "REFUSED"},
		{name: "TXT error, DS fallback with AD", txtErr: boom, ds: QueryResult{AD: true, RRs: ds}, wantAD: true},
		{name: "TXT error, DS fallback without AD", txtErr: boom, ds: QueryResult{RRs: ds}},
		{name: "TXT error, DS fallback on a resolver without AD", txtErr: boom, ds: QueryResult{ADUnavailable: true, RRs: ds}, wantNA: true},
		{name: "TXT error, DS fallback NXDOMAIN", txtErr: boom, ds: QueryResult{Status: rcodeNXDOMAIN}},
		{name: "TXT error, DS fallback error", txtErr: boom, dsErr: errors.New("doh status 502: bad gateway"), wantFailure: "doh status 502: bad gateway"},
		{name: "TXT error, DS fallback SERVFAIL", txtErr: boom, ds: QueryResult{Status: rcodeSERVFAIL}, wantFailure: "SERVFAIL"},
		{name: "TXT NXDOMAIN, DS fallback with AD", txt: QueryResult{Status: rcodeNXDOMAIN}, ds: QueryResult{AD: true, RRs: ds}, wantAD: true},
		{name: "TXT NXDOMAIN, DS fallback error", txt: QueryResult{Status: rcodeNXDOMAIN}, dsErr: boom},
		{name: "TXT NXDOMAIN, DS fallback SERVFAIL", txt: QueryResult{Status: rcodeNXDOMAIN}, ds: QueryResult{Status: rcodeSERVFAIL}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dns := &failingDNS{
				answers: map[string]map[uint16]QueryResult{domain: {qtypeTXT: tc.txt, qtypeDS: tc.ds}},
				errs:    map[string]map[uint16]error{domain: {qtypeTXT: tc.txtErr, qtypeDS: tc.dsErr}},
			}
			ad, unavailable, failure := ProbeAD(context.Background(), domain, dns)
			if ad != tc.wantAD || unavailable != tc.wantNA || failure != tc.wantFailure {
				t.Fatalf("ad=%v unavailable=%v failure=%q, want %v %v %q", ad, unavailable, failure, tc.wantAD, tc.wantNA, tc.wantFailure)
			}
		})
	}
}

type lookupStep struct {
	qr  QueryResult
	err error
}

// sequencedDNS answers the n-th query for a type at domain from steps[qtype][n];
// the last step repeats. "com" is a signed parent and everything else is NXDOMAIN.
// Check asks DS at the domain once, and ProbeAD asks it again as its fallback.
type sequencedDNS struct {
	domain string
	steps  map[uint16][]lookupStep
	calls  map[uint16]int
}

func (s *sequencedDNS) LookupRRWithMeta(_ context.Context, name string, qtype uint16) (QueryResult, error) {
	name = stringsTrimSuffixDot(name)
	if name == "com" && qtype == qtypeDS {
		return QueryResult{RRs: []RR{{Data: lfParentDS}}}, nil
	}
	steps := s.steps[qtype]
	if name != s.domain || len(steps) == 0 {
		return QueryResult{Status: rcodeNXDOMAIN}, nil
	}
	n := s.calls[qtype]
	s.calls[qtype]++
	if n >= len(steps) {
		n = len(steps) - 1
	}
	return steps[n].qr, steps[n].err
}

const (
	adAbsentMessage = "DNSSEC partially configured (DS + DNSKEY present; resolver AD not observed)"
	adAbsentIssue   = "resolver did not return AD (Authenticated Data) — SecLens observed no AD bit and does not perform its own cryptographic chain validation"
)

// TestCheck_ADProbeOutcomes pins how Check reports the AD probe. A probe that
// did not complete is "failed" with a reason, never "absent".
func TestCheck_ADProbeOutcomes(t *testing.T) {
	const domain = "signed.example.com"
	dsOK := lookupStep{qr: QueryResult{AD: true, RRs: []RR{{Data: lfDS}}}}
	dnskeyOK := lookupStep{qr: QueryResult{AD: true, RRs: []RR{{Data: lfDNSKEY}}}}
	txtOK := lookupStep{qr: QueryResult{AD: true, RRs: []RR{{Data: "v=spf1 -all"}}}}
	servfail := lookupStep{qr: QueryResult{Status: rcodeSERVFAIL}}
	nodata := lookupStep{qr: QueryResult{Status: rcodeNOERROR}}

	cases := []struct {
		name            string
		ds, dnskey, txt []lookupStep

		wantStatus     string
		wantMessage    string
		wantADCheck    string
		wantADErr      string
		wantIssues     []string
		wantNoIssues   []string
		wantReportErrs []string
		wantValidated  bool
	}{
		{
			name: "TXT SERVFAIL with DS and DNSKEY",
			ds:   []lookupStep{dsOK}, dnskey: []lookupStep{dnskeyOK}, txt: []lookupStep{servfail},
			wantStatus:     "warn",
			wantMessage:    adProbeFailedMessage,
			wantADCheck:    report.ADCheckFailed,
			wantADErr:      "SERVFAIL",
			wantIssues:     []string{adProbeFailedIssue},
			wantNoIssues:   []string{adAbsentIssue, noDNSKEYIssue},
			wantReportErrs: []string{"DNSSEC AD probe failed: SERVFAIL"},
		},
		{
			// The reason is the last query tried: the DS fallback.
			name:           "TXT and DS fallback transport errors",
			ds:             []lookupStep{dsOK, {err: errors.New("doh http: timeout")}},
			dnskey:         []lookupStep{dnskeyOK},
			txt:            []lookupStep{{err: errors.New("doh http: connection reset")}},
			wantStatus:     "warn",
			wantMessage:    adProbeFailedMessage,
			wantADCheck:    report.ADCheckFailed,
			wantADErr:      "doh http: timeout",
			wantIssues:     []string{adProbeFailedIssue},
			wantNoIssues:   []string{adAbsentIssue},
			wantReportErrs: []string{"DNSSEC AD probe failed: doh http: timeout"},
		},
		{
			name: "DNSKEY cleanly missing and TXT SERVFAIL",
			ds:   []lookupStep{dsOK}, dnskey: []lookupStep{nodata}, txt: []lookupStep{servfail},
			wantStatus:     "warn",
			wantMessage:    adProbeFailedNoDNSKEYMessage,
			wantADCheck:    report.ADCheckFailed,
			wantADErr:      "SERVFAIL",
			wantIssues:     []string{noDNSKEYIssue, adProbeFailedIssue},
			wantNoIssues:   []string{adAbsentIssue},
			wantReportErrs: []string{"DNSSEC AD probe failed: SERVFAIL"},
		},
		{
			name: "DNSKEY lookup failed and TXT SERVFAIL",
			ds:   []lookupStep{dsOK}, dnskey: []lookupStep{servfail}, txt: []lookupStep{servfail},
			wantStatus:     "warn",
			wantMessage:    dnskeyLookupFailedMessage,
			wantADCheck:    report.ADCheckFailed,
			wantADErr:      "SERVFAIL",
			wantIssues:     []string{dnskeyLookupFailedIssue, adProbeFailedIssue},
			wantNoIssues:   []string{adAbsentIssue, noDNSKEYIssue},
			wantReportErrs: []string{"DNSSEC DNSKEY lookup failed: SERVFAIL", "DNSSEC AD probe failed: SERVFAIL"},
		},
		{
			name: "DS lookup failed and TXT SERVFAIL",
			ds:   []lookupStep{servfail}, dnskey: []lookupStep{dnskeyOK}, txt: []lookupStep{servfail},
			wantStatus:     "fail",
			wantMessage:    dsLookupFailedMessage,
			wantADCheck:    report.ADCheckFailed,
			wantADErr:      "SERVFAIL",
			wantIssues:     []string{dsLookupFailedIssue, adProbeFailedIssue},
			wantNoIssues:   []string{adAbsentIssue, noDSIssue},
			wantReportErrs: []string{"DNSSEC DS lookup failed: SERVFAIL", "DNSSEC AD probe failed: SERVFAIL"},
		},
		{
			// DS is cleanly absent, so there is no chain to validate: the failed probe
			// is recorded in the result and nothing else changes.
			name: "DS cleanly absent and TXT SERVFAIL",
			ds:   []lookupStep{nodata}, dnskey: []lookupStep{nodata}, txt: []lookupStep{servfail},
			wantStatus:   "info",
			wantMessage:  absentMessage,
			wantADCheck:  report.ADCheckFailed,
			wantADErr:    "SERVFAIL",
			wantIssues:   []string{noDSIssue},
			wantNoIssues: []string{adProbeFailedIssue, adAbsentIssue},
		},
		{
			// The DS and DNSKEY answers already showed that this resolver cannot
			// report AD, so the failed probe is n/a, as a completed one would be.
			name:          "failed probe on a resolver without AD is n/a",
			ds:            []lookupStep{{qr: QueryResult{ADUnavailable: true, RRs: []RR{{Data: lfDS}}}}, {err: errors.New("stub: timeout")}},
			dnskey:        []lookupStep{{qr: QueryResult{ADUnavailable: true, RRs: []RR{{Data: lfDNSKEY}}}}},
			txt:           []lookupStep{{err: errors.New("stub: timeout")}},
			wantStatus:    "pass",
			wantMessage:   "DNSSEC enabled (DS + DNSKEY published; AD bit n/a on this resolver)",
			wantADCheck:   report.ADCheckNA,
			wantNoIssues:  []string{adProbeFailedIssue, adAbsentIssue},
			wantValidated: true,
		},
		{
			name: "unchanged: resolver answered without AD",
			ds:   []lookupStep{dsOK}, dnskey: []lookupStep{dnskeyOK},
			txt:          []lookupStep{{qr: QueryResult{RRs: []RR{{Data: "v=spf1 -all"}}}}},
			wantStatus:   "warn",
			wantMessage:  adAbsentMessage,
			wantADCheck:  report.ADCheckAbsent,
			wantIssues:   []string{adAbsentIssue},
			wantNoIssues: []string{adProbeFailedIssue},
		},
		{
			name: "unchanged: TXT error and DS fallback carries AD",
			ds:   []lookupStep{dsOK}, dnskey: []lookupStep{dnskeyOK},
			txt:           []lookupStep{{err: errors.New("doh http: timeout")}},
			wantStatus:    "pass",
			wantMessage:   "DNSSEC enabled (DS + DNSKEY published; resolver AD observed)",
			wantADCheck:   report.ADCheckObserved,
			wantNoIssues:  []string{adProbeFailedIssue, adAbsentIssue},
			wantValidated: true,
		},
		{
			name: "unchanged: healthy signed zone",
			ds:   []lookupStep{dsOK}, dnskey: []lookupStep{dnskeyOK}, txt: []lookupStep{txtOK},
			wantStatus:    "pass",
			wantMessage:   "DNSSEC enabled (DS + DNSKEY published; resolver AD observed)",
			wantADCheck:   report.ADCheckObserved,
			wantNoIssues:  []string{adProbeFailedIssue, adAbsentIssue},
			wantValidated: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dns := &sequencedDNS{
				domain: domain,
				steps:  map[uint16][]lookupStep{qtypeDS: tc.ds, qtypeDNSKEY: tc.dnskey, qtypeTXT: tc.txt},
				calls:  map[uint16]int{},
			}
			res := Check(context.Background(), Request{Domain: domain}, Deps{DNS: dns, Gate: allowGate{}})

			if !res.TLDSupported {
				t.Fatal("fixture: TLD must support DNSSEC")
			}
			if res.Status != tc.wantStatus || res.Message != tc.wantMessage {
				t.Fatalf("status=%q message=%q, want %q %q", res.Status, res.Message, tc.wantStatus, tc.wantMessage)
			}
			if res.ADCheck != tc.wantADCheck || res.ADProbeError != tc.wantADErr {
				t.Fatalf("ADCheck=%q ADProbeError=%q, want %q %q", res.ADCheck, res.ADProbeError, tc.wantADCheck, tc.wantADErr)
			}
			for _, want := range tc.wantIssues {
				if !hasIssue(res.Issues, want) {
					t.Errorf("issue %q missing from %v", want, res.Issues)
				}
			}
			for _, not := range tc.wantNoIssues {
				if hasIssue(res.Issues, not) {
					t.Errorf("issue %q must not be reported, got %v", not, res.Issues)
				}
			}
			if got := LookupErrors(&res); !reflect.DeepEqual(got, tc.wantReportErrs) {
				t.Errorf("LookupErrors=%q want %q", got, tc.wantReportErrs)
			}
			if res.FullyValidated() != tc.wantValidated {
				t.Errorf("FullyValidated=%v want %v", res.FullyValidated(), tc.wantValidated)
			}
			if tc.wantADCheck == report.ADCheckFailed {
				if res.ResolverAD || res.AD {
					t.Error("unknown AD state must not set the AD fields")
				}
				if strings.Contains(res.Message, "AD not observed") {
					t.Errorf("failed AD probe presented as an unset AD bit: %q", res.Message)
				}
			}
		})
	}
}
