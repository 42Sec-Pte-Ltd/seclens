package rfc7672

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"

	"seclens/internal/report"
)

const (
	noTLSAMessage    = "No DANE TLSA records found for MX hosts"
	partialMessage   = "DANE TLSA advertised for some but not all MX hosts"
	partialIssue     = "all MX hosts should publish valid TLSA records at _25._tcp.<mx-host> (RFC 7672 §3)"
	someFailedMsg    = "DANE TLSA advertised; TLSA lookup failed for some MX hosts"
	goodTLSA         = "3 1 1 AABBCCDD"
	tlsaOwnerMX1     = "_25._tcp.mx1.example.com"
	tlsaOwnerMX2     = "_25._tcp.mx2.example.com"
	tlsaOwnerMX3     = "_25._tcp.mx3.example.com"
	servfailReason   = "tlsa doh rcode 2"
	transportMessage = "doh http: timeout"
)

// errTLSADNS answers from mockDNS and returns a transport error for the names in errs.
type errTLSADNS struct {
	*mockDNS
	errs map[string]error
}

func (e *errTLSADNS) LookupRRWithMeta(ctx context.Context, name string, qtype uint16) (QueryResult, error) {
	if err := e.errs[stringsTrimSuffixDot(name)]; err != nil && qtype == qtypeTLSA {
		return QueryResult{}, err
	}
	return e.mockDNS.LookupRRWithMeta(ctx, name, qtype)
}

func servfailTLSA(m *mockDNS, owner string) *mockDNS {
	if m.answers[owner] == nil {
		m.answers[owner] = map[uint16]QueryResult{}
	}
	m.answers[owner][qtypeTLSA] = QueryResult{Status: 2}
	return m
}

// TestCheck_TLSALookupFailure pins the three outcomes of a TLSA lookup per MX
// host: records, clean absence and a failed lookup. A failed lookup is not
// "no TLSA": before, it was dropped and the host counted as publishing none.
func TestCheck_TLSALookupFailure(t *testing.T) {
	cases := []struct {
		name    string
		mx      []string
		dns     func() DNS
		enrich  *report.DNSSECResult
		wantSt  string
		wantMsg string

		wantAdvertised []string
		wantFailedFor  []string
		wantReason     string
		wantIssues     []string
		wantNoIssues   []string
	}{
		{
			name:          "single MX, TLSA SERVFAIL",
			mx:            []string{"mx1.example.com"},
			dns:           func() DNS { return servfailTLSA(newMockDNS(), tlsaOwnerMX1) },
			wantSt:        "fail",
			wantMsg:       "DANE lookup error: " + servfailReason,
			wantFailedFor: []string{"mx1.example.com"},
			wantReason:    servfailReason,
			wantIssues:    []string{lookupFailedIssue},
			wantNoIssues:  []string{partialIssue},
		},
		{
			name: "single MX, TLSA transport error",
			mx:   []string{"mx1.example.com"},
			dns: func() DNS {
				return &errTLSADNS{mockDNS: newMockDNS(), errs: map[string]error{tlsaOwnerMX1: errors.New("doh http:\n timeout")}}
			},
			wantSt:        "fail",
			wantMsg:       "DANE lookup error: " + transportMessage,
			wantFailedFor: []string{"mx1.example.com"},
			wantReason:    transportMessage,
			wantIssues:    []string{lookupFailedIssue},
		},
		{
			// A validated DNSSEC chain does not turn an unknown TLSA state into a pass.
			name:          "failed lookup stays fail after DNSSEC enrichment",
			mx:            []string{"mx1.example.com"},
			dns:           func() DNS { return servfailTLSA(newMockDNS(), tlsaOwnerMX1) },
			enrich:        &report.DNSSECResult{TLDSupported: true, DSPresent: true, DNSKEYPresent: true, ResolverAD: true},
			wantSt:        "fail",
			wantMsg:       "DANE lookup error: " + servfailReason,
			wantFailedFor: []string{"mx1.example.com"},
			wantReason:    servfailReason,
			wantIssues:    []string{lookupFailedIssue},
		},
		{
			// Coverage is unknown, not partial: the only host without TLSA is the one that failed.
			name:           "one MX advertised, the other failed",
			mx:             []string{"mx1.example.com", "mx2.example.com"},
			dns:            func() DNS { return servfailTLSA(newMockDNS().addTLSA(tlsaOwnerMX1, goodTLSA), tlsaOwnerMX2) },
			wantSt:         "warn",
			wantMsg:        someFailedMsg,
			wantAdvertised: []string{"mx1.example.com"},
			wantFailedFor:  []string{"mx2.example.com"},
			wantReason:     servfailReason,
			wantIssues:     []string{lookupFailedIssue},
			wantNoIssues:   []string{partialIssue},
		},
		{
			// One host cleanly publishes none, so coverage is partial whatever the failed one holds.
			name:           "one advertised, one cleanly absent, one failed",
			mx:             []string{"mx1.example.com", "mx2.example.com", "mx3.example.com"},
			dns:            func() DNS { return servfailTLSA(newMockDNS().addTLSA(tlsaOwnerMX1, goodTLSA), tlsaOwnerMX3) },
			wantSt:         "warn",
			wantMsg:        partialMessage,
			wantAdvertised: []string{"mx1.example.com"},
			wantFailedFor:  []string{"mx3.example.com"},
			wantReason:     servfailReason,
			wantIssues:     []string{partialIssue, lookupFailedIssue},
		},
		{
			name:          "none advertised, one cleanly absent, one failed",
			mx:            []string{"mx1.example.com", "mx2.example.com"},
			dns:           func() DNS { return servfailTLSA(newMockDNS(), tlsaOwnerMX2) },
			wantSt:        "fail",
			wantMsg:       "DANE lookup error: " + servfailReason,
			wantFailedFor: []string{"mx2.example.com"},
			wantReason:    servfailReason,
			wantIssues:    []string{lookupFailedIssue},
		},
		{
			name:         "unchanged: clean absence",
			mx:           []string{"mx1.example.com", "mx2.example.com"},
			dns:          func() DNS { return newMockDNS() },
			wantSt:       "info",
			wantMsg:      noTLSAMessage,
			wantNoIssues: []string{lookupFailedIssue},
		},
		{
			name:           "unchanged: partial coverage without a failure",
			mx:             []string{"mx1.example.com", "mx2.example.com"},
			dns:            func() DNS { return newMockDNS().addTLSA(tlsaOwnerMX1, goodTLSA) },
			wantSt:         "warn",
			wantMsg:        partialMessage,
			wantAdvertised: []string{"mx1.example.com"},
			wantIssues:     []string{partialIssue},
			wantNoIssues:   []string{lookupFailedIssue},
		},
		{
			// An over-long CNAME chain is what the zone publishes, not a resolver failure.
			name:         "unchanged: CNAME chain too long is not a failed lookup",
			mx:           []string{"mx1.example.com"},
			dns:          func() DNS { return newMockDNS().addCNAMEDepthChain(tlsaOwnerMX1, goodTLSA, 6) },
			wantSt:       "info",
			wantMsg:      noTLSAMessage,
			wantNoIssues: []string{lookupFailedIssue},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res := Check(context.Background(), Request{Domain: "example.com", MXHosts: tc.mx}, Deps{DNS: tc.dns(), Gate: allowGate{}})
			if tc.enrich != nil {
				EnrichWithDNSSEC(&res, tc.enrich)
			}

			if res.Status != tc.wantSt || res.Message != tc.wantMsg {
				t.Fatalf("status=%q message=%q, want %q %q", res.Status, res.Message, tc.wantSt, tc.wantMsg)
			}
			if !reflect.DeepEqual(res.AdvertisedFor, tc.wantAdvertised) || !reflect.DeepEqual(res.LookupFailedFor, tc.wantFailedFor) {
				t.Fatalf("AdvertisedFor=%v LookupFailedFor=%v, want %v %v", res.AdvertisedFor, res.LookupFailedFor, tc.wantAdvertised, tc.wantFailedFor)
			}
			if res.LookupError != tc.wantReason {
				t.Fatalf("LookupError=%q want %q", res.LookupError, tc.wantReason)
			}
			for _, want := range tc.wantIssues {
				if !hasDANEIssue(res.Issues, want) {
					t.Errorf("issue %q missing from %v", want, res.Issues)
				}
			}
			for _, not := range tc.wantNoIssues {
				if hasDANEIssue(res.Issues, not) {
					t.Errorf("issue %q must not be reported, got %v", not, res.Issues)
				}
			}
			if len(tc.wantFailedFor) > 0 && res.MXCovered {
				t.Error("a host with a failed lookup must not count as covered")
			}

			raw, err := json.Marshal(res)
			if err != nil {
				t.Fatal(err)
			}
			hasKeys := strings.Contains(string(raw), "lookupError") || strings.Contains(string(raw), "lookupFailedFor")
			if hasKeys != (len(tc.wantFailedFor) > 0) {
				t.Errorf("JSON lookup keys present=%v for %s", hasKeys, raw)
			}
		})
	}
}

func TestTLSALookupFailure(t *testing.T) {
	cases := []struct {
		qr   QueryResult
		err  error
		want string
	}{
		{QueryResult{RRs: []RR{{Data: goodTLSA}}}, nil, ""},
		{QueryResult{Status: 0}, nil, ""},
		{QueryResult{Status: 3}, nil, ""},
		{QueryResult{Status: 2}, nil, "tlsa doh rcode 2"},
		{QueryResult{Status: 5}, nil, "tlsa doh rcode 5"},
		{QueryResult{}, errors.New(" boom \n again "), "boom again"},
		{QueryResult{}, errors.New(""), "lookup error"},
		{QueryResult{}, errTLSACNAMEDepth, ""},
	}
	for _, tc := range cases {
		if got := tlsaLookupFailure(tc.qr, tc.err); got != tc.want {
			t.Errorf("tlsaLookupFailure(%+v, %v)=%q want %q", tc.qr, tc.err, got, tc.want)
		}
	}
}
