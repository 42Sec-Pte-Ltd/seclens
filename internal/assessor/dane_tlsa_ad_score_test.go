package assessor

import (
	"context"
	"encoding/json"
	"testing"

	"seclens/internal/assessor/rfc7672"
	"seclens/internal/report"
)

// tlsaZone answers TLSA lookups for the hosts it knows. The bool is the AD bit.
type tlsaZone map[string]bool

const scoreTLSA = "3 1 1 0f1e2d3c4b5a69788796a5b4c3d2e1f00f1e2d3c4b5a69788796a5b4c3d2e1f0"

func (z tlsaZone) LookupRRWithMeta(_ context.Context, name string, qtype uint16) (rfc7672.QueryResult, error) {
	ad, ok := z[name]
	if !ok || qtype != 52 {
		return rfc7672.QueryResult{Status: 3}, nil
	}
	return rfc7672.QueryResult{AD: ad, RRs: []rfc7672.RR{{Data: scoreTLSA}}}, nil
}

// DANE points follow RFC 7672 §2.2 and §2.2.1: the AD bit of each TLSA answer
// decides whether DANE applies to the host, and the mail domain's DNSSEC status
// decides whether senders can trust the MX answer that leads to it.
func TestDANEScoreFollowsTLSAValidation(t *testing.T) {
	validated := &report.DNSSECResult{DSPresent: true, DNSKEYPresent: true, ResolverAD: true, TLDSupported: true}
	unsigned := &report.DNSSECResult{TLDSupported: true}
	cases := []struct {
		name   string
		zone   tlsaZone
		mx     []string
		dnssec *report.DNSSECResult
		earned int
		status string
	}{
		{"signed mail domain, validated TLSA", tlsaZone{"_25._tcp.mx.example.net": true}, []string{"mx.example.net"}, validated, 10, "pass"},
		{"signed mail domain, unvalidated TLSA", tlsaZone{"_25._tcp.mx.example.net": false}, []string{"mx.example.net"}, validated, 0, "warn"},
		{"unsigned mail domain, unvalidated TLSA", tlsaZone{"_25._tcp.mx.example.net": false}, []string{"mx.example.net"}, unsigned, 0, "warn"},
		{"unsigned mail domain, validated TLSA", tlsaZone{"_25._tcp.mx.example.net": true}, []string{"mx.example.net"}, unsigned, 5, "warn"},
		{"signed mail domain, one of two TLSA answers validated", tlsaZone{"_25._tcp.mx1.example.net": true, "_25._tcp.mx2.example.net": false}, []string{"mx1.example.net", "mx2.example.net"}, validated, 5, "warn"},
		{"signed mail domain, validated TLSA on one of two hosts", tlsaZone{"_25._tcp.mx1.example.net": true}, []string{"mx1.example.net", "mx2.example.net"}, validated, 5, "warn"},
		{"no TLSA", tlsaZone{}, []string{"mx.example.net"}, validated, 0, "info"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res := rfc7672.Check(context.Background(), rfc7672.Request{Domain: "example.com", MXHosts: tc.mx}, rfc7672.Deps{DNS: tc.zone, Gate: stdGate{}})
			rfc7672.EnrichWithDNSSEC(&res, tc.dnssec)
			earned, max := scoreDANE(&res)
			if earned != tc.earned || max != MaxPointsDANE {
				t.Fatalf("%d/%d, want %d/%d (status=%q secureFor=%v validated=%v)", earned, max, tc.earned, MaxPointsDANE, res.Status, res.SecureFor, res.DNSSECValidated)
			}
			if res.Status != tc.status {
				t.Fatalf("status=%q want %q (%s)", res.Status, tc.status, res.Message)
			}
		})
	}
}

// A stored report is scored again on every read. One written before the AD bit
// was recorded has no tlsaADChecked field and keeps the points it had.
func TestDANEScoreOfStoredReportIsUnchanged(t *testing.T) {
	stored := []struct {
		name   string
		json   string
		earned int
	}{
		{"TLSA without DNSSEC", `{"AdvertisedFor":["mx.example.net"],"MXCovered":true,"SyntaxOK":true,"DNSSECValidated":false,"Status":"warn"}`, 5},
		{"TLSA with validated mail domain", `{"AdvertisedFor":["mx.example.net"],"MXCovered":true,"SyntaxOK":true,"DNSSECValidated":true,"Status":"pass"}`, 10},
		{"partial coverage", `{"AdvertisedFor":["mx1.example.net"],"MXCovered":false,"SyntaxOK":true,"DNSSECValidated":true,"Status":"warn"}`, 5},
	}
	for _, tc := range stored {
		var dane report.DANEResult
		if err := json.Unmarshal([]byte(tc.json), &dane); err != nil {
			t.Fatal(err)
		}
		if earned, _ := scoreDANE(&dane); earned != tc.earned {
			t.Errorf("%s: %d points, want %d", tc.name, earned, tc.earned)
		}
	}

	// The new fields survive the round trip, so a new report keeps its verdict when read back.
	fresh := report.DANEResult{AdvertisedFor: []string{"mx.example.net"}, MXCovered: true, SyntaxOK: true, TLSAADChecked: true}
	raw, err := json.Marshal(fresh)
	if err != nil {
		t.Fatal(err)
	}
	var back report.DANEResult
	if err := json.Unmarshal(raw, &back); err != nil {
		t.Fatal(err)
	}
	if earned, _ := scoreDANE(&back); earned != 0 || !back.TLSAADChecked {
		t.Fatalf("round trip: %d points, TLSAADChecked=%v (%s)", earned, back.TLSAADChecked, raw)
	}
	fresh.SecureFor = []string{"mx.example.net"}
	raw, _ = json.Marshal(fresh)
	back = report.DANEResult{}
	if err := json.Unmarshal(raw, &back); err != nil {
		t.Fatal(err)
	}
	if earned, _ := scoreDANE(&back); earned != 5 || len(back.SecureFor) != 1 {
		t.Fatalf("round trip: %d points, SecureFor=%v (%s)", earned, back.SecureFor, raw)
	}
}

// A certificate mismatch behind unvalidated MX records is a finding, not a failure:
// the result keeps the partial points (RFC 7672 §2.2.1 says "may", not "must").
func TestDANEScoreKeepsPartialPointsOnMismatchBehindUnvalidatedMX(t *testing.T) {
	dane := report.DANEResult{
		AdvertisedFor: []string{"mx.example.net"}, SecureFor: []string{"mx.example.net"}, TLSAADChecked: true,
		MXCovered: true, SyntaxOK: true, DNSSECValidated: false, Status: "warn",
		Hosts: []report.DANEHost{{Host: "mx.example.net", Live: report.DANELiveMismatch}},
	}
	if earned, _ := scoreDANE(&dane); earned != 5 {
		t.Fatalf("%d points, want 5", earned)
	}
	// The same observation on a fully validated setup still scores 0.
	dane.DNSSECValidated = true
	if earned, _ := scoreDANE(&dane); earned != 0 {
		t.Fatalf("%d points, want 0", earned)
	}
}
