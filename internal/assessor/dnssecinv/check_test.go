package dnssecinv

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"seclens/internal/assessor/dnsrr"
	"seclens/internal/assessor/rfc4034"
	"seclens/internal/assessor/testutil"
	"seclens/internal/report"
)

const domain = "example.com"

// RFC 4034 section 5.4 key, and the RFC 4509 section 2.3 DS built from it.
const (
	rfcKey = "AQOeiiR0GOMYkDshWoSKz9XzfwJr1AYtsmx3TGkJaNXVbfi/2pHm822aJ5iI9BMzNXxeYCmZDRD99WYwYqUSdjMmmAphXdvxegXd/M5+X7OrzKBaMbCVdFLUUh6DhweJBjEVv5f2wwjM9XzcnOf+EPbtG9DMBmADjFDc2w/rljwvFw=="
	rfcDS  = "60485 5 2 D4B7D520E7BB5F0F67674A0CCEB1E3E0614B93C4F9E99B8383F6A1E4469DA50A"
)

func mustKey(t *testing.T, data string) dnskey {
	t.Helper()
	k, ok := parseDNSKEY(data)
	if !ok {
		t.Fatalf("parseDNSKEY(%q) failed", data)
	}
	return k
}

func TestKeyTagVector(t *testing.T) {
	k := mustKey(t, "256 3 5 "+rfcKey)
	if k.keyTag != 60485 {
		t.Fatalf("key tag = %d, want 60485 (RFC 4034 section 5.4)", k.keyTag)
	}
	// Presentation may split the base64 across fields.
	split := "256 3 5 " + rfcKey[:40] + " " + rfcKey[40:]
	if got := mustKey(t, split).keyTag; got != 60485 {
		t.Fatalf("split base64 key tag = %d", got)
	}
}

func TestDSDigestVector(t *testing.T) {
	k := mustKey(t, "256 3 5 "+rfcKey)
	got, ok := dsDigest("dskey.example.com", rfc4034.DigestSHA256, k.rdata)
	if !ok || got != "D4B7D520E7BB5F0F67674A0CCEB1E3E0614B93C4F9E99B8383F6A1E4469DA50A" {
		t.Fatalf("digest = %q ok=%v (RFC 4509 section 2.3)", got, ok)
	}
	// Owner name case and trailing dot do not matter.
	if again, _ := dsDigest("DSKEY.Example.COM.", rfc4034.DigestSHA256, k.rdata); again != got {
		t.Fatalf("canonical name not applied: %s", again)
	}
	if _, ok := dsDigest("dskey.example.com", rfc4034.DigestSHA384, k.rdata); !ok {
		t.Fatal("SHA-384 not supported")
	}
	if _, ok := dsDigest("dskey.example.com", 1, k.rdata); ok {
		t.Fatal("SHA-1 should be reported as not verifiable")
	}
	link := linkDS("dskey.example.com", []string{rfcDS}, []dnskey{k}, true)
	if link.matches != "yes" || !reflect.DeepEqual(link.tags, []int{60485}) {
		t.Fatalf("link = %+v", link)
	}
}

func TestRSABits(t *testing.T) {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	key := append([]byte{3, 1, 0, 1}, priv.N.Bytes()...)
	if got := rsaBits(key); got != 2048 {
		t.Fatalf("bits = %d", got)
	}
	// Two-byte exponent length form (RFC 3110 section 2) and a leading zero byte in the modulus.
	long := append([]byte{0, 0, 3, 1, 0, 1, 0}, priv.N.Bytes()...)
	if got := rsaBits(long); got != 2048 {
		t.Fatalf("long form bits = %d", got)
	}
	for _, bad := range [][]byte{nil, {0}, {0, 0, 0}, {5, 1}, {3, 1, 0, 1}} {
		if got := rsaBits(bad); got != 0 {
			t.Fatalf("rsaBits(%v) = %d", bad, got)
		}
	}
}

func b64(b []byte) string { return base64.StdEncoding.EncodeToString(b) }

type zoneKeys struct {
	ksk, zsk string // DNSKEY RDATA
	ds       string // SHA-256 DS RDATA for the KSK
}

// newZone builds ECDSA P-256 keys and a matching DS.
func newZone(t *testing.T) zoneKeys {
	t.Helper()
	gen := func() []byte {
		p, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		pub, err := p.PublicKey.Bytes()
		if err != nil {
			t.Fatal(err)
		}
		return pub[1:]
	}
	z := zoneKeys{ksk: "257 3 13 " + b64(gen()), zsk: "256 3 13 " + b64(gen())}
	k := mustKey(t, z.ksk)
	sum, _ := dsDigest(domain, rfc4034.DigestSHA256, k.rdata)
	z.ds = fmt.Sprintf("%d 13 2 %s", k.keyTag, sum)
	return z
}

func scored(ds ...string) *report.DNSSECResult {
	return &report.DNSSECResult{DSPresent: len(ds) > 0, DSRecords: ds, TLDSupported: true}
}

// scoredDSFailed is the scored result after a failed DS lookup: no DS, and the reason why.
func scoredDSFailed() *report.DNSSECResult {
	return &report.DNSSECResult{TLDSupported: true, DSLookupError: "SERVFAIL"}
}

func records(kv map[string][]string) map[string][]string {
	out := map[string][]string{domain + "/1": {"192.0.2.1"}} // name exists
	for k, v := range kv {
		out[k] = v
	}
	return out
}

func key(qtype uint16) string { return testutil.Key(domain, qtype) }

func has(res report.DNSSECDetailResult, sub string) bool {
	for _, f := range res.Findings {
		if strings.Contains(f, sub) {
			return true
		}
	}
	return false
}

func TestCheck(t *testing.T) {
	z := newZone(t)
	other := newZone(t)
	ed, _, _ := ed25519.GenerateKey(rand.Reader)
	edKey := "257 3 15 " + b64(ed)
	edDigest, _ := dsDigest(domain, rfc4034.DigestSHA384, mustKey(t, edKey).rdata)
	edDS := fmt.Sprintf("%d 15 4 %s", mustKey(t, edKey).keyTag, edDigest)
	rsa512 := "256 3 8 " + b64(append([]byte{3, 1, 0, 1, 0xC1}, make([]byte, 63)...))
	sha1ZSK := "256 3 5 " + b64(append([]byte{3, 1, 0, 1, 0xC1}, make([]byte, 255)...))
	revoked := "385 3 13 " + strings.SplitN(z.ksk, " ", 4)[3]

	many := []string{z.ksk}
	for i := 0; i < 40; i++ {
		many = append(many, fmt.Sprintf("256 3 13 %s", b64([]byte(fmt.Sprintf("key-%02d-%s", i, strings.Repeat("x", 50))))))
	}

	tests := []struct {
		name        string
		recs        map[string][]string
		errs        map[string]error
		rcodes      map[string]int
		req         *report.DNSSECResult
		wantStatus  string
		wantMessage string
		wantMatch   string
		wantDenial  string
		wantFind    []string
		notFind     []string
		maxQueries  int
	}{
		{
			name:       "healthy with NSEC3 and no salt",
			recs:       records(map[string][]string{key(dnsrr.TypeDNSKEY): {z.ksk, z.zsk}, key(dnsrr.TypeNSEC3PARAM): {"1 0 0 -"}}),
			req:        scored(z.ds),
			wantStatus: "pass", wantMatch: "yes", wantDenial: "nsec3", maxQueries: 4,
		},
		{
			name:       "healthy NSEC zone, DS fetched",
			recs:       records(map[string][]string{key(dnsrr.TypeDNSKEY): {z.ksk, z.zsk}, key(dnsrr.TypeDS): {z.ds}}),
			wantStatus: "pass", wantMatch: "yes", wantDenial: "nsec", maxQueries: 5,
		},
		{
			name:       "unsigned with scored result costs one query",
			recs:       records(nil),
			req:        scored(),
			wantStatus: "info", wantMatch: "", wantDenial: "", maxQueries: 1,
		},
		{
			name:       "unsigned without scored result costs two queries",
			recs:       records(nil),
			wantStatus: "info", maxQueries: 2,
		},
		{
			name:       "DS names a key that is not published",
			recs:       records(map[string][]string{key(dnsrr.TypeDNSKEY): {z.ksk, z.zsk}}),
			req:        scored(other.ds),
			wantStatus: "fail", wantMatch: "no", wantDenial: "nsec",
			wantFind: []string{"No DS record at the parent matches"},
		},
		{
			name:       "DS with right tag but wrong digest",
			recs:       records(map[string][]string{key(dnsrr.TypeDNSKEY): {z.ksk}}),
			req:        scored(strings.Fields(z.ds)[0] + " 13 2 " + strings.Repeat("AB", 32)),
			wantStatus: "fail", wantMatch: "no", wantDenial: "nsec",
		},
		{
			name:       "rollover: one DS matches, one does not",
			recs:       records(map[string][]string{key(dnsrr.TypeDNSKEY): {z.ksk}}),
			req:        scored(other.ds, z.ds),
			wantStatus: "pass", wantMatch: "yes", wantDenial: "nsec",
		},
		{
			name:       "DS uses a digest type this tool does not verify",
			recs:       records(map[string][]string{key(dnsrr.TypeDNSKEY): {z.ksk}}),
			req:        scored(strings.Fields(z.ds)[0] + " 13 1 " + strings.Repeat("AB", 20)),
			wantStatus: "pass", wantMatch: "yes", wantDenial: "nsec",
		},
		{
			name:       "GOST-only DS is not evidence of breakage",
			recs:       records(map[string][]string{key(dnsrr.TypeDNSKEY): {z.ksk}}),
			req:        scored("1234 12 3 " + strings.Repeat("AB", 32)),
			wantStatus: "pass", wantMatch: "unknown", wantDenial: "nsec",
		},
		{
			name:       "unparsable DNSKEY next to an unmatched DS gives unknown, not fail",
			recs:       records(map[string][]string{key(dnsrr.TypeDNSKEY): {z.ksk, "256 3 13 !!!notbase64", "garbage"}}),
			req:        scored(other.ds),
			wantStatus: "warn", wantMatch: "unknown", wantDenial: "nsec",
			wantFind: []string{"2 DNSKEY record(s) could not be parsed"},
		},
		{
			name:       "DNSKEY transport error with DS known",
			recs:       records(nil),
			errs:       map[string]error{key(dnsrr.TypeDNSKEY): errors.New("timeout")},
			req:        scored(z.ds),
			wantStatus: "info", wantMatch: "unknown",
		},
		{
			name:       "DNSKEY SERVFAIL with DS known",
			recs:       records(nil),
			rcodes:     map[string]int{key(dnsrr.TypeDNSKEY): 2},
			req:        scored(z.ds),
			wantStatus: "info", wantMatch: "unknown",
		},
		{
			name:       "DS published, empty DNSKEY answer",
			recs:       records(nil),
			req:        scored(z.ds),
			wantStatus: "info", wantMatch: "unknown",
		},
		{
			name:       "DNSKEY transport error, nothing else known",
			recs:       records(nil),
			errs:       map[string]error{key(dnsrr.TypeDNSKEY): errors.New("timeout")},
			req:        scored(),
			wantStatus: "info",
		},
		{
			// The scored check saw a clean absence, so DS is not asked again.
			name:       "signed but not chained",
			recs:       records(map[string][]string{key(dnsrr.TypeDNSKEY): {z.ksk, z.zsk}}),
			req:        scored(),
			wantStatus: "warn", wantMatch: "unknown", wantDenial: "nsec", maxQueries: 4,
			wantFind: []string{"parent has no DS record"},
		},
		{
			// A clean absence in the scored result is final, whatever a second DS query would say.
			name:       "scored clean absence is not asked again",
			recs:       records(map[string][]string{key(dnsrr.TypeDNSKEY): {z.ksk, z.zsk}, key(dnsrr.TypeDS): {z.ds}}),
			req:        scored(),
			wantStatus: "warn", wantMatch: "unknown", wantDenial: "nsec", maxQueries: 4,
			wantFind: []string{"parent has no DS record"},
		},
		{
			// The scored check reports a failed DS lookup in DSLookupError.
			// The collector asks again before it claims absence.
			name:       "scored DS lookup failed and a failing DS lookup makes no claim",
			recs:       records(map[string][]string{key(dnsrr.TypeDNSKEY): {z.ksk, z.zsk}}),
			errs:       map[string]error{key(dnsrr.TypeDS): errors.New("timeout")},
			req:        scoredDSFailed(),
			wantStatus: "pass", wantMatch: "unknown", wantDenial: "nsec",
			notFind: []string{"parent has no DS record"},
		},
		{
			name:       "scored DS lookup failed and a SERVFAIL DS lookup makes no claim",
			recs:       records(map[string][]string{key(dnsrr.TypeDNSKEY): {z.ksk, z.zsk}}),
			rcodes:     map[string]int{key(dnsrr.TypeDS): 2},
			req:        scoredDSFailed(),
			wantStatus: "pass", wantMatch: "unknown", wantDenial: "nsec",
			notFind: []string{"parent has no DS record"},
		},
		{
			name:       "scored DS lookup failed, DS found when asked again",
			recs:       records(map[string][]string{key(dnsrr.TypeDNSKEY): {z.ksk, z.zsk}, key(dnsrr.TypeDS): {z.ds}}),
			req:        scoredDSFailed(),
			wantStatus: "pass", wantMatch: "yes", wantDenial: "nsec", maxQueries: 5,
			notFind: []string{"parent has no DS record"},
		},
		{
			name:       "scored DS lookup failed, DS cleanly absent when asked again",
			recs:       records(map[string][]string{key(dnsrr.TypeDNSKEY): {z.ksk, z.zsk}}),
			req:        scoredDSFailed(),
			wantStatus: "warn", wantMatch: "unknown", wantDenial: "nsec", maxQueries: 5,
			wantFind: []string{"parent has no DS record"},
		},
		{
			// No keys and no DS answer: the zone is not called unsigned.
			name:        "scored DS lookup failed, no keys, DS lookup fails again",
			recs:        records(nil),
			errs:        map[string]error{key(dnsrr.TypeDS): errors.New("timeout")},
			req:         scoredDSFailed(),
			wantStatus:  "info",
			wantMessage: msgDSLookupFailed, maxQueries: 2,
		},
		{
			name:        "scored DS lookup failed, no keys, DS cleanly absent when asked again",
			recs:        records(nil),
			req:         scoredDSFailed(),
			wantStatus:  "info",
			wantMessage: msgUnsigned, maxQueries: 2,
		},
		{
			name:        "scored DS lookup failed, no keys, DS found when asked again",
			recs:        records(map[string][]string{key(dnsrr.TypeDS): {z.ds}}),
			req:         scoredDSFailed(),
			wantStatus:  "info",
			wantMessage: msgNoKeys, wantMatch: "unknown", maxQueries: 2,
		},
		{
			name:        "no scored result, no keys, DS lookup fails",
			recs:        records(nil),
			errs:        map[string]error{key(dnsrr.TypeDS): errors.New("timeout")},
			wantStatus:  "info",
			wantMessage: msgDSLookupFailed, maxQueries: 2,
		},
		{
			name:       "parent cannot hold a DS: no DS question, no claim",
			recs:       records(map[string][]string{key(dnsrr.TypeDNSKEY): {z.ksk, z.zsk}}),
			req:        &report.DNSSECResult{TLDSupported: false},
			wantStatus: "pass", wantMatch: "unknown", wantDenial: "nsec", maxQueries: 4,
			notFind: []string{"parent has no DS record"},
		},
		{
			name:       "DS lookup failure is not read as no DS",
			recs:       records(map[string][]string{key(dnsrr.TypeDNSKEY): {z.ksk, z.zsk}}),
			errs:       map[string]error{key(dnsrr.TypeDS): errors.New("timeout")},
			wantStatus: "pass", wantMatch: "unknown", wantDenial: "nsec",
			notFind: []string{"parent has no DS record"},
		},
		{
			name:       "parent without DNSSEC support is not flagged as unchained",
			recs:       records(map[string][]string{key(dnsrr.TypeDNSKEY): {z.ksk}}),
			req:        &report.DNSSECResult{TLDSupported: false},
			wantStatus: "pass", wantMatch: "unknown", wantDenial: "nsec",
			notFind: []string{"parent has no DS record"},
		},
		{
			name: "NSEC3 with iterations and salt",
			recs: records(map[string][]string{key(dnsrr.TypeDNSKEY): {z.ksk}, key(dnsrr.TypeNSEC3PARAM): {"1 0 10 AABBCCDD"}}),
			req:  scored(z.ds), wantStatus: "warn", wantMatch: "yes", wantDenial: "nsec3",
			wantFind: []string{"sets 10 hash iterations; RFC 9276 section 3.1", "4-byte salt; RFC 9276 section 3.1 says operators should not"},
		},
		{
			name: "NSEC3 salt only",
			recs: records(map[string][]string{key(dnsrr.TypeDNSKEY): {z.ksk}, key(dnsrr.TypeNSEC3PARAM): {"1 0 0 AB"}}),
			req:  scored(z.ds), wantStatus: "warn", wantMatch: "yes", wantDenial: "nsec3",
			wantFind: []string{"1-byte salt"}, notFind: []string{"hash iterations"},
		},
		{
			name: "NSEC3 unknown hash algorithm",
			recs: records(map[string][]string{key(dnsrr.TypeDNSKEY): {z.ksk}, key(dnsrr.TypeNSEC3PARAM): {"2 0 0 -"}}),
			req:  scored(z.ds), wantStatus: "warn", wantMatch: "yes", wantDenial: "nsec3",
			wantFind: []string{"hash algorithm 2"},
		},
		{
			name: "malformed NSEC3PARAM leaves denial unknown",
			recs: records(map[string][]string{key(dnsrr.TypeDNSKEY): {z.ksk}, key(dnsrr.TypeNSEC3PARAM): {"1 0 99999 -"}}),
			req:  scored(z.ds), wantStatus: "warn", wantMatch: "yes", wantDenial: "unknown",
			wantFind: []string{"NSEC3PARAM record could not be parsed"},
		},
		{
			name:   "NSEC3PARAM failure leaves denial unknown",
			recs:   records(map[string][]string{key(dnsrr.TypeDNSKEY): {z.ksk}}),
			rcodes: map[string]int{key(dnsrr.TypeNSEC3PARAM): 2},
			req:    scored(z.ds), wantStatus: "pass", wantMatch: "yes", wantDenial: "unknown",
		},
		{
			name: "CDS delete sentinel",
			recs: records(map[string][]string{key(dnsrr.TypeDNSKEY): {z.ksk}, key(dnsrr.TypeCDS): {"0 0 0 00"}, key(dnsrr.TypeCDNSKEY): {"0 3 0 AA=="}}),
			req:  scored(z.ds), wantStatus: "pass", wantMatch: "yes", wantDenial: "nsec",
			wantFind: []string{"CDS publishes the delete signal", "CDNSKEY publishes the delete signal"},
			notFind:  []string{"automated DS maintenance"},
		},
		{
			name: "CDS generic form delete",
			recs: records(map[string][]string{key(dnsrr.TypeDNSKEY): {z.ksk}, key(dnsrr.TypeCDS): {`\# 5 0000000000`}}),
			req:  scored(z.ds), wantStatus: "pass", wantMatch: "yes", wantDenial: "nsec",
			wantFind: []string{"CDS publishes the delete signal"},
		},
		{
			name: "CDS automation signal",
			recs: records(map[string][]string{key(dnsrr.TypeDNSKEY): {z.ksk}, key(dnsrr.TypeCDS): {z.ds}}),
			req:  scored(z.ds), wantStatus: "pass", wantMatch: "yes", wantDenial: "nsec",
			wantFind: []string{"automated DS maintenance"}, notFind: []string{"delete signal"},
		},
		{
			name: "small RSA key and deprecated algorithm",
			recs: records(map[string][]string{key(dnsrr.TypeDNSKEY): {z.ksk, rsa512, sha1ZSK}}),
			req:  scored(z.ds), wantStatus: "warn", wantMatch: "yes", wantDenial: "nsec",
			wantFind: []string{"is an RSA key of 512 bits", "DNSSEC algorithm RSA/SHA-1 is deprecated"},
		},
		{
			name: "deprecated algorithm already reported from the DS is not repeated",
			recs: records(map[string][]string{key(dnsrr.TypeDNSKEY): {z.ksk}}),
			req:  scored(z.ds, "1 5 2 "+strings.Repeat("AB", 32)), wantStatus: "pass", wantMatch: "yes", wantDenial: "nsec",
		},
		{
			name: "revoked key is noted",
			recs: records(map[string][]string{key(dnsrr.TypeDNSKEY): {z.ksk, revoked}}),
			req:  scored(z.ds), wantStatus: "pass", wantMatch: "yes", wantDenial: "nsec",
			wantFind: []string{"REVOKE bit set"},
		},
		{
			name: "Ed25519 KSK",
			recs: records(map[string][]string{key(dnsrr.TypeDNSKEY): {edKey}}),
			req:  scored(edDS), wantStatus: "pass", wantMatch: "yes", wantDenial: "nsec",
		},
		{
			// The cap bounds what is listed. The DS still finds its key among
			// all published keys, wherever its tag sorts.
			name: "key cap",
			recs: records(map[string][]string{key(dnsrr.TypeDNSKEY): many}),
			req:  scored(z.ds), wantStatus: "warn", wantMatch: "yes", wantDenial: "nsec",
			wantFind: []string{"more than 32 keys"},
		},
		{
			name: "key cap with a DS that matches no key",
			recs: records(map[string][]string{key(dnsrr.TypeDNSKEY): many}),
			req:  scored(other.ds), wantStatus: "fail", wantMatch: "no", wantDenial: "nsec",
			wantFind: []string{"more than 32 keys", "No DS record at the parent matches"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			mock := &testutil.MockRR{Records: tt.recs, Errors: tt.errs, Rcodes: tt.rcodes}
			res := Check(context.Background(), Request{Domain: "Example.COM.", DNSSEC: tt.req}, Deps{DNS: mock, Gate: testutil.AllowGate{}})
			if res.Status != tt.wantStatus {
				t.Fatalf("status = %q (%s), want %q; findings %q", res.Status, res.Message, tt.wantStatus, res.Findings)
			}
			if tt.wantMessage != "" && res.Message != tt.wantMessage {
				t.Fatalf("message = %q, want %q", res.Message, tt.wantMessage)
			}
			if tt.wantStatus != "info" || res.DSMatchesKey != "" {
				if res.DSMatchesKey != tt.wantMatch {
					t.Errorf("DSMatchesKey = %q, want %q", res.DSMatchesKey, tt.wantMatch)
				}
			}
			if tt.wantDenial != "" && res.Denial != tt.wantDenial {
				t.Errorf("Denial = %q, want %q", res.Denial, tt.wantDenial)
			}
			for _, f := range tt.wantFind {
				if !has(res, f) {
					t.Errorf("missing finding %q in %q", f, res.Findings)
				}
			}
			for _, f := range tt.notFind {
				if has(res, f) {
					t.Errorf("unexpected finding %q in %q", f, res.Findings)
				}
			}
			if tt.maxQueries > 0 && len(mock.Queries()) > tt.maxQueries {
				t.Errorf("%d queries, want at most %d: %v", len(mock.Queries()), tt.maxQueries, mock.Queries())
			}
			if len(res.Keys) > maxKeys {
				t.Errorf("%d keys exceed cap", len(res.Keys))
			}
			assertCopy(t, res)
		})
	}
}

func assertCopy(t *testing.T, res report.DNSSECDetailResult) {
	t.Helper()
	rep := &report.Report{DNSSECDetail: &res}
	report.AttachCopyRefs(rep)
	if res.MessageRef == nil || res.MessageRef.Code == "" {
		t.Errorf("message %q has no code", res.Message)
	}
	if len(res.FindingRefs) != len(res.Findings) {
		t.Fatalf("%d refs for %d findings", len(res.FindingRefs), len(res.Findings))
	}
	for i, r := range res.FindingRefs {
		if r.Code == "" {
			t.Errorf("finding %q has no code", res.Findings[i])
		}
	}
}

func TestEveryMessageHasACode(t *testing.T) {
	for _, m := range []string{msgGated, msgNoResolver, msgUnsigned, msgLookupFailed, msgDSLookupFailed, msgNoKeys, msgSound, msgWarn, msgFail} {
		res := report.DNSSECDetailResult{Status: "info", Message: m}
		assertCopy(t, res)
	}
	for _, alg := range []uint8{1, 3, 5, 6, 7, 12} {
		res := report.DNSSECDetailResult{Status: "warn", Message: msgWarn, Findings: []string{rfc4034.AlgorithmWarning(alg)}}
		assertCopy(t, res)
	}
}

func TestGateAndNilDeps(t *testing.T) {
	z := newZone(t)
	mock := &testutil.MockRR{Records: records(map[string][]string{key(dnsrr.TypeDNSKEY): {z.ksk}})}
	cases := map[string]Deps{
		"denied":   {DNS: mock, Gate: testutil.DenyGate{}},
		"nil gate": {DNS: mock},
	}
	for name, deps := range cases {
		res := Check(context.Background(), Request{Domain: domain}, deps)
		if res.Status != "info" || res.Message != "skipped (input gated)" {
			t.Errorf("%s: %+v", name, res)
		}
		assertCopy(t, res)
	}
	if len(mock.Queries()) != 0 {
		t.Errorf("gated input queried DNS: %v", mock.Queries())
	}
	res := Check(context.Background(), Request{Domain: domain}, Deps{Gate: testutil.AllowGate{}})
	if res.Status != "info" {
		t.Errorf("nil DNS: %+v", res)
	}
	assertCopy(t, res)
}

func TestCancelledContextStopsQueries(t *testing.T) {
	z := newZone(t)
	mock := &testutil.MockRR{Records: records(map[string][]string{key(dnsrr.TypeDNSKEY): {z.ksk}})}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	res := Check(ctx, Request{Domain: domain, DNSSEC: scored()}, Deps{DNS: mock, Gate: testutil.AllowGate{}})
	if res.Status != "info" || len(mock.Queries()) != 0 {
		t.Fatalf("%+v, queries %v", res, mock.Queries())
	}
}

func TestDeterministic(t *testing.T) {
	z := newZone(t)
	run := func(keys, cds []string) report.DNSSECDetailResult {
		mock := &testutil.MockRR{Records: records(map[string][]string{
			key(dnsrr.TypeDNSKEY): keys, key(dnsrr.TypeCDS): cds,
			key(dnsrr.TypeNSEC3PARAM): {"1 0 5 AA", "1 0 5 BB"},
		})}
		return Check(context.Background(), Request{Domain: domain, DNSSEC: scored(z.ds)}, Deps{DNS: mock, Gate: testutil.AllowGate{}})
	}
	a := run([]string{z.ksk, z.zsk}, []string{"1 13 2 AA", "2 13 2 BB"})
	b := run([]string{z.zsk, z.ksk}, []string{"2 13 2 BB", "1 13 2 AA"})
	if !reflect.DeepEqual(a, b) {
		t.Fatalf("results differ:\n%+v\n%+v", a, b)
	}
}

func TestGenericFormDNSKEY(t *testing.T) {
	k := mustKey(t, "256 3 5 "+rfcKey)
	generic := fmt.Sprintf(`\# %d %x`, len(k.rdata), k.rdata)
	g := mustKey(t, generic)
	if g.keyTag != 60485 || g.alg != 5 || g.flags != 256 {
		t.Fatalf("%+v", g)
	}
}

func TestRawRecordsAreBounded(t *testing.T) {
	z := newZone(t)
	var cds []string
	for i := 0; i < 20; i++ {
		cds = append(cds, fmt.Sprintf("%d 13 2 %s", i, strings.Repeat("AB", 300)))
	}
	mock := &testutil.MockRR{Records: records(map[string][]string{key(dnsrr.TypeDNSKEY): {z.ksk}, key(dnsrr.TypeCDS): cds})}
	res := Check(context.Background(), Request{Domain: domain, DNSSEC: scored(z.ds)}, Deps{DNS: mock, Gate: testutil.AllowGate{}})
	if len(res.CDS) != maxRaw {
		t.Fatalf("%d CDS kept", len(res.CDS))
	}
	for _, s := range res.CDS {
		if len(s) > maxRawLen+3 {
			t.Fatalf("raw record of %d bytes", len(s))
		}
	}
}

// Resolvers rotate RRsets, so a cap must not depend on answer order.
func TestCDSCapIsOrderIndependent(t *testing.T) {
	var fwd, rev []dnsrr.RR
	for i := 0; i < 2*maxRaw; i++ {
		fwd = append(fwd, dnsrr.RR{Type: dnsrr.TypeCDS, Data: fmt.Sprintf("%d 13 2 AB%02d", 1000+i, i)})
	}
	for i := len(fwd) - 1; i >= 0; i-- {
		rev = append(rev, fwd[i])
	}
	a, b := scanCDS(fwd, false), scanCDS(rev, false)
	if len(a.raw) != maxRaw || strings.Join(a.raw, "|") != strings.Join(b.raw, "|") {
		t.Fatalf("capped CDS differs with order:\n%v\n%v", a.raw, b.raw)
	}
}
