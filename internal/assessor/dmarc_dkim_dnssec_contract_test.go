package assessor

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"math/big"
	"strings"
	"testing"

	"seclens/internal/assessor/rfc4035"
	"seclens/internal/assessor/rfc6376"
	"seclens/internal/assessor/rfc7489"
	"seclens/internal/assessor/testutil"
)

func TestDMARCInheritedAndTestingScores(t *testing.T) {
	type row struct {
		name   string
		domain string
		txt    map[string][]string
		nullMX bool
		policy string
		score  int
	}
	rows := []row{
		{
			name:   "inherited p=reject",
			domain: "mail.example.com",
			txt:    map[string][]string{"_dmarc.example.com": {"v=DMARC1; p=reject; rua=mailto:d@example.com"}},
			policy: "reject",
			score:  25,
		},
		{
			name:   "inherited p=reject sp=none",
			domain: "mail.example.com",
			txt:    map[string][]string{"_dmarc.example.com": {"v=DMARC1; p=reject; sp=none"}},
			policy: "none",
			score:  0,
		},
		{
			name:   "author t=y mail",
			domain: "example.com",
			txt:    map[string][]string{"_dmarc.example.com": {"v=DMARC1; p=reject; t=y; rua=mailto:d@example.com"}},
			policy: "quarantine",
			score:  15,
		},
		{
			name:   "author t=y null-mx",
			domain: "example.com",
			txt:    map[string][]string{"_dmarc.example.com": {"v=DMARC1; p=reject; t=y"}},
			nullMX: true,
			policy: "quarantine",
			score:  0,
		},
		{
			name:   "author pct=50",
			domain: "example.com",
			txt:    map[string][]string{"_dmarc.example.com": {"v=DMARC1; p=reject; pct=50; rua=mailto:d@example.com"}},
			policy: "reject",
			score:  25,
		},
	}
	for _, tt := range rows {
		t.Run(tt.name, func(t *testing.T) {
			res := rfc7489.Check(context.Background(), rfc7489.Request{Domain: tt.domain, NullMXProfile: tt.nullMX}, rfc7489.Deps{
				DNS:  contractTXT(tt.txt),
				Gate: testutil.AllowGate{},
			})
			if res.Policy != tt.policy || !res.SyntaxOK {
				t.Fatalf("policy=%q syntax=%v issues=%v", res.Policy, res.SyntaxOK, res.Issues)
			}
			var got int
			if tt.nullMX {
				got, _ = scoreDMARCNullMX(&res, MaxPointsNullMXDMARC)
			} else {
				got, _ = scoreDMARC(&res)
			}
			if got != tt.score {
				t.Fatalf("score=%d want %d policy=%q sub=%q", got, tt.score, res.Policy, res.SubPolicy)
			}
		})
	}
}

type contractTXT map[string][]string

func (m contractTXT) LookupTXT(_ context.Context, name string) ([]string, error) {
	if txts, ok := m[name]; ok {
		return txts, nil
	}
	return nil, nil
}

type dkimDNS struct {
	txt map[string][]string
}

func (d dkimDNS) LookupTXT(ctx context.Context, name string) ([]string, error) {
	txts, _, err := d.LookupTXTMeta(ctx, name)
	return txts, err
}

func (d dkimDNS) LookupTXTMeta(_ context.Context, name string) ([]string, int, error) {
	if txts, ok := d.txt[name]; ok {
		return txts, 0, nil
	}
	return nil, 3, nil
}

func TestDKIMKeyLengthScores(t *testing.T) {
	rsa512 := dkimRSA(t, 512)
	rsa1024 := dkimRSA(t, 1024)
	edPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rows := []struct {
		name  string
		txt   string
		score int
		issue string
	}{
		{"decode", "v=DKIM1; k=rsa; p=AAAA", 0, `selector "google" RSA public key could not be decoded`},
		{"512", "v=DKIM1; k=rsa; p=" + rsa512, 0, `selector "google" RSA key is 512 bits, below the 1024-bit floor`},
		{"1024", "v=DKIM1; k=rsa; p=" + rsa1024, 10, `selector "google" RSA key is 1024 bits; 2048 is recommended`},
		{"ed25519", "v=DKIM1; k=ed25519; p=" + base64.StdEncoding.EncodeToString(edPub), 10, ""},
	}
	for _, tt := range rows {
		t.Run(tt.name, func(t *testing.T) {
			res := rfc6376.Check(context.Background(), rfc6376.Request{
				Domain:  "example.com",
				MXHosts: []string{"aspmx.l.google.com"},
			}, rfc6376.Deps{
				DNS:  dkimDNS{txt: map[string][]string{"google._domainkey.example.com": {tt.txt}}},
				Gate: testutil.AllowGate{},
			})
			got, _ := scoreDKIM(&res)
			if got != tt.score {
				t.Fatalf("score=%d want %d keys=%+v issues=%v", got, tt.score, res.Keys, res.Issues)
			}
			if tt.issue == "" {
				for _, iss := range res.Issues {
					if strings.Contains(iss, "RSA") {
						t.Fatalf("unexpected RSA issue %q", iss)
					}
				}
				return
			}
			found := false
			for _, iss := range res.Issues {
				if iss == tt.issue {
					found = true
				}
			}
			if !found {
				t.Fatalf("issues=%v want %q", res.Issues, tt.issue)
			}
		})
	}
}

func dkimRSA(t *testing.T, bits int) string {
	t.Helper()
	// GenerateKey refuses moduli under 1024. The length check only reads N.BitLen.
	n := new(big.Int).Lsh(big.NewInt(1), uint(bits-1))
	n.Add(n, big.NewInt(1))
	der, err := x509.MarshalPKIXPublicKey(&rsa.PublicKey{N: n, E: 65537})
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(der)
}

func TestDNSSECGOSTScore(t *testing.T) {
	parent := "2371 13 2 AABBCCDDEEFF00112233445566778899AABBCCDDEEFF00112233445566778899"
	sha256 := "2371 13 2 E9D6FAE1DAD409B0EE20831B6B70C03C773E41A8"
	gost := "1 12 3 AABBCCDD"
	sha1 := "2371 8 1 E9D6FAE1DAD409B0EE20831B6B70C03C773E41A8"
	dnskey := "257 3 13 AwEAAc6h7Rfk3A1D0u1i0vYrK8mH3uG8o0o0o0o0o0o0o0o0o0o0o0o0o0o0"
	rows := []struct {
		name     string
		ds       []rfc4035.RR
		secure   bool
		score    int
		insecure bool
	}{
		{name: "gost only", ds: []rfc4035.RR{{Data: gost}}, score: 0, insecure: true},
		{name: "sha256 plus gost", ds: []rfc4035.RR{{Data: sha256}, {Data: gost}}, score: MaxPointsDNSSEC},
		{name: "sha1 only", ds: []rfc4035.RR{{Data: sha1}}, score: MaxPointsDNSSEC},
	}
	for _, tt := range rows {
		t.Run(tt.name, func(t *testing.T) {
			res := rfc4035.Check(context.Background(), rfc4035.Request{Domain: "signed.example.com"}, rfc4035.Deps{
				DNS: &rrDNS{answers: map[string]map[uint16]rfc4035.QueryResult{
					"com": {43: {RRs: []rfc4035.RR{{Data: parent}}}},
					"signed.example.com": {
						43: {AD: true, RRs: tt.ds},
						48: {RRs: []rfc4035.RR{{Data: dnskey}}},
						16: {AD: true, RRs: []rfc4035.RR{{Data: "v=spf1 -all"}}},
					},
				}},
				Gate: testutil.AllowGate{},
			})
			if res.InsecureOnly != tt.insecure {
				t.Fatalf("InsecureOnly=%v want %v issues=%v status=%s", res.InsecureOnly, tt.insecure, res.Issues, res.Status)
			}
			if tt.insecure && res.Status == "pass" {
				t.Fatalf("status pass for insecure DS: %+v", res)
			}
			if tt.insecure && !hasString(res.Issues, "DNSSEC DS records use only ECC-GOST or GOST R 34.11-94, which RFC 9906 treats as insecure") {
				t.Fatalf("issues=%v", res.Issues)
			}
			got, _ := scoreDNSSEC(&res)
			if got != tt.score {
				t.Fatalf("score=%d want %d status=%s", got, tt.score, res.Status)
			}
			nullGot, _ := scoreDNSSECNullMX(&res, MaxPointsNullMXDNSSEC, true)
			if tt.insecure && nullGot != 0 {
				t.Fatalf("null-mx score=%d", nullGot)
			}
		})
	}
}

type rrDNS struct {
	answers map[string]map[uint16]rfc4035.QueryResult
}

func (d *rrDNS) LookupRRWithMeta(_ context.Context, name string, qtype uint16) (rfc4035.QueryResult, error) {
	if byType, ok := d.answers[name]; ok {
		if qr, ok := byType[qtype]; ok {
			return qr, nil
		}
	}
	return rfc4035.QueryResult{Status: 3}, nil
}

func hasString(items []string, want string) bool {
	for _, s := range items {
		if s == want {
			return true
		}
	}
	return false
}
