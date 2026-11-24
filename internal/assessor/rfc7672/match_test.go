package rfc7672

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"math/big"
	"strings"
	"testing"
	"time"

	"seclens/internal/report"
)

func TestMatchTLSASelectorAndMatchingType(t *testing.T) {
	now := time.Now()
	ca, caKey := mintCA(t, now)
	leaf := mintLeafCert(t, ca, caKey, []string{"mx.example.com"}, now.Add(-time.Hour), now.Add(24*time.Hour))
	certs := []*x509.Certificate{leaf, ca}
	names := []string{"mx.example.com", "example.com"}
	for _, selector := range []uint8{0, 1} {
		for _, matching := range []uint8{0, 1, 2} {
			rec := TLSAParsed{
				Usage: usageDANEEE, Selector: selector, MatchingType: matching,
				AssociationData: assocHex(t, leaf, selector, matching), SyntaxOK: true,
			}
			live, pkix := MatchTLSA([]TLSAParsed{rec}, certs, names, now)
			if live != report.DANELiveMatch || pkix {
				t.Fatalf("usage 3 selector %d matching %d: live=%s pkix=%v", selector, matching, live, pkix)
			}
			ta := TLSAParsed{
				Usage: usageDANETA, Selector: selector, MatchingType: matching,
				AssociationData: assocHex(t, ca, selector, matching), SyntaxOK: true,
			}
			live, pkix = MatchTLSA([]TLSAParsed{ta}, certs, names, now)
			if live != report.DANELiveMatch || pkix {
				t.Fatalf("usage 2 selector %d matching %d: live=%s pkix=%v", selector, matching, live, pkix)
			}
		}
	}
}

func TestMatchDANEEEIgnoresNameAndExpiry(t *testing.T) {
	now := time.Now()
	ca, caKey := mintCA(t, now)
	leaf := mintLeafCert(t, ca, caKey, []string{"other.example"}, now.Add(-48*time.Hour), now.Add(-time.Hour))
	rec := TLSAParsed{
		Usage: usageDANEEE, Selector: selectorSPKI, MatchingType: matchSHA256,
		AssociationData: assocHex(t, leaf, selectorSPKI, matchSHA256), SyntaxOK: true,
	}
	live, _ := MatchTLSA([]TLSAParsed{rec}, []*x509.Certificate{leaf}, []string{"mx.example.com"}, now)
	if live != report.DANELiveMatch {
		t.Fatalf("live=%s", live)
	}
}

func TestMatchDANETARejectsWrongName(t *testing.T) {
	now := time.Now()
	ca, caKey := mintCA(t, now)
	leaf := mintLeafCert(t, ca, caKey, []string{"other.example"}, now.Add(-time.Hour), now.Add(24*time.Hour))
	rec := TLSAParsed{
		Usage: usageDANETA, Selector: selectorCert, MatchingType: matchSHA256,
		AssociationData: assocHex(t, ca, selectorCert, matchSHA256), SyntaxOK: true,
	}
	live, _ := MatchTLSA([]TLSAParsed{rec}, []*x509.Certificate{leaf, ca}, []string{"mx.example.com"}, now)
	if live != report.DANELiveMismatch {
		t.Fatalf("live=%s", live)
	}
	live, _ = MatchTLSA([]TLSAParsed{rec}, []*x509.Certificate{leaf, ca}, []string{"mx.example.com", "other.example"}, now)
	if live != report.DANELiveMatch {
		t.Fatalf("mail-domain name: live=%s", live)
	}
}

func TestMatchPKIXUsageDoesNotFail(t *testing.T) {
	rec := TLSAParsed{Usage: usagePKIXEE, Selector: selectorSPKI, MatchingType: matchSHA256, AssociationData: "AA", SyntaxOK: true}
	live, pkix := MatchTLSA([]TLSAParsed{rec}, nil, nil, time.Now())
	if live != report.DANELivePKIXOnly || !pkix {
		t.Fatalf("live=%s pkix=%v", live, pkix)
	}
}

func TestMatchMismatch(t *testing.T) {
	now := time.Now()
	ca, caKey := mintCA(t, now)
	leaf := mintLeafCert(t, ca, caKey, []string{"mx.example.com"}, now.Add(-time.Hour), now.Add(24*time.Hour))
	rec := TLSAParsed{
		Usage: usageDANEEE, Selector: selectorCert, MatchingType: matchSHA256,
		AssociationData: strings.Repeat("AB", 32), SyntaxOK: true,
	}
	live, _ := MatchTLSA([]TLSAParsed{rec}, []*x509.Certificate{leaf}, []string{"mx.example.com"}, now)
	if live != report.DANELiveMismatch {
		t.Fatalf("live=%s", live)
	}
}

func assocHex(t *testing.T, cert *x509.Certificate, selector, matching uint8) string {
	t.Helper()
	var selected []byte
	if selector == selectorCert {
		selected = cert.Raw
	} else {
		selected = cert.RawSubjectPublicKeyInfo
	}
	switch matching {
	case matchFull:
		return strings.ToUpper(hex.EncodeToString(selected))
	case matchSHA256:
		sum := sha256.Sum256(selected)
		return strings.ToUpper(hex.EncodeToString(sum[:]))
	case matchSHA512:
		sum := sha512.Sum512(selected)
		return strings.ToUpper(hex.EncodeToString(sum[:]))
	default:
		t.Fatalf("matching %d", matching)
		return ""
	}
}

func mintCA(t *testing.T, now time.Time) (*x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test-ca"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert, key
}

func mintLeafCert(t *testing.T, ca *x509.Certificate, caKey *ecdsa.PrivateKey, names []string, notBefore, notAfter time.Time) *x509.Certificate {
	t.Helper()
	pair := mintLeafPair(t, ca, caKey, names, notBefore, notAfter)
	cert, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

func mintLeafPair(t *testing.T, ca *x509.Certificate, caKey *ecdsa.PrivateKey, names []string, notBefore, notAfter time.Time) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: names[0]},
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		DNSNames:     names,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	parent := ca
	signer := caKey
	if parent == nil {
		parent = tmpl
		signer = key
		tmpl.IsCA = true
		tmpl.BasicConstraintsValid = true
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, &key.PublicKey, signer)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}
}
