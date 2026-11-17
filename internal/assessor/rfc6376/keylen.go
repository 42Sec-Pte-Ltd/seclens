package rfc6376

import (
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"strings"
	"unicode"

	"seclens/internal/report"
)

// RSAPublicKeyBits returns the RSA modulus length of a DKIM p= value.
// Whitespace is ignored. PKIX is tried first, then PKCS#1.
func RSAPublicKeyBits(p string) (bits int, ok bool) {
	compact := strings.Map(func(r rune) rune {
		if unicode.IsSpace(r) {
			return -1
		}
		return r
	}, p)
	if compact == "" {
		return 0, false
	}
	der, err := base64.StdEncoding.DecodeString(compact)
	if err != nil {
		der, err = base64.RawStdEncoding.DecodeString(compact)
		if err != nil {
			return 0, false
		}
	}
	if pub, err := x509.ParsePKIXPublicKey(der); err == nil {
		if rsaPub, isRSA := pub.(*rsa.PublicKey); isRSA && rsaPub != nil && rsaPub.N != nil {
			return rsaPub.N.BitLen(), true
		}
	}
	rsaPub, err := x509.ParsePKCS1PublicKey(der)
	if err != nil || rsaPub == nil || rsaPub.N == nil {
		return 0, false
	}
	return rsaPub.N.BitLen(), true
}

// KeyScores is the DKIM point rule: an active ed25519 key, or an active RSA key of at least 1024 bits.
func KeyScores(k report.DKIMKeyRecord) bool {
	if !k.SyntaxOK || k.Revoked || k.TestKey {
		return false
	}
	switch strings.ToLower(k.KeyType) {
	case "ed25519":
		return true
	case "rsa", "":
		return k.Bits >= 1024
	default:
		return false
	}
}

// KeyIssues reports length findings for a key that would otherwise be active.
func KeyIssues(k report.DKIMKeyRecord) []string {
	if !k.SyntaxOK || k.Revoked || k.TestKey {
		return nil
	}
	if strings.ToLower(k.KeyType) != "rsa" && k.KeyType != "" {
		return nil
	}
	switch {
	case k.Bits <= 0:
		return []string{fmt.Sprintf("selector %q RSA public key could not be decoded", k.Selector)}
	case k.Bits < 1024:
		return []string{fmt.Sprintf("selector %q RSA key is %d bits, below the 1024-bit floor", k.Selector, k.Bits)}
	case k.Bits < 2048:
		return []string{fmt.Sprintf("selector %q RSA key is %d bits; 2048 is recommended", k.Selector, k.Bits)}
	default:
		return nil
	}
}
