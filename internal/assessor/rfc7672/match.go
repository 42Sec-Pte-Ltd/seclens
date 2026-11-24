package rfc7672

import (
	"bytes"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/hex"
	"strings"
	"time"

	"seclens/internal/report"
)

const (
	usagePKIXTA = 0
	usagePKIXEE = 1
	usageDANETA = 2
	usageDANEEE = 3

	selectorCert = 0
	selectorSPKI = 1

	matchFull   = 0
	matchSHA256 = 1
	matchSHA512 = 2
)

// LiveMX is one MX the assessor already probed, or left unprobed under the cap.
type LiveMX struct {
	Name   string
	Probed bool
	Rec    report.MXTLSHost
	Certs  []*x509.Certificate
}

// MatchTLSA compares usable TLSA records to the presented chain.
// DANE-EE (usage 3) matches the leaf only and ignores name and expiry.
// DANE-TA (usage 2) requires the matching certificate to validate the leaf,
// including the MX hostname or the mail domain as a reference identifier.
// Usages 0 and 1 are not usable for SMTP.
func MatchTLSA(records []TLSAParsed, certs []*x509.Certificate, names []string, now time.Time) (live string, pkixOnly bool) {
	var usable, pkix bool
	for _, rec := range records {
		if !rec.SyntaxOK {
			continue
		}
		switch rec.Usage {
		case usagePKIXTA, usagePKIXEE:
			pkix = true
		case usageDANEEE, usageDANETA:
			usable = true
			if daneRecordMatches(rec, certs, names, now) {
				return report.DANELiveMatch, false
			}
		}
	}
	if usable {
		return report.DANELiveMismatch, false
	}
	if pkix {
		return report.DANELivePKIXOnly, true
	}
	return "", false
}

func daneRecordMatches(rec TLSAParsed, certs []*x509.Certificate, names []string, now time.Time) bool {
	if len(certs) == 0 {
		return false
	}
	switch rec.Usage {
	case usageDANEEE:
		return associationMatches(certs[0], rec.Selector, rec.MatchingType, rec.AssociationData)
	case usageDANETA:
		for _, cert := range certs {
			if cert == nil || !associationMatches(cert, rec.Selector, rec.MatchingType, rec.AssociationData) {
				continue
			}
			if taValidates(certs[0], cert, certs, names, now) {
				return true
			}
		}
	}
	return false
}

func taValidates(leaf, ta *x509.Certificate, chain []*x509.Certificate, names []string, now time.Time) bool {
	if leaf == nil || ta == nil {
		return false
	}
	roots := x509.NewCertPool()
	roots.AddCert(ta)
	inter := x509.NewCertPool()
	for _, c := range chain {
		if c == nil || c == leaf || c == ta {
			continue
		}
		inter.AddCert(c)
	}
	for _, name := range names {
		name = strings.TrimSuffix(strings.TrimSpace(name), ".")
		if name == "" {
			continue
		}
		opts := x509.VerifyOptions{
			DNSName:       name,
			Roots:         roots,
			Intermediates: inter,
			CurrentTime:   now,
			KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		}
		if _, err := leaf.Verify(opts); err == nil {
			return true
		}
	}
	return false
}

func associationMatches(cert *x509.Certificate, selector, matching uint8, assocHex string) bool {
	if cert == nil {
		return false
	}
	want, err := hex.DecodeString(assocHex)
	if err != nil || len(want) == 0 {
		return false
	}
	var selected []byte
	switch selector {
	case selectorCert:
		selected = cert.Raw
	case selectorSPKI:
		selected = cert.RawSubjectPublicKeyInfo
	default:
		return false
	}
	switch matching {
	case matchFull:
		return bytes.Equal(selected, want)
	case matchSHA256:
		if len(want) != sha256.Size {
			return false
		}
		sum := sha256.Sum256(selected)
		return bytes.Equal(sum[:], want)
	case matchSHA512:
		if len(want) != sha512.Size {
			return false
		}
		sum := sha512.Sum512(selected)
		return bytes.Equal(sum[:], want)
	default:
		return false
	}
}
