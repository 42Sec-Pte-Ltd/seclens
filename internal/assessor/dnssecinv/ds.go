package dnssecinv

import (
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"sort"
	"strings"

	"seclens/internal/assessor/rfc4034"
)

type dsVerdict int

const (
	dsNoMatch    dsVerdict = iota // no key with this tag and algorithm, or the digest differs
	dsMatch                       // tag, algorithm and digest agree
	dsTagAlgOnly                  // tag and algorithm agree; the digest type is not verified here
)

// dsLinkage is the outcome of testing a DS RRset against the published keys.
type dsLinkage struct {
	tags    []int
	matches string // "yes", "no", or "unknown"
}

// linkDS tests each DS record against the keys (RFC 4034 section 5.1.4 for the
// digest). "no" requires a complete picture: every key and DS record parsed,
// nothing capped, and at least one DS that a validator would act on. Anything
// less is "unknown", because a missing key is not proof of a broken chain.
func linkDS(domain string, dsRecords []string, keys []dnskey, keysComplete bool) dsLinkage {
	var out dsLinkage
	if len(dsRecords) > maxDS {
		dsRecords, keysComplete = dsRecords[:maxDS], false
	}
	seen := map[int]bool{}
	matched, malformed, actionable := false, false, false
	for _, raw := range dsRecords {
		parsed := rfc4034.ParseDS(raw)
		if !parsed.SyntaxOK {
			malformed = true
			continue
		}
		if !seen[int(parsed.KeyTag)] {
			seen[int(parsed.KeyTag)] = true
			out.tags = append(out.tags, int(parsed.KeyTag))
		}
		if actionableDS(parsed) {
			actionable = true
		}
		if v := verdict(domain, parsed, keys); v == dsMatch || v == dsTagAlgOnly {
			matched = true
		}
	}
	sort.Ints(out.tags)
	switch {
	case matched:
		out.matches = "yes"
	case keysComplete && !malformed && actionable && len(keys) > 0:
		out.matches = "no"
	default:
		out.matches = "unknown"
	}
	return out
}

// actionableDS reports whether a validator would try to use this DS: a known,
// non-GOST algorithm and a standard digest type. A DS it would ignore leaves
// the zone insecure rather than bogus, so it is no evidence of breakage.
func actionableDS(p rfc4034.DSParsed) bool {
	switch p.Algorithm {
	case rfc4034.AlgRSAMD5, rfc4034.AlgDSA, rfc4034.AlgRSASHA1, rfc4034.AlgDSANSEC3SHA1,
		rfc4034.AlgRSASHA1NSEC3SHA1, rfc4034.AlgRSASHA256, rfc4034.AlgRSASHA512,
		rfc4034.AlgECDSAP256SHA256, rfc4034.AlgECDSAP384SHA384, rfc4034.AlgED25519, rfc4034.AlgED448:
	default:
		return false
	}
	switch p.DigestType {
	case rfc4034.DigestSHA1, rfc4034.DigestSHA256, rfc4034.DigestSHA384:
		return true
	}
	return false
}

func verdict(domain string, p rfc4034.DSParsed, keys []dnskey) dsVerdict {
	result := dsNoMatch
	for _, k := range keys {
		if k.keyTag != p.KeyTag || k.alg != p.Algorithm {
			continue
		}
		sum, ok := dsDigest(domain, p.DigestType, k.rdata)
		if !ok {
			result = dsTagAlgOnly
			continue
		}
		if strings.EqualFold(sum, p.Digest) {
			return dsMatch
		}
	}
	return result
}

// dsDigest computes digest(owner name in canonical wire form | DNSKEY RDATA)
// for SHA-256 and SHA-384. ok is false for any other digest type, and for an
// owner name that cannot be encoded. SHA-1 is not computed: it is deprecated
// for DS and this tool does not need it.
func dsDigest(domain string, digestType uint8, rdata []byte) (string, bool) {
	owner, ok := canonicalName(domain)
	if !ok {
		return "", false
	}
	msg := append(owner, rdata...)
	switch digestType {
	case rfc4034.DigestSHA256:
		s := sha256.Sum256(msg)
		return strings.ToUpper(hex.EncodeToString(s[:])), true
	case rfc4034.DigestSHA384:
		s := sha512.Sum384(msg)
		return strings.ToUpper(hex.EncodeToString(s[:])), true
	}
	return "", false
}

// canonicalName is the lower-case uncompressed wire form of RFC 4034 section 6.2.
func canonicalName(domain string) ([]byte, bool) {
	domain = strings.ToLower(strings.TrimSuffix(domain, "."))
	var out []byte
	if domain != "" {
		for _, label := range strings.Split(domain, ".") {
			if label == "" || len(label) > 63 {
				return nil, false
			}
			out = append(out, byte(len(label)&63))
			out = append(out, label...)
		}
	}
	out = append(out, 0)
	return out, len(out) <= 255
}
