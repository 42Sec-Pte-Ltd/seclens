package dnssecinv

import (
	"encoding/base64"
	"encoding/binary"
	"math/bits"
	"sort"
	"strconv"
	"strings"

	"seclens/internal/assessor/dnsrr"
	"seclens/internal/assessor/rfc4034"
	"seclens/internal/report"
)

const (
	flagZone   = 0x0100 // RFC 4034 section 2.1.1, bit 7
	flagSEP    = 0x0001 // RFC 4034 section 2.1.1, bit 15
	flagRevoke = 0x0080 // RFC 5011 section 2.1
)

// dnskey is a parsed DNSKEY record. rdata is the wire-format RDATA, the input
// of both the key tag and the DS digest.
type dnskey struct {
	flags  uint16
	alg    uint8
	key    []byte
	rdata  []byte
	keyTag uint16
}

// parseDNSKEY parses presentation form "flags protocol algorithm base64" or the
// RFC 3597 generic form. ok is false for anything malformed, including a
// protocol field other than 3 (RFC 4034 section 2.1.2).
func parseDNSKEY(data string) (dnskey, bool) {
	if raw, ok := dnsrr.GenericRDATA(data); ok {
		if len(raw) < 5 || raw[2] != 3 {
			return dnskey{}, false
		}
		return newDNSKEY(binary.BigEndian.Uint16(raw), raw[3], raw[4:]), true
	}
	f := strings.Fields(data)
	if len(f) < 4 {
		return dnskey{}, false
	}
	flags, err := strconv.ParseUint(f[0], 10, 16)
	if err != nil {
		return dnskey{}, false
	}
	if proto, err := strconv.ParseUint(f[1], 10, 8); err != nil || proto != 3 {
		return dnskey{}, false
	}
	alg, ok := rfc4034.ParseAlgorithm(f[2])
	if !ok {
		return dnskey{}, false
	}
	b64 := strings.TrimRight(strings.Join(f[3:], ""), "=")
	key, err := base64.RawStdEncoding.DecodeString(b64)
	if err != nil || len(key) == 0 {
		return dnskey{}, false
	}
	return newDNSKEY(uint16(flags), alg, key), true
}

func newDNSKEY(flags uint16, alg uint8, key []byte) dnskey {
	rdata := make([]byte, 0, 4+len(key))
	rdata = binary.BigEndian.AppendUint16(rdata, flags)
	rdata = append(rdata, 3, alg)
	rdata = append(rdata, key...)
	return dnskey{flags: flags, alg: alg, key: key, rdata: rdata, keyTag: keyTag(rdata, alg)}
}

// keyTag is the algorithm of RFC 4034 Appendix B, including the RSA/MD5 special case.
func keyTag(rdata []byte, alg uint8) uint16 {
	if alg == rfc4034.AlgRSAMD5 {
		if len(rdata) < 3 {
			return 0
		}
		return binary.BigEndian.Uint16(rdata[len(rdata)-3:])
	}
	var ac uint32
	for i, b := range rdata {
		if i&1 == 1 {
			ac += uint32(b)
		} else {
			ac += uint32(b) << 8
		}
	}
	ac += ac >> 16
	return uint16(ac & 0xFFFF)
}

// keyBits returns the key size in bits, or 0 when it is not measured.
// RSA keys carry the exponent length first (RFC 3110 section 2); the
// elliptic-curve algorithms have fixed sizes.
func keyBits(alg uint8, key []byte) int {
	switch alg {
	case rfc4034.AlgRSAMD5, rfc4034.AlgRSASHA1, rfc4034.AlgRSASHA1NSEC3SHA1, rfc4034.AlgRSASHA256, rfc4034.AlgRSASHA512:
		return rsaBits(key)
	case rfc4034.AlgECDSAP256SHA256:
		return 256
	case rfc4034.AlgECDSAP384SHA384:
		return 384
	case rfc4034.AlgED25519:
		return 256
	case rfc4034.AlgED448:
		return 456
	}
	return 0
}

func rsaBits(key []byte) int {
	if len(key) < 1 {
		return 0
	}
	off, explen := 1, int(key[0])
	if explen == 0 {
		if len(key) < 3 {
			return 0
		}
		off, explen = 3, int(binary.BigEndian.Uint16(key[1:3]))
	}
	if explen == 0 || off+explen >= len(key) {
		return 0
	}
	mod := key[off+explen:]
	for i, b := range mod {
		if b != 0 {
			return (len(mod)-i)*8 - bits.LeadingZeros8(b)
		}
	}
	return 0
}

func (k dnskey) role() string {
	switch k.flags &^ flagRevoke {
	case flagZone | flagSEP:
		return "KSK"
	case flagZone:
		return "ZSK"
	}
	return "other"
}

func (k dnskey) info() report.DNSKEYInfo {
	return report.DNSKEYInfo{
		Flags:         k.flags,
		Role:          k.role(),
		Algorithm:     k.alg,
		AlgorithmName: rfc4034.AlgorithmName(k.alg),
		Bits:          keyBits(k.alg, k.key),
		KeyTag:        int(k.keyTag),
		Revoked:       k.flags&flagRevoke != 0,
	}
}

// parseKeys parses every DNSKEY of the answer and sorts them by key tag,
// algorithm and key material. It does not cap: the DS linkage must see every
// key, or a valid chain looks unknown whenever its key falls behind the cap.
// The caller caps what it lists in the report.
func parseKeys(rrs []dnsrr.RR) (keys []dnskey, malformed int) {
	for _, rr := range rrs {
		k, ok := parseDNSKEY(rr.Data)
		if !ok {
			malformed++
			continue
		}
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		a, b := keys[i], keys[j]
		if a.keyTag != b.keyTag {
			return a.keyTag < b.keyTag
		}
		if a.alg != b.alg {
			return a.alg < b.alg
		}
		return string(a.rdata) < string(b.rdata)
	})
	return keys, malformed
}
