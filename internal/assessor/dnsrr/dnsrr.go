// Package dnsrr is the DNS surface shared by the unscored collectors.
// A collector asks for one RRset by owner name and type and gets the answer
// records of that type in presentation format.
package dnsrr

import (
	"context"
	"encoding/hex"
	"strconv"
	"strings"
)

// Query types the collectors use.
const (
	TypeA          uint16 = 1
	TypeNS         uint16 = 2
	TypeCNAME      uint16 = 5
	TypeMX         uint16 = 15
	TypeTXT        uint16 = 16
	TypeAAAA       uint16 = 28
	TypeSRV        uint16 = 33
	TypeDS         uint16 = 43
	TypeDNSKEY     uint16 = 48
	TypeNSEC3PARAM uint16 = 51
	TypeCDS        uint16 = 59
	TypeCDNSKEY    uint16 = 60
	TypeCAA        uint16 = 257
)

// DNS response codes a collector distinguishes.
const (
	RcodeNoError  = 0
	RcodeNXDomain = 3
)

// RR is one answer record. Data is the RDATA in presentation format, for
// example `0 issue "letsencrypt.org"` for CAA or `0 1 587 smtp.example.com.`
// for SRV. A resolver that does not know a type may return the RFC 3597
// generic form `\# <length> <hex>`; GenericRDATA decodes that form.
type RR struct {
	Name string
	Type uint16
	Data string
	TTL  int
}

// Result is the RRset of the queried type plus resolver metadata.
// A transport failure is the error return of LookupRR, not a Result.
// NXDOMAIN is Status 3 with no records. NODATA is Status 0 with no records.
type Result struct {
	RRs    []RR
	AD     bool // resolver reported the answer as DNSSEC-validated
	Status int  // DNS RCODE
}

// Lookup resolves one RRset. Implementations filter the answer to qtype.
type Lookup interface {
	LookupRR(ctx context.Context, name string, qtype uint16) (Result, error)
}

// Gate is the assessor input gate for the domain under assessment and for any
// name taken from DNS before it is queried.
type Gate interface {
	ValidShape(domain string) bool
	Allowed(domain string) bool
}

// GenericRDATA decodes the RFC 3597 generic form `\# <length> <hex>`.
// ok is false when data is not in that form or the length does not match.
func GenericRDATA(data string) (rdata []byte, ok bool) {
	fields := strings.Fields(data)
	if len(fields) < 2 || fields[0] != `\#` {
		return nil, false
	}
	n, err := strconv.Atoi(fields[1])
	if err != nil || n < 0 {
		return nil, false
	}
	raw, err := hex.DecodeString(strings.Join(fields[2:], ""))
	if err != nil || len(raw) != n {
		return nil, false
	}
	return raw, true
}

// TrimDot lowercases a DNS name and removes one trailing dot.
func TrimDot(name string) string {
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(name), "."))
}
