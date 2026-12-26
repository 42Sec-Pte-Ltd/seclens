package rfc7672

import "context"

// RR is a single DNS resource record answer.
type RR struct {
	Name string
	Type uint16
	Data string
	TTL  int
}

// QueryResult carries DNS answers plus resolver metadata (RFC 4035 AD bit, RCODE).
type QueryResult struct {
	RRs    []RR
	AD     bool
	Status int
	// ADUnavailable is set when the resolver cannot report the AD bit.
	ADUnavailable bool
	// NoAlias is set when the resolver knows that the answer carried no CNAME.
	NoAlias bool
}

// failed reports an RCODE other than NOERROR (0) and NXDOMAIN (3).
func (q QueryResult) failed() bool { return q.Status != 0 && q.Status != 3 }

// DNS performs DNS lookups for RFC 7672 TLSA discovery (type 52).
type DNS interface {
	LookupRRWithMeta(ctx context.Context, name string, qtype uint16) (QueryResult, error)
}

type Gate interface {
	ValidShape(domain string) bool
	Allowed(domain string) bool
}

type Deps struct {
	DNS  DNS
	Gate Gate
}
