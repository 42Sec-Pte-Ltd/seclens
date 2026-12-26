package rfc4035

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
	// ADUnavailable is set when the resolver cannot report the AD bit
	// (system resolver or a plain host:port stub). A missing AD bit is then n/a.
	ADUnavailable bool
	// Detail is the resolver's own comment on a failed answer, for example an
	// Extended DNS Error text. Empty on NOERROR and NXDOMAIN.
	Detail string
}

// failed reports an RCODE other than NOERROR and NXDOMAIN: the answer says
// nothing about whether the record exists.
func (q QueryResult) failed() bool {
	return q.Status != rcodeNOERROR && q.Status != rcodeNXDOMAIN
}

// DNS performs DNS lookups for RFC 4035 DNSSEC chain checks.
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
