package testutil

import (
	"context"
	"fmt"
	"strings"
	"sync"

	"seclens/internal/assessor/dnsrr"
)

// MockRR is an in-memory dnsrr.Lookup for collector tests.
//
// Records maps "name/type" to RDATA strings, for example
// "example.com/257": {`0 issue "letsencrypt.org"`}. Names are matched in
// lower case without a trailing dot.
//
// A name that has at least one entry of any type answers NOERROR (NODATA for
// the types it lacks). A name with no entry at all answers NXDOMAIN.
// Errors maps "name/type" to a transport error. Rcodes maps "name/type" to a
// forced RCODE such as 2 (SERVFAIL).
type MockRR struct {
	Records map[string][]string
	Errors  map[string]error
	Rcodes  map[string]int
	AD      bool

	mu      sync.Mutex
	queries []string
}

// Key builds the map key for a name and query type.
func Key(name string, qtype uint16) string {
	return fmt.Sprintf("%s/%d", dnsrr.TrimDot(name), qtype)
}

// LookupRR implements dnsrr.Lookup.
func (m *MockRR) LookupRR(_ context.Context, name string, qtype uint16) (dnsrr.Result, error) {
	key := Key(name, qtype)
	m.mu.Lock()
	m.queries = append(m.queries, key)
	m.mu.Unlock()

	if err, ok := m.Errors[key]; ok {
		return dnsrr.Result{}, err
	}
	if rc, ok := m.Rcodes[key]; ok {
		return dnsrr.Result{Status: rc}, nil
	}
	if data, ok := m.Records[key]; ok {
		rrs := make([]dnsrr.RR, 0, len(data))
		for _, d := range data {
			rrs = append(rrs, dnsrr.RR{Name: dnsrr.TrimDot(name), Type: qtype, Data: d, TTL: 300})
		}
		return dnsrr.Result{RRs: rrs, AD: m.AD, Status: dnsrr.RcodeNoError}, nil
	}
	prefix := dnsrr.TrimDot(name) + "/"
	for k := range m.Records {
		if strings.HasPrefix(k, prefix) {
			return dnsrr.Result{AD: m.AD, Status: dnsrr.RcodeNoError}, nil
		}
	}
	return dnsrr.Result{Status: dnsrr.RcodeNXDomain}, nil
}

// Queries returns every "name/type" asked so far, in call order.
func (m *MockRR) Queries() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]string(nil), m.queries...)
}
