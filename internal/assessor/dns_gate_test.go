package assessor

import (
	"context"
	"errors"
	"testing"

	"seclens/internal/report"
)

// gateFake answers each probe with a fixed result. Unset probes are NODATA.
type gateFake struct {
	dnsResolver
	ns, a, aaaa, txt, mx probe
	// nsNX makes the NS answer NXDOMAIN.
	nsNX bool
}

type probe struct {
	has bool
	err error
}

func (f gateFake) LookupNS(context.Context, string) ([]string, error) {
	if f.ns.has {
		return []string{"ns.example."}, f.ns.err
	}
	return nil, f.ns.err
}

func (f gateFake) LookupMX(context.Context, string) ([]report.MXRecord, error) {
	if f.mx.has {
		return []report.MXRecord{{}}, f.mx.err
	}
	return nil, f.mx.err
}

func (f gateFake) LookupRR(_ context.Context, _ string, qt uint16) ([]RR, error) {
	p := f.a
	if qt == 28 {
		p = f.aaaa
	}
	if p.has {
		return []RR{{}}, p.err
	}
	return nil, p.err
}

// The gate reads the NS RCODE only when MX said NXDOMAIN and NS had no records.
func (f gateFake) LookupRRWithMeta(context.Context, string, uint16) (QueryResult, error) {
	if f.nsNX {
		return QueryResult{Status: rcodeNXDomain}, f.ns.err
	}
	return QueryResult{}, f.ns.err
}

func (f gateFake) LookupTXT(context.Context, string) ([]string, error) {
	if f.txt.has {
		return []string{"x"}, f.txt.err
	}
	return nil, f.txt.err
}

func TestResolvableStatusClassification(t *testing.T) {
	servfail := &RCodeError{Name: "example.com", QType: 1, RCode: rcodeServFail}
	refused := &RCodeError{Name: "example.com", QType: 1, RCode: 5}
	all := func(e error) gateFake {
		return gateFake{ns: probe{err: e}, mx: probe{err: e}, a: probe{err: e}, aaaa: probe{err: e}, txt: probe{err: e}}
	}
	cases := []struct {
		name string
		f    gateFake
		want Resolvability
	}{
		{"answer on one probe", gateFake{aaaa: probe{has: true}}, Resolvable},
		{"answer beats errors", gateFake{ns: probe{err: servfail}, txt: probe{has: true}, a: probe{err: context.DeadlineExceeded}}, Resolvable},
		{"all NODATA", gateFake{}, NotFound},
		{"all NXDOMAIN incl MX", func() gateFake { f := all(nil); f.mx.err = errMXNXDOMAIN; return f }(), NotFound},
		// A name that does not exist is not asked for A, AAAA and TXT.
		{"NS and MX NXDOMAIN end the gate", gateFake{nsNX: true, mx: probe{err: errMXNXDOMAIN}, a: probe{has: true}}, NotFound},
		{"all SERVFAIL", all(servfail), DNSFailure},
		{"REFUSED", all(refused), DNSFailure},
		{"wrapped rcode error", all(errors.Join(errors.New("x"), servfail)), DNSFailure},
		{"SERVFAIL mixed with transport error", gateFake{ns: probe{err: servfail}, mx: probe{err: errors.New("dial tcp: refused")}, a: probe{err: context.DeadlineExceeded}}, DNSFailure},
		{"transport errors only", all(errors.New("doh unreachable")), LookupUnavailable},
		{"deadline only", all(context.DeadlineExceeded), LookupUnavailable},
		{"transport error among negatives", gateFake{txt: probe{err: context.DeadlineExceeded}, mx: probe{err: errMXNXDOMAIN}}, LookupUnavailable},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			old := DefaultClient
			DefaultClient = tc.f
			t.Cleanup(func() { DefaultClient = old })
			got := ResolvableStatus(context.Background(), "example.com")
			if got != tc.want {
				t.Fatalf("got %d want %d", got, tc.want)
			}
			if IsResolvable(context.Background(), "example.com") != (tc.want == Resolvable) {
				t.Fatalf("IsResolvable disagrees with %d", tc.want)
			}
		})
	}
}

func TestResolvableStatusInvalidShape(t *testing.T) {
	old := DefaultClient
	DefaultClient = gateFake{a: probe{has: true}}
	t.Cleanup(func() { DefaultClient = old })
	for _, d := range []string{"", "  ", ".", "not a domain", "-bad-.com"} {
		if got := ResolvableStatus(context.Background(), d); got != NotFound {
			t.Fatalf("%q: got %d want NotFound", d, got)
		}
	}
}
