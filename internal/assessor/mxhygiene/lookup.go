package mxhygiene

import (
	"context"
	"net"
	"sort"
	"strings"
	"sync"

	"seclens/internal/assessor/dnsrr"
	"seclens/internal/report"
)

const (
	// maxAddrs caps the addresses kept per family and host.
	maxAddrs = 8
	// maxDisplay caps the length of any DNS-supplied name that reaches the report.
	maxDisplay = 100
)

// outcome is the result of one DNS query. A failed lookup is never evidence of absence.
type outcome int

const (
	found outcome = iota
	nodata
	nxdomain
	failed
)

// hostState is the assessed view of one exchange.
type hostState struct {
	info      report.MXHostInfo
	notHost   bool
	a, aaaa   outcome
	cname     outcome
	malformed int
	recs      [3][]dnsrr.RR
}

// assess queries every exchange. Each query takes a slot from a shared pool of maxInFlight.
func assess(ctx context.Context, mxs []report.MXRecord, deps Deps) []*hostState {
	states := make([]*hostState, len(mxs))
	sem := make(chan struct{}, maxInFlight)
	var wg sync.WaitGroup
	for i, m := range mxs {
		st := &hostState{info: report.MXHostInfo{Host: display(m.Host), Pref: m.Pref}, a: failed, aaaa: failed, cname: failed}
		states[i] = st
		if !deps.Gate.ValidShape(m.Host) || net.ParseIP(strings.Trim(m.Host, "[]")) != nil {
			st.notHost = true
			continue
		}
		for j, qt := range []uint16{dnsrr.TypeA, dnsrr.TypeAAAA, dnsrr.TypeCNAME} {
			wg.Add(1)
			go func(j int, qt uint16) {
				defer wg.Done()
				sem <- struct{}{}
				defer func() { <-sem }()
				var out outcome
				st.recs[j], out = query(ctx, deps.DNS, m.Host, qt)
				switch j {
				case 0:
					st.a = out
				case 1:
					st.aaaa = out
				default:
					st.cname = out
				}
			}(j, qt)
		}
	}
	wg.Wait()
	for _, st := range states {
		if !st.notHost {
			fill(st, deps.IsPrivateOrLocal)
		}
	}
	return states
}

// query maps one lookup to an outcome and its records.
func query(ctx context.Context, dns dnsrr.Lookup, name string, qt uint16) ([]dnsrr.RR, outcome) {
	if dns == nil || ctx.Err() != nil {
		return nil, failed
	}
	res, err := dns.LookupRR(ctx, name, qt)
	switch {
	case err != nil:
		return nil, failed
	case res.Status == dnsrr.RcodeNXDomain:
		return nil, nxdomain
	case res.Status != dnsrr.RcodeNoError:
		return nil, failed
	case len(res.RRs) == 0:
		return nil, nodata
	}
	return res.RRs, found
}

// fill turns raw records into addresses, alias and flags.
func fill(st *hostState, private func(net.IP) bool) {
	recs := st.recs
	var bad int
	st.info.IPv4, bad = addresses(recs[0], false)
	st.malformed += bad
	st.info.IPv6, bad = addresses(recs[1], true)
	st.malformed += bad
	for _, rr := range recs[2] {
		if t := dnsrr.TrimDot(rr.Data); t != "" {
			st.info.CNAME = display(t)
			break
		}
	}
	st.info.Resolves = len(st.info.IPv4)+len(st.info.IPv6) > 0
	if st.info.Resolves && private != nil {
		st.info.Private = true
		for _, a := range append(append([]string{}, st.info.IPv4...), st.info.IPv6...) {
			if !private(net.ParseIP(a)) {
				st.info.Private = false
				break
			}
		}
	}
}

// publicV6 reports whether the host has an AAAA address that is publicly routable.
func publicV6(st *hostState, private func(net.IP) bool) bool {
	for _, a := range st.info.IPv6 {
		if private == nil || !private(net.ParseIP(a)) {
			return true
		}
	}
	return false
}

// addresses parses, deduplicates, sorts and caps address records of one family.
// bad counts records that are not an address of that family.
func addresses(rrs []dnsrr.RR, v6 bool) (out []string, bad int) {
	seen := map[string]bool{}
	for _, rr := range rrs {
		ip := net.ParseIP(strings.TrimSpace(rr.Data))
		if ip == nil || (ip.To4() == nil) != v6 {
			bad++
			continue
		}
		s := ip.String()
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	sort.Strings(out)
	if len(out) > maxAddrs {
		out = out[:maxAddrs]
	}
	return out, bad
}

// display makes a DNS-supplied name safe and short for the report.
func display(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case b.Len() >= maxDisplay:
			return b.String()
		case r > ' ' && r < 0x7f:
			b.WriteRune(r)
		default:
			b.WriteByte('?')
		}
	}
	if b.Len() == 0 {
		return "?"
	}
	return b.String()
}
