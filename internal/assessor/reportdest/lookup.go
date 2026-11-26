package reportdest

import (
	"context"
	"sort"
	"strings"
	"sync"

	"seclens/internal/assessor/dnsrr"
)

const (
	// maxQueries is the hard cap per domain. Authorization lookups come
	// first, then one MX lookup per distinct mailto host.
	maxQueries  = 16
	maxInFlight = 8
	maxRawLen   = 256
	maxNameLen  = 253
	// maxTXTRecords bounds the TXT records examined at one authorization name.
	maxTXTRecords = 20
)

// authResult is the outcome of one authorization TXT lookup.
type authResult struct {
	state string // authorized, missing, invalid, unknown
	raw   string
}

// authName is the name a report generator queries (RFC 9990 section 4).
func authName(policyDomain, host string) string {
	return policyDomain + "._report._dmarc." + host
}

// lookupAuth asks for the TXT RRset and decides whether it authorizes.
func lookupAuth(ctx context.Context, dns dnsrr.Lookup, name string) authResult {
	res, err := dns.LookupRR(ctx, name, dnsrr.TypeTXT)
	if err != nil {
		return authResult{state: "unknown"}
	}
	switch res.Status {
	case dnsrr.RcodeNXDomain:
		return authResult{state: "missing"}
	case dnsrr.RcodeNoError:
	default:
		return authResult{state: "unknown"}
	}
	// Resolvers rotate RRsets. Sort, so that the record kept as evidence is
	// the same on every run.
	var txts []string
	for _, rr := range res.RRs {
		if rr.Type == dnsrr.TypeTXT {
			txts = append(txts, joinTXT(rr.Data))
		}
	}
	sort.Strings(txts)
	if len(txts) > maxTXTRecords {
		txts = txts[:maxTXTRecords]
	}
	if len(txts) == 0 {
		return authResult{state: "missing"}
	}
	for _, txt := range txts {
		if startsWithDMARC1(txt) {
			return authResult{state: "authorized", raw: capRaw(txt)}
		}
	}
	return authResult{state: "invalid", raw: capRaw(txts[0])}
}

// startsWithDMARC1 reports whether the record's first tag is v=DMARC1.
func startsWithDMARC1(txt string) bool {
	tag, _, _ := strings.Cut(strings.TrimSpace(txt), ";")
	k, v, ok := strings.Cut(tag, "=")
	return ok && strings.EqualFold(strings.TrimSpace(k), "v") && strings.EqualFold(strings.TrimSpace(v), "DMARC1")
}

// joinTXT concatenates the quoted strings of a TXT record. Data without
// quotes is returned as is.
func joinTXT(data string) string {
	data = strings.TrimSpace(data)
	if !strings.HasPrefix(data, `"`) {
		return data
	}
	var b strings.Builder
	in := false
	for i := 0; i < len(data); i++ {
		c := data[i]
		switch {
		case c == '\\' && in && i+1 < len(data):
			i++
			b.WriteByte(data[i])
		case c == '"':
			in = !in
		case in:
			b.WriteByte(c)
		}
	}
	return b.String()
}

func capRaw(s string) string {
	if len(s) > maxRawLen {
		return s[:maxRawLen]
	}
	return s
}

// lookupMX classifies the MX RRset of a destination host as present, null,
// absent (NODATA), nxdomain or unknown. An implicit MX (A/AAAA fallback,
// RFC 5321) is not queried: absent is reported as a fact, not as a defect.
func lookupMX(ctx context.Context, dns dnsrr.Lookup, host string) string {
	res, err := dns.LookupRR(ctx, host, dnsrr.TypeMX)
	if err != nil {
		return "unknown"
	}
	switch res.Status {
	case dnsrr.RcodeNXDomain:
		return "nxdomain"
	case dnsrr.RcodeNoError:
	default:
		return "unknown"
	}
	real, null := 0, 0
	for i, rr := range res.RRs {
		if rr.Type != dnsrr.TypeMX || i >= 50 {
			continue
		}
		// A resolver may render the root exchange of a null MX as an empty
		// string, which leaves the preference as the only field.
		fields := strings.Fields(rr.Data)
		switch {
		case len(fields) == 1, len(fields) == 2 && dnsrr.TrimDot(fields[1]) == "":
			null++
		case len(fields) == 2:
			real++
		}
	}
	switch {
	case real > 0:
		return "present"
	case null > 0:
		return "null"
	default:
		return "absent"
	}
}

// runParallel runs fn(0..n-1) with at most maxInFlight at a time and skips
// the remaining work once ctx is done. skipped[i] is true when fn did not run.
func runParallel(ctx context.Context, n int, fn func(i int)) (skipped []bool) {
	skipped = make([]bool, n)
	sem := make(chan struct{}, maxInFlight)
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		if ctx.Err() != nil {
			skipped[i] = true
			continue
		}
		sem <- struct{}{}
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			defer func() { <-sem }()
			fn(i)
		}(i)
	}
	wg.Wait()
	return skipped
}
