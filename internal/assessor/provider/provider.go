// Package provider attributes the published records of a domain to known
// service providers. It reads an assessed report and opens no connection.
package provider

import (
	"sort"
	"strings"

	"seclens/internal/report"
)

// Source names, as reported in ProviderMatch.Source.
const (
	srcMX       = "mx"
	srcSPF      = "spf"
	srcDKIM     = "dkim"
	srcDMARCRUA = "dmarc-rua"
	srcDMARCRUF = "dmarc-ruf"
	srcTLSRPT   = "tlsrpt-rua"
	srcNS       = "ns"
)

var sourceOrder = []string{srcMX, srcSPF, srcDKIM, srcDMARCRUA, srcDMARCRUF, srcTLSRPT, srcNS}

// Attribute matches the MX, SPF, DKIM, reporting and NS names already present
// on r against the provider catalog. r is not modified. A nil r yields an
// empty result. The output is deterministic.
func Attribute(r *report.Report) report.ProvidersResult {
	res := report.ProvidersResult{Status: "info"}
	if r != nil {
		names := collectNames(r)
		for _, src := range sourceOrder {
			ms := match(src, names[src])
			switch src {
			case srcMX:
				res.Inbound = append(res.Inbound, ms...)
			case srcSPF, srcDKIM:
				res.Senders = append(res.Senders, ms...)
			case srcDMARCRUA, srcDMARCRUF, srcTLSRPT:
				res.Reporting = append(res.Reporting, ms...)
			case srcNS:
				res.DNSHosting = append(res.DNSHosting, ms...)
			}
		}
		sortMatches(res.Inbound)
		sortMatches(res.Senders)
		sortMatches(res.Reporting)
		sortMatches(res.DNSHosting)
	}
	res.Message, res.Findings = summarize(&res)
	return res
}

// collectNames gathers the normalised, deduplicated, sorted names per source.
func collectNames(r *report.Report) map[string][]string {
	set := map[string]map[string]bool{}
	add := func(src, name string) {
		n, ok := normalizeHost(name)
		if !ok {
			return
		}
		if set[src] == nil {
			set[src] = map[string]bool{}
		}
		set[src][n] = true
	}
	addReport := func(src, uri string) {
		if d, ok := reportDomain(uri); ok {
			add(src, d)
		}
	}
	self, _ := normalizeHost(r.Domain)

	for _, mx := range r.MXs {
		add(srcMX, mx.Host)
	}
	for _, ns := range r.Nameservers {
		add(srcNS, ns)
	}
	if s := r.SPF; s != nil {
		// The assessed domain itself is the root of the chain, not a provider.
		addSPF := func(name string) {
			if n, ok := normalizeHost(name); ok && n != self {
				add(srcSPF, n)
			}
		}
		for _, n := range s.Includes {
			addSPF(n)
		}
		addSPF(s.RedirectTarget)
		for _, c := range s.SPFChain {
			addSPF(c.Domain)
		}
		for n := range s.IncludedRaws {
			addSPF(n)
		}
	}
	if d := r.DKIM; d != nil {
		for _, sel := range d.SelectorsFound {
			add(srcDKIM, selectorName(sel))
		}
		for sel := range d.RawRecords {
			add(srcDKIM, selectorName(sel))
		}
	}
	if d := r.DMARC; d != nil {
		for _, u := range d.RUA {
			addReport(srcDMARCRUA, u)
		}
		for _, u := range d.RUF {
			addReport(srcDMARCRUF, u)
		}
	}
	if t := r.TLSRPT; t != nil {
		for _, u := range t.RUA {
			addReport(srcTLSRPT, u)
		}
	}

	out := make(map[string][]string, len(set))
	for src, m := range set {
		list := make([]string, 0, len(m))
		for n := range m {
			list = append(list, n)
		}
		sort.Strings(list)
		out[src] = list
	}
	return out
}

// selectorName reduces "sel._domainkey[.example.com]" to "sel".
func selectorName(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	if i := strings.Index(s, "._domainkey"); i >= 0 {
		s = s[:i]
	}
	return s
}

// match returns one ProviderMatch per catalog entry that matches any of names
// for src, with the matching names as capped, sorted evidence.
func match(src string, names []string) []report.ProviderMatch {
	var out []report.ProviderMatch
	for i := range catalog {
		e := &catalog[i]
		var ev []string
		for _, n := range names {
			if entryMatches(e, src, n) {
				ev = append(ev, n)
			}
		}
		if len(ev) == 0 {
			continue
		}
		if len(ev) > maxEvidence {
			ev = ev[:maxEvidence]
		}
		out = append(out, report.ProviderMatch{
			ID: e.ID, Name: e.Name, Category: e.Category, Source: src, Evidence: ev,
		})
	}
	return out
}

func entryMatches(e *entry, src, name string) bool {
	switch src {
	case srcMX:
		return anyHostMatch(name, e.MX)
	case srcSPF:
		return anyHostMatch(name, e.SPF)
	case srcDKIM:
		return selectorMatches(name, e.DKIM, e.DKIMPrefix)
	case srcDMARCRUA, srcDMARCRUF, srcTLSRPT:
		return anyHostMatch(name, e.Report)
	case srcNS:
		return anyHostMatch(name, e.NS)
	}
	return false
}

func sortMatches(ms []report.ProviderMatch) {
	sort.SliceStable(ms, func(i, j int) bool {
		if ms[i].ID != ms[j].ID {
			return ms[i].ID < ms[j].ID
		}
		return ms[i].Source < ms[j].Source
	})
}
