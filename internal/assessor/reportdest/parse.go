package reportdest

import (
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"seclens/internal/assessor/dnsrr"
	"seclens/internal/report"
)

// Sources of a destination, as stored in report.ReportDestination.Source.
const (
	sourceDMARCRUA  = "dmarc-rua"
	sourceDMARCRUF  = "dmarc-ruf"
	sourceTLSRPTRUA = "tlsrpt-rua"
)

const (
	// maxPerSource bounds the destinations kept per source.
	maxPerSource = 10
	// maxRawPerSource bounds the URIs examined per source, so a record
	// full of duplicates or junk cannot make the loop long.
	maxRawPerSource = 50
	maxURILen       = 200
)

// sizeSuffix is the obsolete DMARC "!size" limit on a reporting URI.
var sizeSuffix = regexp.MustCompile(`![0-9]+[kKmMgGtT]?$`)

// sourceLabel is the English name of a source used in findings.
func sourceLabel(source string) string {
	switch source {
	case sourceDMARCRUA:
		return "DMARC rua"
	case sourceDMARCRUF:
		return "DMARC ruf"
	default:
		return "TLS-RPT rua"
	}
}

// buildDestinations lists the destinations of every source in a stable
// order (rua, ruf, TLS-RPT; record order within a source), deduplicated and
// capped. notes are findings about URIs without a usable host and about caps.
func buildDestinations(req Request, gate dnsrr.Gate) (dests []report.ReportDestination, notes []string) {
	type list struct {
		source string
		uris   []string
	}
	var lists []list
	if req.DMARC != nil {
		lists = append(lists, list{sourceDMARCRUA, req.DMARC.RUA}, list{sourceDMARCRUF, req.DMARC.RUF})
	}
	if req.TLSRPT != nil {
		lists = append(lists, list{sourceTLSRPTRUA, req.TLSRPT.RUA})
	}
	for _, l := range lists {
		seen := map[string]bool{}
		kept, truncated := 0, false
		for i, raw := range l.uris {
			if i >= maxRawPerSource {
				truncated = true
				break
			}
			uri, scheme, host, ok := parseURI(raw, l.source != sourceTLSRPTRUA)
			if scheme == "" {
				continue // unsupported scheme: the scored checks report it
			}
			if seen[strings.ToLower(uri)] {
				continue
			}
			seen[strings.ToLower(uri)] = true
			if !ok || !gate.ValidShape(host) {
				notes = append(notes, "The "+sourceLabel(l.source)+" URI "+clip(uri)+" has no usable destination host.")
				continue
			}
			if kept == maxPerSource {
				truncated = true
				break
			}
			kept++
			dests = append(dests, report.ReportDestination{
				Source: l.source, URI: clip(uri), Scheme: scheme, Domain: host,
				Authorization: "n/a", MX: "n/a",
			})
		}
		if truncated {
			notes = append(notes, "Only the first "+strconv.Itoa(maxPerSource)+" "+sourceLabel(l.source)+" destinations were checked.")
		}
	}
	return dests, dedupeStrings(notes)
}

// parseURI returns the cleaned URI, its scheme (mailto or https, empty for
// anything else) and the host part. ok is false when no host can be read.
func parseURI(raw string, dmarc bool) (uri, scheme, host string, ok bool) {
	uri = strings.TrimSpace(raw)
	if dmarc {
		uri = sizeSuffix.ReplaceAllString(uri, "")
	}
	lower := strings.ToLower(uri)
	switch {
	case strings.HasPrefix(lower, "mailto:"):
		scheme = "mailto"
		addr := uri[len("mailto:"):]
		if i := strings.IndexByte(addr, '?'); i >= 0 {
			addr = addr[:i]
		}
		at := strings.LastIndexByte(addr, '@')
		if at < 0 {
			return uri, scheme, "", false
		}
		host = dnsrr.TrimDot(addr[at+1:])
	case strings.HasPrefix(lower, "https://"):
		scheme = "https"
		u, err := url.Parse(uri)
		if err != nil {
			return uri, scheme, "", false
		}
		host = dnsrr.TrimDot(u.Hostname())
	default:
		return uri, "", "", false
	}
	if host == "" || strings.HasPrefix(host, "[") || strings.ContainsAny(host, " \t,;<>\"") {
		return uri, scheme, "", false
	}
	return uri, scheme, host, true
}

func clip(s string) string {
	if len(s) <= maxURILen {
		return s
	}
	return s[:maxURILen]
}

func dedupeStrings(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}
