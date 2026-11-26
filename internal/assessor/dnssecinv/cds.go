package dnssecinv

import (
	"sort"
	"strings"
	"unicode/utf8"

	"seclens/internal/assessor/dnsrr"
)

// cdsSet is a CDS or CDNSKEY RRset reduced to what the report needs.
type cdsSet struct {
	raw    []string
	delete bool // some record is the delete sentinel (algorithm 0)
	other  bool // some record is a real key or digest
}

// scanCDS records raw RDATA (capped, sorted) and spots the delete sentinel of
// RFC 8078 section 4. cdnskey selects the layout: CDS is "tag alg digest-type
// digest", CDNSKEY is "flags protocol alg key".
func scanCDS(rrs []dnsrr.RR, cdnskey bool) cdsSet {
	var s cdsSet
	for _, rr := range rrs {
		s.raw = append(s.raw, clip(rr.Data))
		if isDelete(rr.Data, cdnskey) {
			s.delete = true
		} else {
			s.other = true
		}
	}
	// Sort before the cap: answer order is not stable.
	sort.Strings(s.raw)
	if len(s.raw) > maxRaw {
		s.raw = s.raw[:maxRaw]
	}
	return s
}

func isDelete(data string, cdnskey bool) bool {
	field, wire := 1, 2 // CDS: algorithm is field 1, wire byte 2
	if cdnskey {
		field, wire = 2, 3
	}
	if raw, ok := dnsrr.GenericRDATA(data); ok {
		return len(raw) > wire && raw[wire] == 0
	}
	f := strings.Fields(data)
	return len(f) > field && f[field] == "0"
}

// clip bounds a string that came from DNS before it reaches the report.
func clip(s string) string {
	s = strings.ToValidUTF8(strings.TrimSpace(s), "")
	if len(s) <= maxRawLen {
		return s
	}
	s = s[:maxRawLen]
	for !utf8.ValidString(s) {
		s = s[:len(s)-1]
	}
	return s + "..."
}
