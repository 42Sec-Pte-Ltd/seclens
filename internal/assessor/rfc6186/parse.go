package rfc6186

import (
	"encoding/binary"
	"strconv"
	"strings"

	"seclens/internal/assessor/dnsrr"
	"seclens/internal/report"
)

// parseSRV reads the RDATA of one SRV record (RFC 2782) in presentation format
// or in the RFC 3597 generic form. The target is lower case without a trailing
// dot; the root name is ".". ok is false for anything else.
func parseSRV(data string) (rec report.SRVRecord, ok bool) {
	if raw, generic := dnsrr.GenericRDATA(data); generic {
		return parseWire(raw)
	}
	f := strings.Fields(data)
	// Cloudflare's JSON DoH renders the root target as an empty string, so
	// "0 0 0 ." arrives as "0 0 0 ". A record without a target can only mean
	// the root.
	if len(f) == 3 {
		f = append(f, ".")
	}
	if len(f) != 4 {
		return rec, false
	}
	var n [3]uint16
	for i := 0; i < 3; i++ {
		v, err := strconv.ParseUint(f[i], 10, 16)
		if err != nil {
			return rec, false
		}
		n[i] = uint16(v)
	}
	target := f[3]
	if target != "." {
		target = dnsrr.TrimDot(target)
	}
	if target == "" || len(target) > 253 {
		return rec, false
	}
	return report.SRVRecord{Priority: n[0], Weight: n[1], Port: n[2], Target: target}, true
}

// parseWire decodes priority, weight, port and an uncompressed target name.
func parseWire(raw []byte) (rec report.SRVRecord, ok bool) {
	if len(raw) < 7 {
		return rec, false
	}
	rec.Priority = binary.BigEndian.Uint16(raw[0:2])
	rec.Weight = binary.BigEndian.Uint16(raw[2:4])
	rec.Port = binary.BigEndian.Uint16(raw[4:6])
	var labels []string
	i := 6
	for {
		if i >= len(raw) {
			return rec, false
		}
		l := int(raw[i])
		i++
		if l == 0 {
			break
		}
		if l > 63 || i+l > len(raw) {
			return rec, false
		}
		labels = append(labels, string(raw[i:i+l]))
		i += l
	}
	if i != len(raw) {
		return rec, false
	}
	if len(labels) == 0 {
		rec.Target = "."
	} else {
		rec.Target = strings.ToLower(strings.Join(labels, "."))
		if len(rec.Target) > 253 {
			return rec, false
		}
	}
	return rec, true
}
