package dnssecinv

import (
	"encoding/binary"
	"encoding/hex"
	"sort"
	"strconv"
	"strings"

	"seclens/internal/assessor/dnsrr"
	"seclens/internal/report"
)

// parseNSEC3PARAM parses "hash-alg flags iterations salt" (RFC 5155 section 4.2)
// or the RFC 3597 generic form. A salt of "-" means none.
func parseNSEC3PARAM(data string) (report.NSEC3Info, bool) {
	if raw, ok := dnsrr.GenericRDATA(data); ok {
		if len(raw) < 5 || len(raw) != 5+int(raw[4]) {
			return report.NSEC3Info{}, false
		}
		return report.NSEC3Info{HashAlgorithm: raw[0], Flags: raw[1], Iterations: binary.BigEndian.Uint16(raw[2:4]), SaltLength: int(raw[4])}, true
	}
	f := strings.Fields(data)
	if len(f) != 4 {
		return report.NSEC3Info{}, false
	}
	alg, err1 := strconv.ParseUint(f[0], 10, 8)
	flags, err2 := strconv.ParseUint(f[1], 10, 8)
	iter, err3 := strconv.ParseUint(f[2], 10, 16)
	if err1 != nil || err2 != nil || err3 != nil {
		return report.NSEC3Info{}, false
	}
	saltLen := 0
	if f[3] != "-" {
		salt, err := hex.DecodeString(f[3])
		if err != nil || len(salt) > 255 {
			return report.NSEC3Info{}, false
		}
		saltLen = len(salt)
	}
	return report.NSEC3Info{HashAlgorithm: uint8(alg), Flags: uint8(flags), Iterations: uint16(iter), SaltLength: saltLen}, true
}

// pickNSEC3 chooses one record for the report. RFC 5155 section 4.1.2 has
// resolvers ignore NSEC3PARAM records whose flags are not zero, so those are
// used only when nothing else parses. Among equals the highest iteration count
// wins, then the lexically smallest text, so the choice is deterministic.
func pickNSEC3(rrs []dnsrr.RR) (info *report.NSEC3Info, malformed int) {
	type cand struct {
		info report.NSEC3Info
		raw  string
	}
	var cands []cand
	for _, rr := range rrs {
		p, ok := parseNSEC3PARAM(rr.Data)
		if !ok {
			malformed++
			continue
		}
		cands = append(cands, cand{p, rr.Data})
	}
	sort.Slice(cands, func(i, j int) bool {
		a, b := cands[i], cands[j]
		if (a.info.Flags == 0) != (b.info.Flags == 0) {
			return a.info.Flags == 0
		}
		if a.info.Iterations != b.info.Iterations {
			return a.info.Iterations > b.info.Iterations
		}
		return a.raw < b.raw
	})
	if len(cands) == 0 {
		return nil, malformed
	}
	return &cands[0].info, malformed
}
