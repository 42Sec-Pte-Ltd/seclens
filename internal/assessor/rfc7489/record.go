package rfc7489

import (
	"fmt"
	"strings"
)

// Record holds parsed DMARC tag values. The first occurrence of a tag wins.
type Record struct {
	// Version keeps the published case. RFC 9989 §4.7: the value is case-sensitive.
	Version    string
	VersionSet bool
	// VersionFirst is set when v is the first tag of the record (RFC 9989 §4.7).
	VersionFirst bool

	Policy    string
	PolicySet bool

	SubPolicy    string
	SubPolicySet bool

	Pct        int
	PctSet     bool
	PctInvalid bool
	PctRaw     string

	RUA []string
	RUF []string

	ADKIM    string
	ADKIMSet bool

	ASPF    string
	ASPFSet bool

	FO    string
	FOSet bool

	RI        int
	RISet     bool
	RIInvalid bool
	RIRaw     string

	// NP is parsed and validated but not applied. The assessed name already exists when Check runs.
	NP    string
	NPSet bool

	PSD    string
	PSDSet bool

	T    string
	TSet bool
}

// ParseRecord splits semicolon-separated key=value pairs; duplicate tags use first-wins.
func ParseRecord(raw string) Record {
	var rec Record
	seen := make(map[string]bool)
	first := true

	for _, part := range strings.Split(raw, ";") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		kv := strings.SplitN(part, "=", 2)
		if len(kv) != 2 {
			first = false
			continue
		}
		key := strings.ToLower(strings.TrimSpace(kv[0]))
		if first {
			rec.VersionFirst = key == "v"
			first = false
		}
		if seen[key] {
			continue
		}
		seen[key] = true
		val := strings.TrimSpace(kv[1])

		switch key {
		case "v":
			rec.Version = val
			rec.VersionSet = true
		case "p":
			rec.Policy = strings.ToLower(val)
			rec.PolicySet = true
		case "sp":
			rec.SubPolicy = strings.ToLower(val)
			rec.SubPolicySet = true
		case "pct":
			var n int
			if _, err := fmt.Sscanf(val, "%d", &n); err == nil {
				rec.Pct = n
				rec.PctSet = true
			} else {
				rec.PctInvalid = true
				rec.PctRaw = val
			}
		case "rua":
			rec.RUA = splitURIList(val)
		case "ruf":
			rec.RUF = splitURIList(val)
		case "adkim":
			rec.ADKIM = strings.ToLower(val)
			rec.ADKIMSet = true
		case "aspf":
			rec.ASPF = strings.ToLower(val)
			rec.ASPFSet = true
		case "fo":
			rec.FO = strings.ToLower(val)
			rec.FOSet = true
		case "ri":
			var n int
			if _, err := fmt.Sscanf(val, "%d", &n); err == nil {
				rec.RI = n
				rec.RISet = true
			} else {
				rec.RIInvalid = true
				rec.RIRaw = val
			}
		case "np":
			rec.NP = strings.ToLower(val)
			rec.NPSet = true
		case "psd":
			rec.PSD = strings.ToLower(val)
			rec.PSDSet = true
		case "t":
			rec.T = strings.ToLower(val)
			rec.TSet = true
		}
	}
	return rec
}

func splitURIList(s string) []string {
	var out []string
	for _, u := range strings.Split(s, ",") {
		u = strings.TrimSpace(u)
		if u != "" {
			out = append(out, u)
		}
	}
	return out
}
