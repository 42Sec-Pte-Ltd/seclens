package rfc7489

import (
	"fmt"
	"net/url"
	"strings"
)

// RFC 9989 obsoletes RFC 7489. The package keeps its name. The rules here are RFC 9989.

const defaultPct = 100
const defaultRI = 86400

var validPolicies = map[string]bool{"none": true, "quarantine": true, "reject": true}
var validAlignment = map[string]bool{"r": true, "s": true}

// Validation is the RFC 9989 reading of one DMARC Policy Record.
type Validation struct {
	// VersionOK: v is the first tag and its value is exactly "DMARC1" (§4.7).
	// A record without it MUST be ignored.
	VersionOK bool
	// PolicyUsable: p is present and valid, and neither sp nor np is invalid (§4.10.1).
	PolicyUsable bool
	// ReportOnly: no usable policy, but rua holds a valid URI. Receivers then act
	// as if p=none was published (§4.10.1).
	ReportOnly bool
	// Issues are defects in the record.
	Issues []string
	// Notes are facts that do not make the record worse, such as a tag RFC 9989 removed.
	Notes []string
}

// Usable reports a record receivers apply: a valid version and either a usable
// policy or the p=none fallback of §4.10.1.
func (v Validation) Usable() bool {
	return v.VersionOK && (v.PolicyUsable || v.ReportOnly)
}

// Validate reads a parsed record by RFC 9989.
//
// §4.7: v must be the first tag and exactly "DMARC1", or the record is ignored.
// §4.10.1: a missing or invalid p, or an invalid sp or np, leaves p=none when rua
// holds a valid URI, and no DMARC processing otherwise.
// §4.8: unknown tags are ignored, and a syntax error in any other tag is
// discarded in favor of the default. pct, ri, and rf are no longer DMARC tags
// (Appendix C.5.2), so their values cannot invalidate a record.
func Validate(rec Record) Validation {
	var v Validation
	v.VersionOK = rec.VersionSet && rec.VersionFirst && rec.Version == "DMARC1"
	if !v.VersionOK {
		v.Issues = append(v.Issues, `v= must be the first tag and exactly "DMARC1", case-sensitive (RFC 9989 §4.7): receivers ignore this record`)
		return v
	}

	var policyDefects []string
	switch {
	case !rec.PolicySet:
		policyDefects = append(policyDefects, "no p= tag")
	case !validPolicies[rec.Policy]:
		policyDefects = append(policyDefects, "unknown p= value: "+rec.Policy)
	}
	if rec.SubPolicySet && !validPolicies[rec.SubPolicy] {
		policyDefects = append(policyDefects, "unknown sp= value: "+rec.SubPolicy)
	}
	if rec.NPSet && !validPolicies[rec.NP] {
		policyDefects = append(policyDefects, "unknown np= value: "+rec.NP)
	}
	v.PolicyUsable = len(policyDefects) == 0
	if !v.PolicyUsable {
		v.ReportOnly = hasValidReportURI(rec.RUA)
		consequence := "without a valid rua= address receivers apply no DMARC processing (RFC 9989 §4.10.1)"
		if v.ReportOnly {
			consequence = "receivers act as if p=none was published, because rua= holds a valid address (RFC 9989 §4.10.1)"
		}
		for _, defect := range policyDefects {
			v.Issues = append(v.Issues, defect+" — "+consequence)
		}
	}

	if rec.ADKIMSet && !validAlignment[rec.ADKIM] {
		v.Issues = append(v.Issues, discarded("adkim", rec.ADKIM, "r or s", "r"))
	}
	if rec.ASPFSet && !validAlignment[rec.ASPF] {
		v.Issues = append(v.Issues, discarded("aspf", rec.ASPF, "r or s", "r"))
	}
	if rec.FOSet && !validFO(rec.FO) {
		v.Issues = append(v.Issues, discarded("fo", rec.FO, "0 or 1, with d and s, colon-separated", "0"))
	}
	if rec.TSet && rec.T != "y" && rec.T != "n" {
		v.Issues = append(v.Issues, discarded("t", rec.T, "y or n", "n"))
	}
	if rec.PSDSet && rec.PSD != "y" && rec.PSD != "n" && rec.PSD != "u" {
		v.Issues = append(v.Issues, discarded("psd", rec.PSD, "y, n or u", "u"))
	}

	// Tags RFC 9989 removed. A receiver that follows it ignores them, whatever the value.
	switch {
	case rec.PctInvalid:
		v.Notes = append(v.Notes, fmt.Sprintf("pct=%s is ignored: RFC 9989 removed the pct tag, and the value is not an integer from 0 to 100", rec.PctRaw))
	case rec.PctSet && (rec.Pct < 0 || rec.Pct > 100):
		v.Notes = append(v.Notes, fmt.Sprintf("pct=%d is ignored: RFC 9989 removed the pct tag, and the value is not an integer from 0 to 100", rec.Pct))
	case rec.PctSet && rec.Pct < 100:
		v.Notes = append(v.Notes, fmt.Sprintf("pct=%d — RFC 9989 removed the pct tag: receivers that follow it apply the policy to all failing mail, receivers that still honor pct apply it to %d%%", rec.Pct, rec.Pct))
	}
	switch {
	case rec.RIInvalid:
		v.Notes = append(v.Notes, fmt.Sprintf("ri=%s is ignored: RFC 9989 removed the ri tag", rec.RIRaw))
	case rec.RISet && rec.RI <= 0:
		v.Notes = append(v.Notes, fmt.Sprintf("ri=%d is ignored: RFC 9989 removed the ri tag", rec.RI))
	}
	return v
}

func discarded(tag, value, allowed, def string) string {
	return fmt.Sprintf("%s=%s is not valid (%s): receivers ignore it and use the default %s (RFC 9989 §4.8)", tag, value, allowed, def)
}

// ValidateTags reports whether receivers apply the record, and its defects.
// Removed tags (pct, ri, rf) and unknown tags never make a record unusable.
func ValidateTags(rec Record) (usable bool, issues []string) {
	v := Validate(rec)
	return v.Usable(), v.Issues
}

// validFO follows the dmarc-fo rule of RFC 9989 §4.8: exactly one or none of
// "0" and "1", and each of "d" and "s" at most once.
func validFO(fo string) bool {
	if fo == "" {
		return false
	}
	seen := map[string]bool{}
	for _, part := range strings.Split(fo, ":") {
		part = strings.TrimSpace(part)
		switch part {
		case "0", "1", "d", "s":
		default:
			return false
		}
		if seen[part] {
			return false
		}
		seen[part] = true
	}
	return !(seen["0"] && seen["1"])
}

// hasValidReportURI reports at least one syntactically valid reporting URI (RFC 9989 §4.10.1).
// The obsolete size suffix ("!10m") is not part of the URI.
func hasValidReportURI(uris []string) bool {
	for _, raw := range uris {
		u := raw
		if at := strings.LastIndexByte(u, '!'); at > 0 {
			u = u[:at]
		}
		parsed, err := url.Parse(u)
		if err != nil || parsed.Scheme == "" {
			continue
		}
		if strings.EqualFold(parsed.Scheme, "mailto") && !strings.Contains(parsed.Opaque, "@") {
			continue
		}
		return true
	}
	return false
}

// EffectivePct returns the published pct when it is an integer from 0 to 100, and 100 otherwise.
// RFC 9989 removed the tag. The value is kept for display and for BIMI, which still reads it.
func EffectivePct(rec Record) int {
	if rec.PctSet && rec.Pct >= 0 && rec.Pct <= 100 {
		return rec.Pct
	}
	return defaultPct
}

// EffectiveRI returns ri with the RFC 7489 default when unset or invalid. RFC 9989 removed the tag.
func EffectiveRI(rec Record) int {
	if rec.RISet && rec.RI > 0 {
		return rec.RI
	}
	return defaultRI
}

// EffectiveADKIM returns adkim, or the default "r" when unset or invalid (RFC 9989 §4.8).
func EffectiveADKIM(rec Record) string {
	if rec.ADKIMSet && validAlignment[rec.ADKIM] {
		return rec.ADKIM
	}
	return "r"
}

// EffectiveASPF returns aspf, or the default "r" when unset or invalid (RFC 9989 §4.8).
func EffectiveASPF(rec Record) string {
	if rec.ASPFSet && validAlignment[rec.ASPF] {
		return rec.ASPF
	}
	return "r"
}

// testMode reports t=y. An invalid t is discarded for the default "n" (RFC 9989 §4.8).
func testMode(rec Record) bool {
	return rec.TSet && rec.T == "y"
}
