package rfc7489

import (
	"regexp"
	"strings"
)

// A DMARC Policy Record starts with the v tag of the current version:
// dmarc-version = "v" equals %s"DMARC1", then a separator or the end (RFC 9989 §4.8).
// The value is case-sensitive. The tag name is an ABNF string and is not.
var versionStart = regexp.MustCompile(`^[vV][ \t]*=[ \t]*DMARC1[ \t]*(;|$)`)

// A TXT that was meant as a DMARC record and misses the version rule.
var versionNearMiss = regexp.MustCompile(`(?i)^v[ \t]*=[ \t]*dmarc1\b`)

// multipleRecordsIssue is the finding for more than one DMARC record at a name.
const multipleRecordsIssue = "multiple _dmarc TXT records starting with v=DMARC1 — receivers discard all of them (RFC 9989 §4.10)"

// SelectRecord applies RFC 9989 §4.10 step 2 to the TXT records of one name:
// records that do not start with the v tag of the current version are discarded,
// and when more than one record remains, all are discarded.
// ignored lists TXT values that look like a DMARC record and fail the version rule,
// for example "v=dmarc1; p=reject". Receivers do not see them as DMARC records.
func SelectRecord(txts []string) (selected string, present bool, issue string, ignored []string) {
	var valid []string
	for _, t := range txts {
		trimmed := strings.TrimSpace(t)
		switch {
		case versionStart.MatchString(trimmed):
			valid = append(valid, trimmed)
		case versionNearMiss.MatchString(trimmed):
			ignored = append(ignored, trimmed)
		}
	}
	switch len(valid) {
	case 0:
		return "", false, "", ignored
	case 1:
		return valid[0], true, "", ignored
	default:
		return "", false, multipleRecordsIssue, ignored
	}
}

// selectDMARCTXT is SelectRecord without the ignored near misses.
func selectDMARCTXT(txts []string) (selected string, present bool, issue string) {
	selected, present, issue, _ = SelectRecord(txts)
	return selected, present, issue
}

// IgnoredRecordIssue is the finding for a TXT at _dmarc.<name> that fails the version rule.
func IgnoredRecordIssue(name string) string {
	return "TXT at " + DMARCHost(name) + ` is ignored: a DMARC record must start with exactly "v=DMARC1" followed by ";" (case-sensitive, RFC 9989 §4.7)`
}
