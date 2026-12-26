package rfc7489

import (
	"strings"
	"testing"

	"seclens/internal/assessor/testutil"
)

const validBase = "v=DMARC1; p=reject; rua=mailto:dmarc@example.com"
const uriTestBase = "v=DMARC1; p=reject"

// RFC 9989 §4.8: a syntax error outside v, p, sp, and np is discarded for the
// default, so the record stays usable and the defect is reported.
// pct, ri, and rf are removed tags (Appendix C.5.2) and only leave a note.
func TestValidateTags_Matrix(t *testing.T) {
	tests := []struct {
		name          string
		raw           string
		wantOK        bool
		issueContains string
		noteContains  string
	}{
		// adkim
		{name: "adkim=r valid", raw: validBase + "; adkim=r", wantOK: true},
		{name: "adkim=s valid", raw: validBase + "; adkim=s", wantOK: true},
		{name: "adkim invalid is discarded", raw: validBase + "; adkim=strict", wantOK: true, issueContains: "adkim=strict is not valid"},

		// aspf
		{name: "aspf=r valid", raw: validBase + "; aspf=r", wantOK: true},
		{name: "aspf=s valid", raw: validBase + "; aspf=s", wantOK: true},
		{name: "aspf invalid is discarded", raw: validBase + "; aspf=relaxed", wantOK: true, issueContains: "aspf=relaxed is not valid"},

		// fo (dmarc-fo: 0 and 1 are mutually exclusive, d and s at most once)
		{name: "fo=0 valid", raw: validBase + "; fo=0", wantOK: true},
		{name: "fo=1 valid", raw: validBase + "; fo=1", wantOK: true},
		{name: "fo=d valid", raw: validBase + "; fo=d", wantOK: true},
		{name: "fo=s valid", raw: validBase + "; fo=s", wantOK: true},
		{name: "fo colon list valid", raw: validBase + "; fo=1:d:s", wantOK: true},
		{name: "fo with 0 and 1 is discarded", raw: validBase + "; fo=0:1:d:s", wantOK: true, issueContains: "fo=0:1:d:s is not valid"},
		{name: "fo repeated option is discarded", raw: validBase + "; fo=d:d", wantOK: true, issueContains: "fo=d:d is not valid"},
		{name: "fo invalid option is discarded", raw: validBase + "; fo=2", wantOK: true, issueContains: "fo=2 is not valid"},
		{name: "fo empty segment is discarded", raw: validBase + "; fo=0:", wantOK: true, issueContains: "fo=0: is not valid"},

		// ri (removed tag)
		{name: "ri=3600", raw: validBase + "; ri=3600", wantOK: true},
		{name: "ri=1", raw: validBase + "; ri=1", wantOK: true},
		{name: "ri=0 is ignored", raw: validBase + "; ri=0", wantOK: true, noteContains: "ri=0 is ignored"},
		{name: "ri negative is ignored", raw: validBase + "; ri=-1", wantOK: true, noteContains: "ri=-1 is ignored"},
		{name: "ri not a number is ignored", raw: validBase + "; ri=daily", wantOK: true, noteContains: "ri=daily is ignored"},

		// pct (removed tag)
		{name: "pct=0", raw: validBase + "; pct=0", wantOK: true, noteContains: "pct=0 — RFC 9989 removed the pct tag"},
		{name: "pct=50", raw: validBase + "; pct=50", wantOK: true, noteContains: "apply it to 50%"},
		{name: "pct=100", raw: validBase + "; pct=100", wantOK: true},
		{name: "pct=-1 is ignored", raw: validBase + "; pct=-1", wantOK: true, noteContains: "pct=-1 is ignored"},
		{name: "pct=101 is ignored", raw: validBase + "; pct=101", wantOK: true, noteContains: "pct=101 is ignored"},
		{name: "pct not a number is ignored", raw: validBase + "; pct=half", wantOK: true, noteContains: "pct=half is ignored"},
		{name: "rf kept", raw: validBase + "; rf=afrf", wantOK: true},
		{name: "unknown tag is ignored", raw: validBase + "; foo=bar", wantOK: true},

		// p, sp, np (RFC 9989 §4.10.1). validBase carries a valid rua, so p=none applies.
		{name: "np=reject valid", raw: validBase + "; np=reject", wantOK: true},
		{name: "np invalid leaves p=none", raw: validBase + "; np=discard", wantOK: true, issueContains: "unknown np= value: discard — receivers act as if p=none"},
		{name: "sp invalid leaves p=none", raw: validBase + "; sp=bogus", wantOK: true, issueContains: "unknown sp= value: bogus — receivers act as if p=none"},
		{name: "sp invalid without rua is unusable", raw: uriTestBase + "; sp=bogus", wantOK: false, issueContains: "no DMARC processing"},
		{name: "p invalid without rua is unusable", raw: "v=DMARC1; p=block", wantOK: false, issueContains: "unknown p= value: block"},

		// psd, t
		{name: "psd=u valid", raw: validBase + "; psd=u", wantOK: true},
		{name: "psd=y valid", raw: validBase + "; psd=y", wantOK: true},
		{name: "psd invalid is discarded", raw: validBase + "; psd=yes", wantOK: true, issueContains: "psd=yes is not valid"},
		{name: "t=y valid", raw: validBase + "; t=y", wantOK: true},
		{name: "t invalid is discarded", raw: validBase + "; t=maybe", wantOK: true, issueContains: "t=maybe is not valid"},

		// v (RFC 9989 §4.7)
		{name: "version lower case is ignored", raw: "v=dmarc1; p=reject; rua=mailto:dmarc@example.com", wantOK: false, issueContains: "exactly \"DMARC1\""},
		{name: "version not first is ignored", raw: "p=reject; v=DMARC1; rua=mailto:dmarc@example.com", wantOK: false, issueContains: "first tag"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			v := Validate(ParseRecord(tt.raw))
			if v.Usable() != tt.wantOK {
				t.Fatalf("%s: usable=%v want %v issues=%v", tt.name, v.Usable(), tt.wantOK, v.Issues)
			}
			if tt.issueContains != "" {
				testutil.AssertIssuesContain(t, v.Issues, tt.issueContains)
			} else if tt.wantOK && len(v.Issues) != 0 {
				t.Fatalf("%s: unexpected issues %v", tt.name, v.Issues)
			}
			if tt.noteContains != "" {
				testutil.AssertIssuesContain(t, v.Notes, tt.noteContains)
			} else if len(v.Notes) != 0 {
				t.Fatalf("%s: unexpected notes %v", tt.name, v.Notes)
			}
		})
	}
}

func TestValidateURIs_Matrix(t *testing.T) {
	tests := []struct {
		name          string
		tag           string
		uri           string
		wantIssues    int
		issueContains string
	}{
		// rua
		{name: "rua mailto valid", tag: "rua", uri: "mailto:dmarc@example.com", wantIssues: 0},
		{name: "rua https invalid", tag: "rua", uri: "https://reports.example.com/dmarc", wantIssues: 1, issueContains: "rua="},
		{name: "rua bare email invalid", tag: "rua", uri: "dmarc@example.com", wantIssues: 1, issueContains: "rua="},

		// ruf
		{name: "ruf mailto valid", tag: "ruf", uri: "mailto:forensic@example.com", wantIssues: 0},
		{name: "ruf https invalid", tag: "ruf", uri: "https://reports.example.com/forensic", wantIssues: 1, issueContains: "ruf="},
		{name: "ruf bare email invalid", tag: "ruf", uri: "forensic@example.com", wantIssues: 1, issueContains: "ruf="},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			raw := uriTestBase + "; " + tt.tag + "=" + tt.uri
			rec := ParseRecord(raw)
			issues := ValidateURIs(rec)
			if len(issues) != tt.wantIssues {
				t.Fatalf("%s: issues=%v want count %d", tt.name, issues, tt.wantIssues)
			}
			if tt.issueContains != "" {
				testutil.AssertIssuesContain(t, issues, tt.issueContains)
			}
			if tt.wantIssues == 0 && len(issues) > 0 {
				t.Fatalf("%s: unexpected issues %v", tt.name, issues)
			}
		})
	}
}

func TestValidateURIs_Matrix_MultipleURIs(t *testing.T) {
	rec := ParseRecord(uriTestBase + "; rua=mailto:a@b.com,https://bad.example.com")
	issues := ValidateURIs(rec)
	if len(issues) != 1 {
		t.Fatalf("issues=%v want one invalid rua URI", issues)
	}
	if !strings.Contains(issues[0], "rua=") {
		t.Fatalf("issue=%q want rua= prefix", issues[0])
	}
}
