package assessor

import (
	"testing"

	"seclens/internal/assessor/rfc7489"
)

// DMARC points follow what receivers do with the record under RFC 9989.
// Each row goes from the raw TXT through the analysis to the score.
func TestDMARCScoreFollowsRFC9989(t *testing.T) {
	cases := []struct {
		name   string
		raw    string
		earned int
	}{
		// A removed or discarded tag does not take the policy away (§4.8, Appendix C.5.2).
		{"reject with ri=0", "v=DMARC1; p=reject; ri=0; rua=mailto:d@example.com", 25},
		{"reject with pct=150", "v=DMARC1; p=reject; pct=150; rua=mailto:d@example.com", 25},
		{"reject with adkim=x", "v=DMARC1; p=reject; adkim=x; rua=mailto:d@example.com", 25},
		{"reject with fo=2", "v=DMARC1; p=reject; fo=2; rua=mailto:d@example.com", 25},
		{"reject with unknown tag", "v=DMARC1; p=reject; foo=bar; rua=mailto:d@example.com", 25},
		{"quarantine with ri=abc", "v=DMARC1; p=quarantine; ri=abc; rua=mailto:d@example.com", 15},
		// The version rule (§4.7): receivers ignore the record.
		{"lower-case version", "v=dmarc1; p=reject; rua=mailto:d@example.com", 0},
		{"version not first", "p=reject; v=DMARC1; rua=mailto:d@example.com", 0},
		// No usable policy (§4.10.1): p=none with a valid rua, nothing without.
		{"no p with rua", "v=DMARC1; rua=mailto:d@example.com", 0},
		{"no p without rua", "v=DMARC1", 0},
		{"invalid sp with rua", "v=DMARC1; p=reject; sp=bogus; rua=mailto:d@example.com", 0},
		{"invalid np without rua", "v=DMARC1; p=reject; np=bogus", 0},
		// Test mode steps the applied policy down once (§4.7).
		{"reject in test mode", "v=DMARC1; p=reject; t=y; rua=mailto:d@example.com", 15},
		{"quarantine in test mode", "v=DMARC1; p=quarantine; t=y; rua=mailto:d@example.com", 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res := rfc7489.AnalyzeRaw(tc.raw, false)
			earned, max := scoreDMARC(&res)
			if earned != tc.earned || max != MaxPointsDMARC {
				t.Fatalf("%q: %d/%d, want %d/%d (policy=%q SyntaxOK=%v)", tc.raw, earned, max, tc.earned, MaxPointsDMARC, res.Policy, res.SyntaxOK)
			}
		})
	}
}
