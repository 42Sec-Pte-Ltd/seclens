package rfc7489

import (
	"context"
	"fmt"
	"strings"

	"seclens/internal/report"
)

// Request is the input for an RFC 7489 DMARC assessment.
type Request struct {
	Domain        string
	NullMXProfile bool
}

// Check evaluates DMARC per RFC 9989 (_dmarc TXT lookup, tree walk, parse, analyze).
func Check(ctx context.Context, req Request, deps Deps) report.DMARCResult {
	domain := strings.ToLower(strings.TrimSpace(req.Domain))
	if !deps.Gate.ValidShape(domain) || !deps.Gate.Allowed(domain) {
		return report.DMARCResult{Status: "info", Message: "skipped (input gated)"}
	}

	found := discoverPolicy(ctx, domain, deps.DNS)
	if found.lookupErr != nil {
		// A DNS error is not "no record" (RFC 9989 §4.10.1).
		return report.DMARCResult{
			Present:    false,
			Unmeasured: true,
			Pct:        100,
			Status:     report.CheckStatusUnmeasured,
			Message:    "DMARC could not be measured (DNS lookup failed)",
			Issues:     []string{fmt.Sprintf("DNS lookup failed: %v", found.lookupErr)},
		}
	}
	if found.policy == nil {
		if found.authorMulti {
			return report.DMARCResult{
				Present:  false,
				Status:   "fail",
				Message:  "Invalid DMARC DNS publication",
				Issues:   []string{found.authorIssue},
				SyntaxOK: false,
			}
		}
		res := report.DMARCResult{
			Present:  false,
			Pct:      100,
			Status:   "info",
			SyntaxOK: false,
			Message:  "No DMARC record published",
		}
		// A TXT that was meant as a DMARC record is published and receivers skip it.
		// Saying only "no record" would hide the one thing the owner has to fix.
		if len(found.ignoredAt) > 0 && found.ignoredAt[0] == domain {
			res.Message = "DMARC TXT published but ignored by receivers (v= must be exactly DMARC1)"
		}
		res.Issues = append(res.Issues, ignoredIssues(found.ignoredAt)...)
		res.Issues = append(res.Issues, "no DMARC — spoofing protection is incomplete even with SPF")
		return res
	}

	res := analyzeRecord(found.policy.Raw, found.policy.Record, found.policy.Domain, found.policy.FromAncestor, req.NullMXProfile)
	res.Issues = append(res.Issues, ignoredIssues(found.ignoredAt)...)
	return res
}

func ignoredIssues(names []string) []string {
	out := make([]string, 0, len(names))
	for _, name := range names {
		out = append(out, IgnoredRecordIssue(name))
	}
	return out
}
