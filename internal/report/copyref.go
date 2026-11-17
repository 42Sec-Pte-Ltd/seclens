package report

import (
	"regexp"
	"strconv"
)

// CopyRef is a stable sentence id. Message and Issues stay the English text.
type CopyRef struct {
	Code   string         `json:"code,omitempty"`
	Params map[string]any `json:"params,omitempty"`
}

type findingPattern struct {
	re     *regexp.Regexp
	code   string
	params func([]string) map[string]any
}

var findingPatterns = []findingPattern{
	{regexp.MustCompile(`^(\d+) DKIM selector\(s\) found with v=DKIM1$`), "dkim.message.selectors", func(m []string) map[string]any {
		return map[string]any{"count": atoi(m[1])}
	}},
	{regexp.MustCompile(`^(\d+) DKIM selector\(s\) found but no production keys \(revoked or test-only\)$`), "dkim.message.no-production", func(m []string) map[string]any {
		return map[string]any{"count": atoi(m[1])}
	}},
	{regexp.MustCompile(`^Option (\d+) — No email planned`), "nullmx.issue.option-1-no-email-planned", func(m []string) map[string]any {
		return map[string]any{"nullOption": atoi(m[1])}
	}},
	{regexp.MustCompile(`^Option (\d+) — Email planned`), "nullmx.issue.option-2-email-planned-publish", func(m []string) map[string]any {
		return map[string]any{"mailOption": atoi(m[1])}
	}},
	{regexp.MustCompile(`^too many DNS lookups \((\d+) > (\d+)\) — PermError per RFC 7208 §4\.6\.4$`), "spf.issue.lookups", func(m []string) map[string]any {
		return map[string]any{"count": atoi(m[1]), "limit": atoi(m[2]), "section": "4.6.4"}
	}},
	{regexp.MustCompile(`^pct=(\d+) — only (\d+)% of mail is subject to the policy \(common during rollout\)$`), "dmarc.issue.pct", func(m []string) map[string]any {
		pct := atoi(m[1])
		return map[string]any{"pct": pct, "covered": float64(pct) / 100}
	}},
	{regexp.MustCompile(`^DMARC policy inherited from (\S+)$`), "dmarc.issue.inherited", func(m []string) map[string]any {
		return map[string]any{"domain": m[1]}
	}},
	{regexp.MustCompile(`^selector "([^"]*)" RSA key is (\d+) bits, below the 1024-bit floor$`), "dkim.issue.rsa-floor", func(m []string) map[string]any {
		return map[string]any{"selector": m[1], "bits": atoi(m[2])}
	}},
	{regexp.MustCompile(`^selector "([^"]*)" RSA key is (\d+) bits; 2048 is recommended$`), "dkim.issue.rsa-recommend", func(m []string) map[string]any {
		return map[string]any{"selector": m[1], "bits": atoi(m[2])}
	}},
	{regexp.MustCompile(`^selector "([^"]*)" RSA public key could not be decoded$`), "dkim.issue.rsa-decode", func(m []string) map[string]any {
		return map[string]any{"selector": m[1]}
	}},
	{regexp.MustCompile(`^TLS-RPT advertised \(v=TLSRPTv1, rua=(.+)\)$`), "tlsrpt.message.advertised", func(m []string) map[string]any {
		return map[string]any{"rua": m[1]}
	}},
	{regexp.MustCompile(`^include (\S+) issues: (.+)$`), "spf.issue.include", func(m []string) map[string]any {
		return map[string]any{"name": m[1], "detail": m[2]}
	}},
	{regexp.MustCompile(`^p=none \(monitoring only\) — provides almost no blocking of spoofed mail \((\d+) pts\)$`), "dmarc.issue.p-none-pts", func(m []string) map[string]any {
		return map[string]any{"points": atoi(m[1])}
	}},
	{regexp.MustCompile(`^p=quarantine is better than none \((\d+) pts partial\) but weaker than reject for most senders$`), "dmarc.issue.p-quarantine-pts", func(m []string) map[string]any {
		return map[string]any{"points": atoi(m[1])}
	}},
	{regexp.MustCompile(`^MTA-STS not advertised in DNS \(very low adoption ~(\d+)% in large scans\)$`), "mtasts.issue.not-advertised", func(m []string) map[string]any {
		return map[string]any{"share": float64(atoi(m[1])) / 100}
	}},
	{regexp.MustCompile(`^logo: body exceeds (\d+) bytes$`), "bimi.finding.logo-bytes", func(m []string) map[string]any {
		return map[string]any{"bytes": atoi(m[1])}
	}},
	{regexp.MustCompile(`^BIMI record at (.+)$`), "bimi.message.at", func(m []string) map[string]any {
		return map[string]any{"name": m[1]}
	}},
	{regexp.MustCompile(`^DNS advertises MTA-STS but policy file could not be fetched: (.+)$`), "mtasts.issue.fetch", func(m []string) map[string]any {
		return map[string]any{"reason": m[1]}
	}},
}

func atoi(s string) int {
	n, _ := strconv.Atoi(s)
	return n
}

func classifyFinding(text string) (CopyRef, bool) {
	if text == "" {
		return CopyRef{}, false
	}
	for _, p := range findingPatterns {
		m := p.re.FindStringSubmatch(text)
		if m == nil {
			continue
		}
		return CopyRef{Code: p.code, Params: p.params(m)}, true
	}
	if code, ok := exactFindings[text]; ok {
		return CopyRef{Code: code}, true
	}
	return CopyRef{}, false
}

func classifyMessage(text string) *CopyRef {
	ref, ok := classifyFinding(text)
	if !ok {
		return nil
	}
	return &ref
}

func classifyList(items []string) []CopyRef {
	if len(items) == 0 {
		return nil
	}
	out := make([]CopyRef, len(items))
	for i, item := range items {
		if ref, ok := classifyFinding(item); ok {
			out[i] = ref
		}
	}
	return out
}

// AttachCopyRefs fills message and issue codes from the English text already stored.
// It does not change Message, Issues, Findings, Band, or NullMX.Posture.
func AttachCopyRefs(r *Report) {
	if r == nil {
		return
	}
	r.MessageRef = classifyMessage(r.Message)
	r.ErrorRefs = classifyList(r.Errors)
	if r.SPF != nil {
		r.SPF.MessageRef = classifyMessage(r.SPF.Message)
		r.SPF.IssueRefs = classifyList(r.SPF.Issues)
	}
	if r.DMARC != nil {
		r.DMARC.MessageRef = classifyMessage(r.DMARC.Message)
		r.DMARC.IssueRefs = classifyList(r.DMARC.Issues)
	}
	if r.DKIM != nil {
		r.DKIM.MessageRef = classifyMessage(r.DKIM.Message)
		r.DKIM.IssueRefs = classifyList(r.DKIM.Issues)
	}
	if r.MTASTS != nil {
		r.MTASTS.MessageRef = classifyMessage(r.MTASTS.Message)
		r.MTASTS.IssueRefs = classifyList(r.MTASTS.Issues)
	}
	if r.TLSRPT != nil {
		r.TLSRPT.MessageRef = classifyMessage(r.TLSRPT.Message)
		r.TLSRPT.IssueRefs = classifyList(r.TLSRPT.Issues)
	}
	if r.DANE != nil {
		r.DANE.MessageRef = classifyMessage(r.DANE.Message)
		r.DANE.IssueRefs = classifyList(r.DANE.Issues)
	}
	if r.DNSSEC != nil {
		r.DNSSEC.MessageRef = classifyMessage(r.DNSSEC.Message)
		r.DNSSEC.IssueRefs = classifyList(r.DNSSEC.Issues)
	}
	if r.NullMX != nil {
		r.NullMX.MessageRef = classifyMessage(r.NullMX.Message)
		r.NullMX.IssueRefs = classifyList(r.NullMX.Issues)
	}
	if r.BIMI != nil {
		r.BIMI.MessageRef = classifyMessage(r.BIMI.Message)
		r.BIMI.FindingRefs = classifyList(r.BIMI.Findings)
	}
}
