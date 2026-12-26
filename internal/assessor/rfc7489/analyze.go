package rfc7489

import (
	"strings"

	"seclens/internal/report"
)

// AnalyzeRaw parses, validates, and analyzes a raw DMARC TXT value (no DNS lookup).
func AnalyzeRaw(raw string, nullMXProfile bool) report.DMARCResult {
	return analyzeRecord(raw, ParseRecord(raw), "", false, nullMXProfile)
}

// publishedPolicy is the policy tag that applies to this name before t=y:
// p on a record at the name, sp (else p) on an inherited record.
func publishedPolicy(rec Record, inherited bool) (tag, policy string) {
	if inherited && rec.SubPolicySet {
		return "sp", rec.SubPolicy
	}
	if rec.PolicySet {
		return "p", rec.Policy
	}
	return "p", ""
}

func analyzeRecord(raw string, rec Record, policyDomain string, inherited, nullMXProfile bool) report.DMARCResult {
	v := Validate(rec)
	uriIssues := ValidateURIs(rec)

	res := report.DMARCResult{
		Present:      true,
		Raw:          raw,
		PolicyDomain: policyDomain,
		Pct:          EffectivePct(rec),
		Status:       "info",
		SyntaxOK:     v.Usable(),
	}

	if rec.VersionSet {
		res.Version = strings.ToLower(rec.Version)
	}
	if len(rec.RUA) > 0 {
		res.RUA = append([]string(nil), rec.RUA...)
	}
	if len(rec.RUF) > 0 {
		res.RUF = append([]string(nil), rec.RUF...)
	}
	res.ADKIM = EffectiveADKIM(rec)
	res.ASPF = EffectiveASPF(rec)
	if rec.FOSet && validFO(rec.FO) {
		res.FO = rec.FO
	}
	if rec.RISet && rec.RI > 0 {
		res.RI = rec.RI
	}

	res.Issues = append(res.Issues, v.Issues...)
	res.Issues = append(res.Issues, uriIssues...)

	if !v.VersionOK {
		res.Status = "fail"
		res.Message = "DMARC record is ignored by receivers (v= must be the first tag and exactly DMARC1)"
		return res
	}
	if !v.Usable() {
		res.Status = "fail"
		res.Message = "DMARC record has no usable policy (RFC 9989 §4.10.1)"
		return res
	}

	// The policy receivers apply. Without a usable policy and with a valid rua it is none (§4.10.1).
	tag, published := "p", "none"
	if v.PolicyUsable {
		tag, published = publishedPolicy(rec, inherited)
		res.Policy = appliedPolicy(rec, inherited)
		if rec.SubPolicySet {
			res.SubPolicy = rec.SubPolicy
		}
	} else {
		res.Policy = "none"
	}
	steppedDown := v.PolicyUsable && testMode(rec) && published != res.Policy

	// Findings from here on are posture. Any of them keeps the record from a pass.
	posture := 0
	add := func(issue string) {
		res.Issues = append(res.Issues, issue)
		posture++
	}
	if inherited && policyDomain != "" {
		add("DMARC policy inherited from " + policyDomain)
	}

	// Scoring uses Policy and SyntaxOK.
	switch res.Policy {
	case "reject":
		// best for the domain (25 pts)
	case "quarantine":
		switch {
		case steppedDown:
			add("t=y (test mode): receivers apply one level below the published policy, so " + tag + "=" + published + " is applied as quarantine (RFC 9989 §4.7)")
		case nullMXProfile:
			add("p=quarantine scores 0 on the no-mail profile (p=reject required)")
		default:
			add("p=quarantine is better than none but weaker than reject for most senders")
		}
	case "none":
		if steppedDown {
			add("t=y (test mode): receivers apply one level below the published policy, so " + tag + "=" + published + " is applied as none (RFC 9989 §4.7)")
		} else {
			add("p=none (monitoring only) — provides almost no blocking of spoofed mail (0 pts)")
		}
		res.Status = "warn"
	default:
		add("unknown p= value")
		res.Status = "fail"
	}

	if res.SubPolicy == "none" {
		add("sp=none (subdomains have no DMARC protection) — weakens subdomain coverage even if p= is strong")
	} else if res.SubPolicy == "quarantine" {
		if res.Policy != "quarantine" {
			add("sp=quarantine protects subdomains (while p=none only on the apex) — partial for subs")
		}
	} else if res.SubPolicy == "reject" {
		if res.Policy != "reject" {
			add("sp=reject protects subdomains (p=none or weaker only on the apex itself)")
		}
	}

	if !nullMXProfile {
		domainPolActive := res.Policy != "none" && res.Policy != ""
		if domainPolActive && len(res.RUA) == 0 {
			add("no rua= reporting address — you will not see aggregate reports of spoofing attempts")
		}
	}

	switch {
	case posture == 0 && len(v.Issues) == 0:
		res.Status = "pass"
		res.Message = "DMARC present with strong policy"
	case posture == 0:
		// The policy is as strong as it gets. The record still carries tags receivers discard.
		res.Status = "warn"
		res.Message = "DMARC policy applies, but the record has tags that receivers ignore"
	case res.Status == "info":
		res.Status = "warn"
		res.Message = "DMARC present but not fully enforcing"
	}
	if res.Message == "" {
		res.Message = "DMARC record analyzed"
	}

	// Notes do not change the status. The no-mail profile leaves them out: no mail is sent, so pct has nothing to sample.
	if !nullMXProfile {
		res.Issues = append(res.Issues, v.Notes...)
	}

	return res
}
