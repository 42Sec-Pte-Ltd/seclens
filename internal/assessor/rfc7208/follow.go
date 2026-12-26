package rfc7208

import (
	"context"
	"fmt"
	"strings"
	"sync"

	"seclens/internal/report"
)

// checkWithRedirects evaluates domain's SPF record and follows any
// redirect=/include: targets recursively. lookups is a pointer to a
// counter shared across the *entire* recursion tree for one top-level
// Check() call (all callers here run sequentially, no goroutines, so a
// plain *int is safe without a mutex; warm only starts lookups). It is incremented once per
// recursive follow (depth > 0) and checked against maxSPFDNSLookups
// before performing the additional DNS lookup, actively bounding the
// total number of lookups regardless of how many include: mechanisms
// appear per level.
func checkWithRedirects(ctx context.Context, deps Deps, domain string, depth int, lookups *int, warm *prefetcher) report.SPFResult {
	if depth > maxRedirectDepth {
		return report.SPFResult{
			Present: false,
			Status:  "fail",
			Message: "SPF redirect depth exceeded (safety limit 20)",
			Issues:  []string{"too many redirects or redirect loop (safety)"},
		}
	}

	if depth > 0 {
		*lookups++
		if *lookups > maxSPFDNSLookups {
			return report.SPFResult{
				Present: false,
				Status:  "fail",
				Message: fmt.Sprintf("too many DNS lookups (SPF chain exceeds %d limit)", maxSPFDNSLookups),
				Issues:  []string{fmt.Sprintf("too many DNS lookups (SPF chain exceeds %d limit) — PermError per RFC 7208 §4.6.4", maxSPFDNSLookups)},
			}
		}
	}

	raw, err := fetchSPF(ctx, deps, domain, depth == 0)
	if err != nil {
		if strings.Contains(err.Error(), "multiple v=spf1") {
			return report.SPFResult{
				Present: true,
				Status:  "fail",
				Message: "Multiple SPF records published",
				Issues:  []string{"multiple v=spf1 TXT records — PermError per RFC 7208 §4.5 (only one allowed)"},
			}
		}
		// RFC 7208 §4.4: a DNS error is a temperror. It is not "no record".
		return report.SPFResult{
			Present:    false,
			Unmeasured: true,
			Status:     report.CheckStatusUnmeasured,
			Message:    "SPF could not be measured (DNS lookup failed)",
			Issues:     []string{fmt.Sprintf("DNS lookup failed: %v", err)},
		}
	}

	res := AnalyzeRecord(raw, deps.Gate)
	parentIncludes := append([]string{}, res.Includes...)

	if res.HasRedirect && res.AllQualifier == "" {
		followRedirect(ctx, deps, domain, depth, raw, parentIncludes, &res, lookups, warm)
	}

	// Always follow direct includes published on the parent record, even when redirect was followed.
	warm.includes(deps, domain, depth, parentIncludes, *lookups)
	followIncludes(ctx, deps, domain, depth, parentIncludes, &res, lookups, warm)

	appendRedirectChainRecommendation(&res)
	enforceLookupLimit(&res)
	reconcileFinalStatus(&res)
	buildSPFChain(domain, raw, parentIncludes, &res)

	return res
}

func followRedirect(ctx context.Context, deps Deps, domain string, depth int, raw string, parentIncludes []string, res *report.SPFResult, lookups *int, warm *prefetcher) {
	target, ok := expandDomainMacros(res.RedirectTarget, domain)
	if !ok {
		res.Issues = append(res.Issues, "redirect not evaluated: macro requires an SMTP client")
		return
	}
	target = strings.ToLower(strings.TrimSpace(target))
	if target == "" || target == strings.ToLower(strings.TrimSpace(domain)) {
		return
	}
	if !deps.Gate.ValidMechanismDomain(target) {
		return
	}

	targetRes := checkWithRedirects(ctx, deps, target, depth+1, lookups, warm)

	if targetRes.Unmeasured {
		// The effective policy lives at the target. Without it the result is unknown.
		res.Unmeasured = true
		res.Status = report.CheckStatusUnmeasured
		res.Message = "SPF could not be measured (DNS lookup failed)"
		res.Issues = append(res.Issues, fmt.Sprintf("redirect target %s not evaluated: DNS lookup failed (TempError per RFC 7208 §4.4)", target))
		res.RedirectTarget = target
		return
	}
	if targetHasNoRecord(targetRes) {
		res.PermError = true
		res.Status = "fail"
		res.Issues = append(res.Issues, fmt.Sprintf("redirect target %s publishes no SPF record — PermError per RFC 7208 §6.1", target))
		res.RedirectTarget = target
		return
	}
	if targetRes.PermError {
		res.PermError = true
	}

	res.AllQualifier = targetRes.AllQualifier
	res.LookupCount += targetRes.LookupCount

	res.RedirectDepth = 1 + targetRes.RedirectDepth
	res.EffectiveLookupCount = targetRes.LookupCount

	if targetRes.RedirectedSPFRaw != "" {
		res.RedirectedSPFRaw = targetRes.RedirectedSPFRaw
	} else {
		res.RedirectedSPFRaw = targetRes.Raw
	}

	if len(targetRes.Issues) > 0 {
		res.Issues = append(res.Issues, fmt.Sprintf("redirect target %s issues: %s", target, strings.Join(targetRes.Issues, "; ")))
	}

	for k, v := range targetRes.IncludedRaws {
		if res.IncludedRaws == nil {
			res.IncludedRaws = make(map[string]string)
		}
		res.IncludedRaws[k] = v
	}

	res.Includes = targetRes.Includes

	if targetRes.Status == "fail" {
		res.Status = "fail"
	} else if targetRes.AllQualifier == "~" || targetRes.AllQualifier == "?" || targetRes.AllQualifier == "+" || targetRes.AllQualifier == "" {
		res.Status = "warn"
	}

	res.RedirectTarget = target
}

func followIncludes(ctx context.Context, deps Deps, domain string, depth int, parentIncludes []string, res *report.SPFResult, lookups *int, warm *prefetcher) {
	for _, inc := range parentIncludes {
		if *lookups > maxSPFDNSLookups {
			break
		}
		expanded, ok := expandDomainMacros(inc, domain)
		if !ok {
			res.Issues = append(res.Issues, "include not evaluated: macro requires an SMTP client")
			continue
		}
		inc = strings.ToLower(strings.TrimSpace(expanded))
		if !deps.Gate.ValidMechanismDomain(inc) {
			continue
		}
		incRes := checkWithRedirects(ctx, deps, inc, depth+1, lookups, warm)
		res.LookupCount += incRes.LookupCount

		if incRes.Unmeasured {
			// RFC 7208 §5.2: a temperror on the target is a temperror, not a permerror.
			res.Issues = append(res.Issues, fmt.Sprintf("include target %s not evaluated: DNS lookup failed (TempError per RFC 7208 §5.2)", inc))
			if res.Status == "pass" || res.Status == "info" {
				// Part of the tree is unknown, so the record cannot stand as a clean pass.
				res.Status = "warn"
				res.Message = "SPF present; an include could not be evaluated (DNS lookup failed)"
			}
			continue
		}
		if targetHasNoRecord(incRes) {
			res.PermError = true
			res.Status = "fail"
			res.Issues = append(res.Issues, fmt.Sprintf("include target %s publishes no SPF record — PermError per RFC 7208 §5.2", inc))
			continue
		}
		if incRes.PermError {
			res.PermError = true
			res.Status = "fail"
		}

		if incRes.Status == "fail" {
			if isRealPermError(incRes.Issues) {
				res.Status = "fail"
			}
		}

		filtered := filterSubPolicyIssues(incRes)
		if len(filtered) > 0 {
			res.Issues = append(res.Issues, fmt.Sprintf("include %s issues: %s", inc, strings.Join(filtered, "; ")))
		}

		if incRes.Raw != "" {
			if res.IncludedRaws == nil {
				res.IncludedRaws = make(map[string]string)
			}
			res.IncludedRaws[inc] = incRes.Raw
		}
		for k, v := range incRes.IncludedRaws {
			if res.IncludedRaws == nil {
				res.IncludedRaws = make(map[string]string)
			}
			res.IncludedRaws[k] = v
		}
	}
}

// prefetcher looks include targets up in parallel before the sequential
// evaluation reaches them. The answers land in the resolver's memo; the
// evaluation itself is unchanged. It asks at most maxSPFDNSLookups names per
// Check, counted across the whole record tree.
type prefetcher struct {
	// ctx ends the lookups that are still running when the evaluation is done.
	ctx   context.Context
	asked int
	wg    sync.WaitGroup
}

func (p *prefetcher) includes(deps Deps, domain string, depth int, includes []string, lookups int) {
	// Below maxRedirectDepth the targets are not read any more.
	if depth >= maxRedirectDepth || len(includes) < 2 {
		return
	}
	budget := min(maxSPFDNSLookups-lookups, maxSPFDNSLookups-p.asked)
	seen := make(map[string]bool)
	for _, inc := range includes {
		if len(seen) >= budget {
			break
		}
		expanded, ok := expandDomainMacros(inc, domain)
		if !ok {
			continue
		}
		target := strings.ToLower(strings.TrimSpace(expanded))
		if seen[target] || !deps.Gate.ValidMechanismDomain(target) {
			continue
		}
		seen[target] = true
		p.asked++
		p.wg.Add(1)
		go func() {
			defer p.wg.Done()
			_, _ = deps.DNS.LookupTXT(p.ctx, target)
		}()
	}
}

// targetHasNoRecord reports an include/redirect target that answered and publishes
// no SPF record. A failed lookup is Unmeasured. A fail status is a different defect
// (multiple records, depth or lookup cap).
func targetHasNoRecord(r report.SPFResult) bool {
	return !r.Present && !r.Unmeasured && r.Status != "fail"
}

func isRealPermError(issues []string) bool {
	for _, iss := range issues {
		l := strings.ToLower(iss)
		if strings.Contains(l, "multiple v=spf1") ||
			strings.Contains(l, "invalid mechanism") ||
			strings.Contains(l, "too many dns lookups") {
			return true
		}
	}
	return false
}

func filterSubPolicyIssues(incRes report.SPFResult) []string {
	filtered := make([]string, 0, len(incRes.Issues))
	for _, iss := range incRes.Issues {
		l := strings.ToLower(iss)
		if strings.Contains(l, "~all (softfail) is common but weaker than -all for anti-spoofing") {
			continue
		}
		if strings.Contains(l, "no 'all' mechanism — policy is not terminated") ||
			strings.Contains(l, "+all or missing all allows almost anyone to spoof (very bad)") {
			if incRes.AllQualifier != "" {
				continue
			}
		}
		filtered = append(filtered, iss)
	}
	return filtered
}

func buildSPFChain(domain, raw string, parentIncludes []string, res *report.SPFResult) {
	chain := []report.SPFChainEntry{
		{
			Level:  0,
			Domain: domain,
			Raw:    raw,
			Type:   "published",
		},
	}
	effLevel := 0
	if res.HasRedirect && res.RedirectedSPFRaw != "" && res.RedirectTarget != "" {
		chain = append(chain, report.SPFChainEntry{
			Level:       1,
			Domain:      res.RedirectTarget,
			Raw:         res.RedirectedSPFRaw,
			Type:        "redirect-target",
			IsEffective: true,
			Note:        "effective policy – only this terminating *all counts per RFC 7208",
		})
		effLevel = 1
	} else if res.AllQualifier != "" {
		chain[0].IsEffective = true
		chain[0].Note = "effective policy – *all here counts per RFC 7208"
	}

	displayIncludes := res.Includes
	if len(displayIncludes) == 0 {
		displayIncludes = parentIncludes
	}
	for _, inc := range displayIncludes {
		if r, ok := res.IncludedRaws[inc]; ok {
			chain = append(chain, report.SPFChainEntry{
				Level:  effLevel + 1,
				Domain: inc,
				Raw:    r,
				Type:   "include",
				Note:   "followed from effective policy level",
			})
		}
	}

	for k, v := range res.IncludedRaws {
		isDirect := false
		for _, inc := range displayIncludes {
			if inc == k {
				isDirect = true
				break
			}
		}
		if !isDirect {
			chain = append(chain, report.SPFChainEntry{
				Level:  effLevel + 2,
				Domain: k,
				Raw:    v,
				Type:   "include",
				Note:   "nested/deeper include followed from a direct include",
			})
		}
	}
	res.SPFChain = chain
}
