package rfc6376

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"

	"seclens/internal/assessor/dnsask"
	"seclens/internal/report"
)

// Request is the input for an RFC 6376 DKIM key discovery check.
type Request struct {
	Domain  string
	MXHosts []string
}

// maxConcurrentSelectorLookups caps simultaneous DoH selector lookups per domain check,
// independent of how many selectors are probed in total (amplification guard).
const maxConcurrentSelectorLookups = 40

// Check discovers DKIM selectors and parses key records per RFC 6376.
func Check(ctx context.Context, req Request, deps Deps) report.DKIMResult {
	domain := strings.ToLower(strings.TrimSpace(req.Domain))
	if !deps.Gate.ValidShape(domain) || !deps.Gate.Allowed(domain) {
		return report.DKIMResult{
			Status:           "info",
			Message:          "skipped (input gated)",
			DomainKeySubtree: SubtreeUnknown,
		}
	}

	res := report.DKIMResult{
		RawRecords:       make(map[string]string),
		Status:           "info",
		DomainKeySubtree: SubtreeUnknown,
	}

	first, second := dkimSelectorStages(domain, req.MXHosts)
	asked := first
	probes, wildcardDetected, canaryRcode, canaryHasDKIM := probeSelectors(ctx, deps, domain, first, true)
	res.WildcardDetected = wildcardDetected

	// The rare selectors cannot change the score once one key scores.
	if !wildcardDetected && !anyKeyScores(asked, probes) {
		more, _, _, _ := probeSelectors(ctx, deps, domain, second, false)
		asked, probes = append(asked, second...), append(probes, more...)
	}
	res.SelectorsProbed = len(asked)

	lookupsFailed := 0
	found := false
	for _, p := range probes {
		if p.failed {
			lookupsFailed++
		}
		found = found || p.record != ""
	}
	// No key: a selector of this mail setup may be known to one provider only. This
	// runs last: it rarely finds one, so a hit of the rare selectors saves it.
	if !found && !wildcardDetected {
		secondOpinionOnPriority(ctx, deps, domain, first[:prioritySelectors(domain, req.MXHosts)], probes)
	}
	for i, p := range probes {
		if p.record != "" {
			key := keyRecord(asked[i], p.record)
			res.SelectorsFound = append(res.SelectorsFound, key.Selector)
			res.RawRecords[key.Selector] = p.record
			res.Keys = append(res.Keys, key)
		}
	}

	// The bare name says something only when no selector was found.
	if len(res.SelectorsFound) == 0 && !wildcardDetected {
		bareName := "_domainkey." + strings.TrimSuffix(domain, ".")
		bareTXT, bareRcode, bareErr := deps.DNS.LookupTXTMeta(ctx, bareName)
		if bareErr != nil {
			bareRcode = -1
			bareTXT = nil
		}
		res.DomainKeySubtree = ClassifyDomainKeySubtree(SubtreeInput{
			WildcardDetected: wildcardDetected,
			BareRcode:        bareRcode,
			BareTXT:          bareTXT,
			CanaryRcode:      canaryRcode,
			CanaryHasDKIM:    canaryHasDKIM,
		})
	}
	res.SelectorLookupsFailed = lookupsFailed

	// No key and no usable answers is not "no key published". The probe counts as
	// cut short when the context ended or most selector lookups failed.
	if len(res.SelectorsFound) == 0 && !wildcardDetected &&
		lookupsFailed > 0 && (ctx.Err() != nil || lookupsFailed*2 > len(asked)) {
		res.Unmeasured = true
		res.Status = report.CheckStatusUnmeasured
		res.Message = "DKIM could not be measured (DNS lookup failed)"
		res.Issues = append(res.Issues, fmt.Sprintf("%d of %d selector lookups got no DNS answer; those selectors were not checked", lookupsFailed, len(asked)))
		return res
	}
	if lookupsFailed > 0 {
		res.Issues = append(res.Issues, fmt.Sprintf("%d of %d selector lookups got no DNS answer; those selectors were not checked", lookupsFailed, len(asked)))
	}

	if wildcardDetected {
		res.SelectorsFound = []string{}
		res.RawRecords = make(map[string]string)
		res.Keys = nil
		res.DomainKeySubtree = SubtreeUnknown
		res.Status = "warn"
		res.Message = "Wildcard DKIM record detected (any selector matches the same key)"
		res.Issues = append(res.Issues, "Domain uses a wildcard on *._domainkey – many selectors will artificially match")
	} else if len(res.SelectorsFound) > 0 {
		// A concrete selector proves the _domainkey tree exists even if the bare
		// ENT probe was inconclusive (multi-provider / Black Lies noise).
		res.DomainKeySubtree = SubtreePresent
		anyScore := false
		activeWeak := false
		for _, k := range res.Keys {
			if KeyScores(k) {
				anyScore = true
			} else if k.SyntaxOK && !k.Revoked && !k.TestKey {
				activeWeak = true
			}
			res.Issues = append(res.Issues, KeyIssues(k)...)
		}
		if !anyScore {
			res.Status = "warn"
			if activeWeak {
				res.Message = fmt.Sprintf("%d DKIM selector(s) found with v=DKIM1", len(res.SelectorsFound))
			} else {
				res.Message = fmt.Sprintf("%d DKIM selector(s) found but no production keys (revoked or test-only)", len(res.SelectorsFound))
			}
			for _, k := range res.Keys {
				if k.Revoked {
					res.Issues = append(res.Issues, fmt.Sprintf("selector %q has revoked key (empty p= per RFC 6376 §3.6.1)", k.Selector))
				}
				if k.TestKey {
					res.Issues = append(res.Issues, fmt.Sprintf("selector %q is a testing key (t=y per RFC 6376 §3.6.1)", k.Selector))
				}
			}
		} else {
			res.Status = "pass"
			res.Message = fmt.Sprintf("%d DKIM selector(s) found with v=DKIM1", len(res.SelectorsFound))
		}
	} else {
		switch res.DomainKeySubtree {
		case SubtreeAbsent:
			res.Status = "info"
			res.Message = "No DKIM subtree under _domainkey (NXDOMAIN); keys likely unpublished"
			res.Issues = append(res.Issues, "_domainkey does not exist — no DKIM labels under this domain")
		case SubtreePresent:
			res.Status = "info"
			res.Message = "DKIM subtree present but no known selectors — custom selector likely (check mail header s=)"
			res.Issues = append(res.Issues, "_domainkey empty non-terminal suggests custom or undiscovered selectors")
		default:
			res.Issues = append(res.Issues, "no common DKIM selectors published (or using very custom selector names)")
			res.Message = "No DKIM keys discovered via common selectors"
		}
	}
	return res
}

// selectorProbe is the outcome of one selector lookup.
type selectorProbe struct {
	record   string // the DKIM record, "" when none was found
	answered bool
	failed   bool
}

func probeSelector(ctx context.Context, deps Deps, domain, selector string) selectorProbe {
	txts, err := deps.DNS.LookupTXT(ctx, selector+"._domainkey."+strings.TrimSuffix(domain, "."))
	if err != nil {
		return selectorProbe{failed: true}
	}
	for _, t := range txts {
		if IsDKIMTXTRecord(t) {
			return selectorProbe{record: t, answered: true}
		}
	}
	return selectorProbe{answered: true}
}

// probeSelectors looks up the selectors with one worker pool, with canary after
// the wildcard canary. A wildcard stops further selector lookups: their results
// would be thrown away. The probes keep the order of selectors.
func probeSelectors(ctx context.Context, deps Deps, domain string, selectors []string, canary bool) (probes []selectorProbe, wildcard bool, canaryRcode int, canaryHasDKIM bool) {
	probes = make([]selectorProbe, len(selectors))
	items := len(selectors)
	offset := 0
	if canary {
		items, offset = items+1, 1
	}
	var next atomic.Int64
	var stop atomic.Bool
	var wg sync.WaitGroup
	for range min(maxConcurrentSelectorLookups, items) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for !stop.Load() {
				item := int(next.Add(1)) - 1
				switch {
				case item >= items:
					return
				case item < offset:
					wildcard, canaryRcode, canaryHasDKIM = ProbeWildcardMeta(ctx, deps, domain)
					if wildcard {
						stop.Store(true)
					}
				default:
					probes[item-offset] = probeSelector(ctx, deps, domain, selectors[item-offset])
				}
			}
		}()
	}
	wg.Wait()
	return probes, wildcard, canaryRcode, canaryHasDKIM
}

func anyKeyScores(selectors []string, probes []selectorProbe) bool {
	for i, p := range probes {
		if p.record != "" && KeyScores(keyRecord(selectors[i], p.record)) {
			return true
		}
	}
	return false
}

// secondOpinionOnPriority asks the answered selectors in priority once more,
// with the providers that have not answered them.
func secondOpinionOnPriority(ctx context.Context, deps Deps, domain string, priority []string, probes []selectorProbe) {
	ctx = dnsask.WithSecondOpinion(ctx)
	var wg sync.WaitGroup
	sem := make(chan struct{}, maxConcurrentSelectorLookups)
	for i, selector := range priority {
		if !probes[i].answered {
			continue
		}
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			if p := probeSelector(ctx, deps, domain, selector); p.record != "" {
				probes[i] = p
			}
		}()
	}
	wg.Wait()
}

func keyRecord(selector, record string) report.DKIMKeyRecord {
	parsed := ParseDKIMRecord(record)
	state := ClassifyKeyState(parsed)
	bits := 0
	if parsed.KeyType == "rsa" || parsed.KeyType == "" {
		if n, ok := RSAPublicKeyBits(parsed.PublicKey); ok {
			bits = n
		}
	}
	return report.DKIMKeyRecord{
		Selector: selector,
		Version:  parsed.Version,
		KeyType:  parsed.KeyType,
		Bits:     bits,
		Revoked:  state == KeyStateRevoked,
		TestKey:  state == KeyStateTest,
		SyntaxOK: parsed.SyntaxOK && state != KeyStateInvalid,
		Raw:      record,
	}
}
