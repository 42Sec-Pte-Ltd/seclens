package assessor

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"seclens/internal/assessor/rfc4035"
	"seclens/internal/assessor/rfc7505"
	"seclens/internal/assessor/rfc7672"
	"seclens/internal/assessor/rfc8460"
	"seclens/internal/assessor/rfc8461"
	"seclens/internal/report"
)

const (
	maxAssessedMXHosts   = 20
	mxIPGuardConcurrency = 8
)

// collectMailMXHosts returns non-null MX hosts, lowest preference first, capped at limit.
func collectMailMXHosts(mxs []report.MXRecord, limit int) (hosts []string, omitted int) {
	var items []report.MXRecord
	for _, m := range mxs {
		if m.Host == "" || m.Host == "." {
			continue
		}
		items = append(items, m)
	}
	sort.SliceStable(items, func(i, j int) bool {
		return items[i].Pref < items[j].Pref
	})
	if limit > 0 && len(items) > limit {
		omitted = len(items) - limit
		items = items[:limit]
	}
	hosts = make([]string, len(items))
	for i, m := range items {
		hosts[i] = m.Host
	}
	return hosts, omitted
}

// AssessmentOpts controls a single domain assessment.
// Domains are always treated as untrusted: shape/allowlist gates, SSRF guards, and caps always apply.
type AssessmentOpts struct {
	Timeout  time.Duration
	DoSMTP   bool // future: deep checks
	Resolver string
	// NoMTASTSFetch keeps MTA-STS to the DNS TXT. The policy file is not requested.
	NoMTASTSFetch bool
	// TraceDNS keeps multi-provider DoH provenance on the report (bulk JSONL usually leaves this off).
	TraceDNS bool
	// Collect lists the unscored collectors to run. Empty runs none, so the
	// report and the DNS traffic are what they were before collectors existed.
	Collect []Collector
}

// Assess performs all implemented checks for a single domain and returns a Report.
func Assess(ctx context.Context, domain string, opts AssessmentOpts) (report.Report, error) {
	domain = strings.ToLower(strings.TrimSpace(domain))
	if domain == "" {
		return report.Report{}, fmt.Errorf("empty domain")
	}

	if !isValidDomainShape(domain) {
		return report.Report{}, fmt.Errorf("invalid domain shape")
	}
	if !isAllowedDomain(domain) {
		return report.Report{}, fmt.Errorf("domain not allowed by SECLENS_DOMAIN_ALLOWLIST")
	}

	if opts.Timeout <= 0 {
		opts.Timeout = 25 * time.Second
	}
	if r := strings.TrimSpace(opts.Resolver); r != "" {
		SetDefaultResolver(r)
	}

	ctx, cancel := context.WithTimeout(ctx, opts.Timeout)
	defer cancel()

	collect := newCollectSet(opts.Collect)

	var dnsTrace *dnsTraceCollector
	if opts.TraceDNS {
		ctx, dnsTrace = withDNSTrace(ctx)
	}

	r := report.Report{
		Domain:    domain,
		Generated: time.Now().UTC(),
	}

	// MX first: mail | null_mx | no_mx. NXDOMAIN is not a mail profile.
	// Any other LookupMX failure must not be treated as empty MX (no_mx dual-path).
	mxs, mxErr := DefaultClient.LookupMX(ctx, domain)
	if errors.Is(mxErr, errMXNXDOMAIN) {
		return report.Report{
			Domain:    domain,
			Generated: time.Now().UTC(),
			Profile:   ProfileNXDOMAIN,
			Status:    report.StatusNXDOMAIN,
			Message:   "not assessable",
			Errors:    []string{"domain does not exist"},
		}, nil
	}
	if mxErr != nil {
		r.Errors = append(r.Errors, fmt.Sprintf("MX DNS lookup failed: %v", mxErr))
		r.MXs = nil
		r.HasNullMX = false
		r.IsMailEnabled = false
		// Fail open to mail stack without dual-path "empty MX" guidance.
		r.Profile = ProfileMail
	} else {
		r.MXs = mxs
		r.HasNullMX = HasNullMX(mxs)
		r.Profile = ProfileFromMXs(mxs)
		r.IsMailEnabled = rfc7505.IsMailEnabled(mxs)
		if r.Profile == ProfileMail && r.HasNullMX && !rfc7505.IsValidNullMX(mxs) {
			if rfc7505.DetectViolation(mxs) == rfc7505.ViolationMixedMX {
				r.Errors = append(r.Errors, rfc7505.MixedMXViolationMessage)
			}
		}
	}

	ns, _ := DefaultClient.LookupNS(ctx, domain)
	r.Nameservers = ns

	mxHosts, mxOmitted := collectMailMXHosts(mxs, maxAssessedMXHosts)

	// Drop MX that resolve only to private IPs before DANE/MTA-STS (SSRF).
	isSafe := make([]bool, len(mxHosts))
	var mxGuardWG sync.WaitGroup
	mxGuardSem := make(chan struct{}, mxIPGuardConcurrency)
	for i, h := range mxHosts {
		if !isValidDomainShape(h) {
			continue
		}
		mxGuardWG.Add(1)
		mxGuardSem <- struct{}{}
		go func(idx int, host string) {
			defer mxGuardWG.Done()
			defer func() { <-mxGuardSem }()
			ips, _ := DefaultClient.resolveHostIPs(ctx, host)
			isSafe[idx] = hasPublicIP(ips)
		}(i, h)
	}
	mxGuardWG.Wait()

	safeMXHosts := make([]string, 0, len(mxHosts))
	for i, h := range mxHosts {
		if isSafe[i] {
			safeMXHosts = append(safeMXHosts, h)
		}
	}
	mxHosts = safeMXHosts

	type result struct {
		nullMX report.NullMXResult
		spf    report.SPFResult
		dmarc  report.DMARCResult
		dkim   report.DKIMResult
		mtasts report.MTASTSResult
		tlsrpt report.TLSRPTResult
		dane   report.DANEResult
		dnssec report.DNSSECResult
		errs   []string
	}

	ch := make(chan result, 1)
	sess := newSMTPSession(collect.has(CollectSMTPExt))
	early := startEarlyCollectors(ctx, domain, r.Profile, mxs, collect)

	go func() {
		res := result{}

		var cwg sync.WaitGroup
		if r.Profile == ProfileNoMX || r.Profile == ProfileNullMX {
			// No MX / Null MX profiles: null MX posture, SPF, DMARC, DNSSEC only (no mail transport).
			cwg.Add(4)
			go func() { defer cwg.Done(); res.nullMX = CheckNullMX(mxs) }()
			go func() { defer cwg.Done(); res.spf = CheckSPF(ctx, domain) }()
			go func() { defer cwg.Done(); res.dmarc = CheckDMARCForNullMX(ctx, domain) }()
			go func() { defer cwg.Done(); res.dnssec = CheckDNSSEC(ctx, domain) }()
		} else {
			// Mail profile: full mail checks; also validate null MX when a null MX RR is present
			// (e.g. RFC 7505 §3 mixed MX) so violations are surfaced without switching profiles.
			mailChecks := 7
			if r.HasNullMX {
				mailChecks++
			}
			cwg.Add(mailChecks)
			if r.HasNullMX {
				go func() { defer cwg.Done(); res.nullMX = CheckNullMX(mxs) }()
			}
			go func() { defer cwg.Done(); res.spf = CheckSPF(ctx, domain) }()
			go func() { defer cwg.Done(); res.dmarc = CheckDMARC(ctx, domain) }()
			go func() { defer cwg.Done(); res.dkim = CheckDKIM(ctx, domain, mxHosts) }()
			go func() {
				defer cwg.Done()
				res.mtasts = checkMTASTSSession(ctx, domain, mxHosts, opts.NoMTASTSFetch, sess)
			}()
			go func() { defer cwg.Done(); res.tlsrpt = CheckTLSRPT(ctx, domain) }()
			go func() { defer cwg.Done(); res.dane = CheckDANE(ctx, domain, mxHosts) }()
			go func() { defer cwg.Done(); res.dnssec = CheckDNSSEC(ctx, domain) }()
		}
		cwg.Wait()
		// A failed DS or DNSKEY lookup is an assessment error, not a finding about the domain.
		res.errs = append(res.errs, rfc4035.LookupErrors(&res.dnssec)...)

		ch <- res
	}()

	fanIn := false
	select {
	case res := <-ch:
		if r.Profile == ProfileNoMX || r.Profile == ProfileNullMX {
			r.NullMX = &res.nullMX
			r.SPF = &res.spf
			r.DMARC = &res.dmarc
			r.DNSSEC = &res.dnssec
		} else {
			if r.HasNullMX {
				r.NullMX = &res.nullMX
			}
			r.SPF = &res.spf
			r.DMARC = &res.dmarc
			r.DKIM = &res.dkim
			r.MTASTS = &res.mtasts
			r.TLSRPT = &res.tlsrpt
			r.DANE = &res.dane
			r.DNSSEC = &res.dnssec
		}
		r.Errors = append(r.Errors, res.errs...)
		applyPostFanInEnrichment(&r)
		applyMailDomainStatus(&r)
		bimiRes := CheckBIMI(ctx, domain, r.DMARC)
		r.BIMI = &bimiRes
		fanIn = true
	case <-ctx.Done():
		r.Errors = append(r.Errors, fmt.Sprintf("assessment timed out or cancelled: %v", ctx.Err()))
	}
	if mxOmitted > 0 {
		r.Errors = append(r.Errors, fmt.Sprintf("MX host list capped at %d (lowest preference first); %d additional MX not assessed", maxAssessedMXHosts, mxOmitted))
		constrainCappedMXChecks(&r)
	}
	applyDANELive(ctx, &r, sess)

	// Collectors come after every scored step, so the time they take can
	// never cancel a scored lookup or probe.
	early.wait(&r)
	if fanIn {
		runLateCollectors(ctx, &r, collect)
	}

	PopulateCheckScores(&r)
	r.ApplicableMax = ComputeApplicableMax(r)
	r.Score = ComputeScore(r)
	PopulateProfileFields(&r)
	applyDerivedCollectors(&r, collect)
	report.AttachCopyRefs(&r)
	if collect.has(CollectReferences) {
		r.References = report.BuildReferences(&r)
	}
	if r.Profile == ProfileNXDOMAIN {
		r.Band = ""
	} else {
		r.Band = report.Band(r.Score)
	}
	r.DNSTrace = dnsTrace.snapshot()

	return r, nil
}

// constrainCappedMXChecks drops full-coverage claims when the MX host list was truncated.
// Checks ran on the kept hosts only, so a pass over that subset is partial.
func constrainCappedMXChecks(r *report.Report) {
	if r == nil {
		return
	}
	if d := r.DANE; d != nil && (d.MXCovered || d.Status == "pass") {
		d.MXCovered = false
		if d.Status == "pass" || d.Status == "info" {
			d.Status = "warn"
		}
		d.Message = "DANE TLSA coverage is partial (MX host list capped)"
	}
	if m := r.MTASTS; m != nil && (m.MXCoverageOK || m.Status == "pass") {
		wasPass := m.Status == "pass"
		m.MXCoverageOK = false
		if wasPass || m.Status == "info" {
			m.Status = "warn"
			m.Message = "MTA-STS coverage is partial (MX host list capped)"
		}
	}
}

// applyPostFanInEnrichment runs cross-check and recommendation steps after parallel
// protocol checks complete. PopulateCheckScores must run only after this returns.
// Mail-transport recommendations (MTA-STS / TLS-RPT) only apply when mail is enabled;
// no-mail domains get hardened null-MX guidance via the null_mx check path instead.
func applyPostFanInEnrichment(r *report.Report) {
	if r == nil {
		return
	}
	if r.DANE != nil {
		rfc7672.EnrichWithDNSSEC(r.DANE, r.DNSSEC)
	}
	// MTA-STS / TLS-RPT only make sense for domains that accept mail.
	if r.IsMailEnabled {
		if r.TLSRPT != nil {
			r.TLSRPT.RecommendedDNSTXT = rfc8460.RecommendedDNSTXT(r.Domain)
		}
		if r.MTASTS != nil {
			var hosts []string
			for _, m := range r.MXs {
				if m.Host != "." && m.Host != "" {
					hosts = append(hosts, m.Host)
				}
			}
			r.MTASTS.RecommendedPolicy = rfc8461.BuildRecommendedPolicy(hosts)
			r.MTASTS.RecommendedDNSTXT = rfc8461.RecommendedDNSTXT(r.MTASTS.PolicyID, r.MTASTS.DNSIDValid)
			rfc8460.EnrichCrossChecks(r.MTASTS, r.TLSRPT)
		}
	} else if r.MTASTS != nil {
		// Defensive: never leave mail-transport deploy recipes on a no-mail report.
		r.MTASTS.RecommendedPolicy = ""
		r.MTASTS.RecommendedDNSTXT = ""
	}
	if !r.IsMailEnabled && r.TLSRPT != nil {
		r.TLSRPT.RecommendedDNSTXT = ""
	}
}

// runBulk is a simple concurrent runner for many domains.
func RunBulk(ctx context.Context, domains []string, opts AssessmentOpts, concurrency int) []report.Report {
	if concurrency <= 0 {
		concurrency = 8
	}

	sem := make(chan struct{}, concurrency)
	var wg sync.WaitGroup
	reports := make([]report.Report, len(domains))
	errs := make([]error, len(domains))

	for i, d := range domains {
		wg.Add(1)
		sem <- struct{}{} // acquire in launcher BEFORE go: limits goroutine creation to concurrency (fixes 1M-scale memory blowup)
		go func(idx int, dom string) {
			defer wg.Done()
			defer func() { <-sem }()

			rep, err := Assess(ctx, dom, opts)
			reports[idx] = rep
			errs[idx] = err
		}(i, d)
	}
	wg.Wait()

	for i := range reports {
		if errs[i] == nil {
			continue
		}
		if reports[i].Domain == "" {
			reports[i].Domain = domains[i]
		}
		reports[i].Errors = append(reports[i].Errors, errs[i].Error())
	}
	return reports
}
