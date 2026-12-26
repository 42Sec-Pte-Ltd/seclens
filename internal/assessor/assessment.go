package assessor

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"seclens/internal/assessor/dnsask"
	"seclens/internal/assessor/rfc7489"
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
	// TraceDNS keeps the DoH provenance on the report (bulk JSONL usually leaves this off).
	TraceDNS bool
	// TraceDNSRaw also keeps the raw DoH bodies in that trace. It implies TraceDNS.
	TraceDNSRaw bool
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
	ctx = withAssessedDomain(withDNSMemo(ctx), domain)

	var dnsTrace *dnsTraceCollector
	if opts.TraceDNS || opts.TraceDNSRaw {
		ctx, dnsTrace = withDNSTrace(ctx)
		dnsTrace.summaryOnly = !opts.TraceDNSRaw
	}

	r := report.Report{
		Domain:    domain,
		Generated: time.Now().UTC(),
	}

	// MX first: mail | null_mx | no_mx. NXDOMAIN is not a mail profile.
	// Any other LookupMX failure must not be treated as empty MX (no_mx dual-path).
	mxs, mxErr := DefaultClient.LookupMX(ctx, domain)
	bimiName := "default._bimi." + domain
	// Without MX, NS, SPF, DMARC and BIMI are read in every profile: start them
	// while the second opinion on the MX answer runs.
	noData := mxErr == nil && len(mxs) == 0
	if noData {
		warmDNS(ctx, domain, domain, rfc7489.DMARCHost(domain), bimiName)
	}
	// "No MX" and NXDOMAIN decide the profile, so one provider alone does not.
	if errors.Is(mxErr, errMXNXDOMAIN) || mxErr == nil && len(mxs) == 0 {
		mxs, mxErr = DefaultClient.LookupMX(dnsask.WithSecondOpinion(ctx), domain)
	}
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
		r.MXLookupFailed = true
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

	mxHosts, mxOmitted := collectMailMXHosts(mxs, maxAssessedMXHosts)

	// Each check stores its own result. A check still running when the deadline
	// passes is recorded as not measured. The finished ones stay on the report.
	var res struct {
		ns     *[]string
		spf    *report.SPFResult
		dmarc  *report.DMARCResult
		dkim   *report.DKIMResult
		mtasts *report.MTASTSResult
		tlsrpt *report.TLSRPTResult
		dane   *report.DANEResult
		dnssec *report.DNSSECResult
	}
	col := &checkCollector{}
	sess := newSMTPSession()
	noMail := r.Profile == ProfileNoMX || r.Profile == ProfileNullMX

	// Null MX validation reads the MX set only. No lookup, so no goroutine.
	// The mail profile runs it when a null MX RR is present (e.g. RFC 7505 §3 mixed MX)
	// so violations are surfaced without switching profiles.
	if noMail || r.HasNullMX {
		nullMX := CheckNullMX(mxs)
		r.NullMX = &nullMX
	}

	// BIMI reads the finished DMARC result, its own copy because the report is
	// still edited. It is not collected: it never makes an assessment time out.
	dmarcDone := make(chan report.DMARCResult, 1)
	bimiDone := make(chan report.BIMIResult, 1)
	go func() {
		dmarc := <-dmarcDone
		bimiDone <- CheckBIMI(ctx, domain, &dmarc)
	}()

	// BIMI's own record does not depend on DMARC, so it need not wait for it.
	if !noData {
		warmDNS(ctx, "", bimiName)
	}

	runCheck(col, &res.ns, func() []string {
		ns, _ := DefaultClient.LookupNS(ctx, domain)
		return ns
	})
	runCheck(col, &res.spf, func() report.SPFResult { return CheckSPF(ctx, domain) })
	runCheck(col, &res.dnssec, func() report.DNSSECResult { return CheckDNSSEC(ctx, domain) })
	runCheck(col, &res.dmarc, func() report.DMARCResult {
		var v report.DMARCResult
		if noMail {
			// No MX / Null MX profiles: null MX posture, SPF, DMARC, DNSSEC only (no mail transport).
			v = CheckDMARCForNullMX(ctx, domain)
		} else {
			v = CheckDMARC(ctx, domain)
		}
		dmarcDone <- v
		return v
	})
	// liveDone delivers the port-25 probes of the live DANE step, started as soon
	// as DANE and MTA-STS know which hosts they are for. Nil: nothing to start early.
	var liveDone chan *liveProbes
	if !noMail {
		runCheck(col, &res.tlsrpt, func() report.TLSRPTResult { return CheckTLSRPT(ctx, domain) })
		// DKIM does not wait for the address guard: it only reads the MX names to
		// choose selectors and connects to none of these hosts.
		var named []string
		for _, h := range mxHosts {
			if isValidDomainShape(h) {
				named = append(named, h)
			}
		}
		runCheck(col, &res.dkim, func() report.DKIMResult { return CheckDKIM(ctx, domain, named) })

		var daneDone chan report.DANEResult
		var mtastsDone chan struct{}
		if mxErr != nil {
			// Without the MX set there is no host to look TLSA up for.
			res.dane = &report.DANEResult{Unmeasured: true, Status: report.CheckStatusUnmeasured,
				Message: "DANE could not be measured (DNS lookup failed)", Issues: []string{fmt.Sprintf("DNS lookup failed: %v", mxErr)}}
		} else {
			daneDone = make(chan report.DANEResult, 1)
			mtastsDone = make(chan struct{})
			liveDone = make(chan *liveProbes, 1)
			// Not collected: it never makes an assessment time out.
			go func() {
				dane := <-daneDone
				<-mtastsDone
				var probes *liveProbes
				if ctx.Err() == nil {
					probes = startDANEProbes(ctx, &dane, sess)
				}
				liveDone <- probes
			}()
		}
		// The checks that connect to the MX hosts wait for the address guard.
		col.wg.Add(1)
		go func() {
			defer col.wg.Done()
			hosts := publicMXHosts(ctx, mxHosts)
			runCheck(col, &res.mtasts, func() report.MTASTSResult {
				v := checkMTASTSSession(ctx, domain, hosts, opts.NoMTASTSFetch, sess)
				if mtastsDone != nil {
					close(mtastsDone)
				}
				return v
			})
			if mxErr == nil {
				runCheck(col, &res.dane, func() report.DANEResult {
					v := CheckDANE(ctx, domain, hosts)
					daneDone <- v
					return v
				})
			}
		}()
	}

	timedOut := col.wait(ctx)

	if res.ns != nil {
		r.Nameservers = *res.ns
	}

	const cutShort = "assessment ended before this check finished"
	if res.spf == nil {
		res.spf = &report.SPFResult{Unmeasured: true, Status: report.CheckStatusUnmeasured,
			Message: "SPF could not be measured (assessment timed out)", Issues: []string{cutShort}}
	}
	if res.dmarc == nil {
		res.dmarc = &report.DMARCResult{Unmeasured: true, Pct: 100, Status: report.CheckStatusUnmeasured,
			Message: "DMARC could not be measured (assessment timed out)", Issues: []string{cutShort}}
	}
	if res.dnssec == nil {
		res.dnssec = &report.DNSSECResult{Unmeasured: true, TLDSupported: true, Status: report.CheckStatusUnmeasured,
			Message: "DNSSEC could not be measured (assessment timed out)", Issues: []string{cutShort}}
	}
	r.SPF, r.DMARC, r.DNSSEC = res.spf, res.dmarc, res.dnssec
	if !noMail {
		if res.dkim == nil {
			res.dkim = &report.DKIMResult{Unmeasured: true, Status: report.CheckStatusUnmeasured,
				Message: "DKIM could not be measured (assessment timed out)", Issues: []string{cutShort}}
		}
		if res.mtasts == nil {
			res.mtasts = &report.MTASTSResult{Unmeasured: true, Status: report.CheckStatusUnmeasured,
				Message: "MTA-STS could not be measured (assessment timed out)", Issues: []string{cutShort}}
		}
		if res.tlsrpt == nil {
			res.tlsrpt = &report.TLSRPTResult{Unmeasured: true, Status: report.CheckStatusUnmeasured,
				Message: "TLS-RPT could not be measured (assessment timed out)", Issues: []string{cutShort}}
		}
		if res.dane == nil {
			res.dane = &report.DANEResult{Unmeasured: true, Status: report.CheckStatusUnmeasured,
				Message: "DANE could not be measured (assessment timed out)", Issues: []string{cutShort}}
		}
		r.DKIM, r.MTASTS, r.TLSRPT, r.DANE = res.dkim, res.mtasts, res.tlsrpt, res.dane
	}

	applyPostFanInEnrichment(&r)
	applyMailDomainStatus(&r)
	// The deadline ends lookups too: a check it cut off can return before wait sees it.
	if ctx.Err() != nil && len(UnmeasuredChecks(r)) > 0 {
		timedOut = true
	}
	if timedOut {
		r.Errors = append(r.Errors, fmt.Sprintf("assessment timed out or cancelled: %v", ctx.Err()))
	} else {
		// BIMI and the live DANE probe need time the assessment no longer has after a timeout.
		bimiRes := <-bimiDone
		r.BIMI = &bimiRes
	}
	if mxOmitted > 0 {
		r.Errors = append(r.Errors, fmt.Sprintf("MX host list capped at %d (lowest preference first); %d additional MX not assessed", maxAssessedMXHosts, mxOmitted))
		constrainCappedMXChecks(&r)
	}
	if !timedOut {
		var probes *liveProbes
		if liveDone != nil {
			probes = <-liveDone
		}
		applyDANELive(ctx, &r, sess, probes)
		// Built from the observations above. Like BIMI, absent after a timeout.
		r.PostQuantum = BuildPostQuantum(&r)
	}

	// A check that was not measured is neither a pass nor a missing record.
	// The report then carries the checks that did finish and no score.
	if unmeasured := UnmeasuredChecks(r); len(unmeasured) > 0 || mxErr != nil {
		r.Status = report.StatusIncomplete
		r.Message = report.MessageIncomplete
		for _, name := range unmeasured {
			r.Errors = append(r.Errors, name+" not measured: "+unmeasuredReason(r, name))
		}
	}

	FinalizeScores(&r)
	r.DNSTrace = dnsTrace.snapshot()

	return r, nil
}

// warmDNS starts lookups that a check is going to make: the NS of nsDomain
// (none when empty) and the TXT of txtNames. The answers land in the memo of this
// assessment, where the check finds them or waits for them, so no question is
// asked twice. Nothing here reads them or writes the report, and the context of
// the assessment ends them.
func warmDNS(ctx context.Context, nsDomain string, txtNames ...string) {
	client := DefaultClient
	if nsDomain != "" {
		go func() { _, _ = client.LookupNS(ctx, nsDomain) }()
	}
	for _, name := range txtNames {
		go func() { _, _ = client.LookupTXT(ctx, name) }()
	}
}

// publicMXHosts drops MX that resolve only to private IPs before DANE/MTA-STS (SSRF).
func publicMXHosts(ctx context.Context, mxHosts []string) []string {
	isSafe := make([]bool, len(mxHosts))
	var wg sync.WaitGroup
	sem := make(chan struct{}, mxIPGuardConcurrency)
	for i, h := range mxHosts {
		if !isValidDomainShape(h) {
			continue
		}
		wg.Add(1)
		sem <- struct{}{}
		go func(idx int, host string) {
			defer wg.Done()
			defer func() { <-sem }()
			ips, _ := DefaultClient.resolveHostIPs(ctx, host)
			isSafe[idx] = hasPublicIP(ips)
		}(i, h)
	}
	wg.Wait()

	safe := make([]string, 0, len(mxHosts))
	for i, h := range mxHosts {
		if isSafe[i] {
			safe = append(safe, h)
		}
	}
	return safe
}

// FinalizeScores fills per-check points, profile fields, copy codes, score, and band.
// An unscored report (nxdomain, incomplete) keeps the per-check points of the checks
// that were measured and gets no score and no band. It makes no network calls, so a
// stored report can be re-scored with it.
func FinalizeScores(r *report.Report) {
	if r == nil {
		return
	}
	PopulateCheckScores(r)
	r.ApplicableMax = ComputeApplicableMax(*r)
	if r.Unscored() {
		r.Score = 0
	} else {
		r.Score = ComputeScore(*r)
	}
	PopulateProfileFields(r)
	report.AttachCopyRefs(r)
	if r.Unscored() {
		r.Band = ""
	} else {
		r.Band = report.Band(r.Score)
	}
}

// checkCollector gathers check results from their goroutines until it closes.
type checkCollector struct {
	mu     sync.Mutex
	closed bool
	wg     sync.WaitGroup
}

// runCheck runs fn in its own goroutine and stores the result in dst, unless the
// collector closed first. A nil *dst after wait means the check did not finish.
func runCheck[T any](c *checkCollector, dst **T, fn func() T) {
	c.wg.Add(1)
	go func() {
		defer c.wg.Done()
		v := fn()
		c.mu.Lock()
		defer c.mu.Unlock()
		if !c.closed {
			*dst = &v
		}
	}()
}

// wait returns when every check finished or ctx ended, whichever is first, and
// closes the collector. After it returns no goroutine writes a result any more.
func (c *checkCollector) wait(ctx context.Context) (timedOut bool) {
	allDone := make(chan struct{})
	go func() {
		c.wg.Wait()
		close(allDone)
	}()
	select {
	case <-allDone:
	case <-ctx.Done():
		// Checks that returned at the same instant still count.
		select {
		case <-allDone:
		default:
			timedOut = true
		}
	}
	c.mu.Lock()
	c.closed = true
	c.mu.Unlock()
	return timedOut
}

// unmeasuredReason is the first recorded reason of a not-measured check.
func unmeasuredReason(r report.Report, name string) string {
	var issues []string
	switch name {
	case "SPF":
		issues = r.SPF.Issues
	case "DMARC":
		issues = r.DMARC.Issues
	case "DKIM":
		issues = r.DKIM.Issues
	case "MTA-STS":
		issues = r.MTASTS.Issues
	case "TLS-RPT":
		issues = r.TLSRPT.Issues
	case "DANE":
		issues = r.DANE.Issues
	case "DNSSEC":
		issues = r.DNSSEC.Issues
	}
	for _, iss := range issues {
		if strings.Contains(iss, "failed") || strings.Contains(iss, "no DNS answer") || strings.Contains(iss, "ended before") {
			return iss
		}
	}
	return "no DNS answer"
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
