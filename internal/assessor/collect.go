package assessor

import (
	"context"
	"fmt"
	"net"
	"sort"
	"strings"
	"sync"
	"time"

	"seclens/internal/assessor/dnsrr"
	"seclens/internal/assessor/dnssecinv"
	"seclens/internal/assessor/mxhygiene"
	"seclens/internal/assessor/provider"
	"seclens/internal/assessor/reportdest"
	"seclens/internal/assessor/rfc6186"
	"seclens/internal/assessor/rfc8659"
	"seclens/internal/report"
)

// Collector names one unscored, opt-in collector. A collector adds evidence to
// the report and never changes Score, Band, or any scored check.
type Collector string

const (
	// CollectCAA gathers CAA records, including issuemail and issuevmc.
	CollectCAA Collector = "caa"
	// CollectClientAccess gathers the SRV records mail clients use (submission, IMAP, POP3, JMAP).
	CollectClientAccess Collector = "client-access"
	// CollectMXHygiene gathers address families, aliases and resolvability of the MX exchanges.
	CollectMXHygiene Collector = "mx-hygiene"
	// CollectDNSSECDetail gathers the DNSKEY set, DS linkage, NSEC3 parameters, CDS and CDNSKEY.
	CollectDNSSECDetail Collector = "dnssec-detail"
	// CollectReportDest checks where DMARC and TLS-RPT reports go and whether the destination accepts them.
	CollectReportDest Collector = "report-destinations"
	// CollectProviders attributes MX, SPF, DKIM, reporting and NS names to known providers. No network.
	CollectProviders Collector = "providers"
	// CollectSMTPExt records the SMTP extensions each probed MX advertises.
	// It adds one EHLO after the TLS handshake on sessions the assessor already opens.
	CollectSMTPExt Collector = "smtp-extensions"
	// CollectReferences links checks and findings to the standards behind them. No network.
	CollectReferences Collector = "references"
)

// collectorBudget bounds the wall time of the collectors inside one assessment.
// The assessment timeout still applies when it is shorter.
const collectorBudget = 12 * time.Second

// AllCollectors returns every collector name in a stable order.
func AllCollectors() []Collector {
	return []Collector{
		CollectProviders,
		CollectMXHygiene,
		CollectReportDest,
		CollectDNSSECDetail,
		CollectCAA,
		CollectClientAccess,
		CollectSMTPExt,
		CollectReferences,
	}
}

// ParseCollectors reads a comma-separated collector list as used by the CLI.
// Empty and "none" select nothing. "all" selects every collector.
func ParseCollectors(spec string) ([]Collector, error) {
	spec = strings.ToLower(strings.TrimSpace(spec))
	if spec == "" || spec == "none" {
		return nil, nil
	}
	known := map[Collector]bool{}
	for _, c := range AllCollectors() {
		known[c] = true
	}
	seen := map[Collector]bool{}
	var out []Collector
	all := false
	for _, part := range strings.Split(spec, ",") {
		name := strings.TrimSpace(part)
		switch name {
		case "":
			continue
		case "all":
			all = true
			continue
		case "none":
			return nil, fmt.Errorf("collector list mixes %q with other names", name)
		}
		c := Collector(name)
		if !known[c] {
			return nil, fmt.Errorf("unknown collector %q (known: %s)", name, collectorNames())
		}
		if !seen[c] {
			seen[c] = true
			out = append(out, c)
		}
	}
	if all {
		return AllCollectors(), nil
	}
	return out, nil
}

func collectorNames() string {
	names := make([]string, 0, len(AllCollectors()))
	for _, c := range AllCollectors() {
		names = append(names, string(c))
	}
	sort.Strings(names)
	return strings.Join(names, ", ")
}

type collectSet map[Collector]bool

func newCollectSet(list []Collector) collectSet {
	if len(list) == 0 {
		return nil
	}
	set := collectSet{}
	for _, c := range list {
		set[c] = true
	}
	return set
}

func (s collectSet) has(c Collector) bool { return s[c] }

// collectorDNS adapts the assessor resolver to the collector DNS surface.
type collectorDNS struct{}

func (collectorDNS) LookupRR(ctx context.Context, name string, qtype uint16) (dnsrr.Result, error) {
	return lookupRRMeta(ctx, name, qtype,
		func(ad bool, _ bool, status int, rrs []dnsrr.RR) dnsrr.Result {
			return dnsrr.Result{AD: ad, Status: status, RRs: rrs}
		},
		func(name string, typ uint16, data string, ttl int) dnsrr.RR {
			return dnsrr.RR{Name: name, Type: typ, Data: data, TTL: ttl}
		},
	)
}

var (
	_ dnsrr.Lookup = collectorDNS{}
	_ dnsrr.Gate   = stdGate{}
)

// earlyCollectors are the collectors that need nothing but the domain and its
// MX RRset. They start next to the scored checks and are collected only after
// the last scored step, so they rarely add wall time and never take any from
// scored work.
type earlyCollectors struct {
	wg     sync.WaitGroup
	cancel context.CancelFunc

	caa          *report.CAAResult
	clientAccess *report.ClientAccessResult
	mxHygiene    *report.MXHygieneResult
}

func startEarlyCollectors(ctx context.Context, domain, profile string, mxs []report.MXRecord, set collectSet) *earlyCollectors {
	e := &earlyCollectors{cancel: func() {}}
	if len(set) == 0 {
		return e
	}
	ctx, e.cancel = context.WithTimeout(ctx, collectorBudget)

	if set.has(CollectCAA) {
		e.wg.Add(1)
		go func() {
			defer e.wg.Done()
			res := rfc8659.Check(ctx, rfc8659.Request{Domain: domain}, rfc8659.Deps{DNS: collectorDNS{}, Gate: stdGate{}})
			e.caa = &res
		}()
	}
	// SRV discovery describes how users of a mail domain reach it. A name that
	// publishes no mail exchange has no such users.
	if set.has(CollectClientAccess) && profile == ProfileMail {
		e.wg.Add(1)
		go func() {
			defer e.wg.Done()
			res := rfc6186.Check(ctx, rfc6186.Request{Domain: domain}, rfc6186.Deps{DNS: collectorDNS{}, Gate: stdGate{}})
			e.clientAccess = &res
		}()
	}
	if set.has(CollectMXHygiene) && profile == ProfileMail && len(mxs) > 0 {
		e.wg.Add(1)
		go func() {
			defer e.wg.Done()
			res := mxhygiene.Check(ctx, mxhygiene.Request{Domain: domain, MXs: mxs}, mxhygiene.Deps{
				DNS:              collectorDNS{},
				Gate:             stdGate{},
				IsPrivateOrLocal: func(ip net.IP) bool { return isPrivateOrLocalIP(ip) },
			})
			e.mxHygiene = &res
		}()
	}
	return e
}

// wait blocks until the early collectors return and stores their results.
// Each collector honours ctx, so a cancelled assessment returns promptly.
func (e *earlyCollectors) wait(r *report.Report) {
	e.wg.Wait()
	e.cancel()
	r.CAA = e.caa
	r.ClientAccess = e.clientAccess
	r.MXHygiene = e.mxHygiene
}

// runLateCollectors runs the collectors that read scored results. Call it
// after the last scored step, including the live DANE probe: it may use up to
// collectorBudget of the assessment timeout.
func runLateCollectors(ctx context.Context, r *report.Report, set collectSet) {
	if len(set) == 0 || r == nil {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, collectorBudget)
	defer cancel()

	var wg sync.WaitGroup
	var detail *report.DNSSECDetailResult
	var dest *report.ReportDestResult

	if set.has(CollectDNSSECDetail) && r.DNSSEC != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			res := dnssecinv.Check(ctx, dnssecinv.Request{Domain: r.Domain, DNSSEC: r.DNSSEC}, dnssecinv.Deps{DNS: collectorDNS{}, Gate: stdGate{}})
			detail = &res
		}()
	}
	if set.has(CollectReportDest) && (r.DMARC != nil || r.TLSRPT != nil) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			res := reportdest.Check(ctx, reportdest.Request{Domain: r.Domain, DMARC: r.DMARC, TLSRPT: r.TLSRPT}, reportdest.Deps{DNS: collectorDNS{}, Gate: stdGate{}})
			dest = &res
		}()
	}
	wg.Wait()
	r.DNSSECDetail = detail
	r.ReportDestinations = dest
}

// applyDerivedCollectors runs the collectors that only read the finished report.
// Call it after scoring so the attribution sees every result.
func applyDerivedCollectors(r *report.Report, set collectSet) {
	if r == nil || !set.has(CollectProviders) {
		return
	}
	res := provider.Attribute(r)
	r.Providers = &res
}
