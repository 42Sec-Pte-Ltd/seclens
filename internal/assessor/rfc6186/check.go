// Package rfc6186 collects the SRV records mail clients use to find submission, IMAP, POP3 and JMAP services (RFC 6186, RFC 8314).
package rfc6186

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"sync"

	"seclens/internal/assessor/dnsrr"
	"seclens/internal/report"
)

// Request is the input for one collection.
type Request struct {
	Domain string
}

// Deps are the boundaries Check needs. Check opens no socket of its own.
type Deps struct {
	DNS  dnsrr.Lookup
	Gate dnsrr.Gate
}

// maxRecords caps the records kept per service label.
const maxRecords = 16

// service is one queried label.
type service struct {
	name     string
	label    string
	implicit bool
}

// services is the fixed query and report order. It is 8 SRV queries per domain.
var services = []service{
	{"submission", "_submission._tcp", false},
	{"submissions", "_submissions._tcp", true},
	{"imap", "_imap._tcp", false},
	{"imaps", "_imaps._tcp", true},
	{"pop3", "_pop3._tcp", false},
	{"pop3s", "_pop3s._tcp", true},
	{"jmap", "_jmap._tcp", false},
	{"autodiscover", "_autodiscover._tcp", false},
}

// starttlsOnly maps a STARTTLS-capable service to its implicit-TLS service and
// the sentence reported when only the former is advertised (RFC 8314 section
// 4.5.2: implicit TLS servers should be advertised in preference).
var starttlsOnly = []struct{ plain, tls, finding string }{
	{"submission", "submissions", "_submission._tcp is published without _submissions._tcp; RFC 8314 prefers implicit TLS, although port 587 can still upgrade with STARTTLS."},
	{"imap", "imaps", "_imap._tcp is published without _imaps._tcp; RFC 8314 prefers implicit TLS, although port 143 can still upgrade with STARTTLS."},
	{"pop3", "pop3s", "_pop3._tcp is published without _pop3s._tcp; RFC 8314 prefers implicit TLS, although port 110 can still upgrade with STARTTLS."},
}

// wrongPorts maps a service to the well-known ports of the other mode of the
// same protocol (RFC 8314 section 3: 993, 995, 465 are implicit TLS; 143, 110,
// 587 are the STARTTLS or cleartext ports).
var wrongPorts = map[string]map[uint16]string{
	"submissions": {587: "STARTTLS or cleartext"},
	"imaps":       {143: "STARTTLS or cleartext"},
	"pop3s":       {110: "STARTTLS or cleartext"},
	"submission":  {465: "implicit TLS"},
	"imap":        {993: "implicit TLS"},
	"pop3":        {995: "implicit TLS"},
}

type outcome struct {
	svc    report.SRVService
	bad    int
	failed bool
}

// Check collects the result for one domain. It is unscored.
// It sends 8 SRV queries in parallel (one per service label) and no others.
func Check(ctx context.Context, req Request, deps Deps) report.ClientAccessResult {
	domain := dnsrr.TrimDot(req.Domain)
	if deps.Gate == nil || !deps.Gate.ValidShape(domain) || !deps.Gate.Allowed(domain) {
		return report.ClientAccessResult{Status: "info", Message: "skipped (input gated)"}
	}

	outs := make([]outcome, len(services))
	var wg sync.WaitGroup
	for i, s := range services {
		wg.Add(1)
		go func() {
			defer wg.Done()
			outs[i] = query(ctx, s, domain, deps)
		}()
	}
	wg.Wait()

	// Only labels that publish records reach the report: most domains publish
	// none, and eight empty entries per domain add up in a bulk run.
	res := report.ClientAccessResult{}
	byName := map[string]*report.SRVService{}
	failed := 0
	for i := range outs {
		byName[outs[i].svc.Service] = &outs[i].svc
		if outs[i].failed {
			failed++
		}
		if len(outs[i].svc.Records) > 0 {
			res.Services = append(res.Services, outs[i].svc)
		}
	}
	anyRecords := len(res.Services) > 0
	anyOffered := false
	for _, s := range res.Services {
		anyOffered = anyOffered || s.Offered
	}

	// Defects first: records that cannot be used, and ports that contradict
	// their label.
	var findings []string
	for _, o := range outs {
		if o.bad > 0 {
			findings = append(findings, fmt.Sprintf("%d SRV record(s) at %s could not be used.", o.bad, o.svc.Name))
		}
	}
	for _, s := range res.Services {
		for _, r := range s.Records {
			if kind, ok := wrongPorts[s.Service][r.Port]; ok && !s.NotOffered {
				findings = append(findings, fmt.Sprintf("%s advertises port %d, which is the %s port of that protocol.", labelOf(s.Service), r.Port, kind))
				break
			}
		}
	}
	structural := len(findings)
	// Notes: a STARTTLS-only advertisement is common and still encrypts, so
	// it is stated without changing the status.
	for _, p := range starttlsOnly {
		plain, tls := byName[p.plain], byName[p.tls]
		if plain.Offered && !tls.Offered && !tls.NotOffered && !outs[indexOf(p.tls)].failed {
			findings = append(findings, p.finding)
		}
	}
	if failed > 0 {
		findings = append(findings, fmt.Sprintf("SRV lookup failed for %d of %d service labels.", failed, len(services)))
	}
	res.Findings = findings

	switch {
	case structural > 0:
		res.Status = "warn"
		res.Message = "Mail client SRV records published with issues"
	case failed > 0:
		res.Status = "info"
		res.Message = "Mail client SRV lookup incomplete"
	case !anyRecords:
		res.Status = "info"
		res.Message = "No mail client SRV records published"
	case !anyOffered:
		res.Status = "info"
		res.Message = "Mail client SRV records declare every listed service not offered"
	default:
		res.Status = "pass"
		res.Message = "Mail client SRV records published"
	}
	return res
}

func indexOf(name string) int {
	for i, s := range services {
		if s.name == name {
			return i
		}
	}
	return 0
}

func labelOf(name string) string {
	return services[indexOf(name)].label
}

// query looks up and parses one service label.
func query(ctx context.Context, s service, domain string, deps Deps) outcome {
	name := s.label + "." + domain
	o := outcome{svc: report.SRVService{Service: s.name, Name: name, ImplicitTLS: s.implicit}}
	if deps.DNS == nil || ctx.Err() != nil {
		o.failed = true
		return o
	}
	r, err := deps.DNS.LookupRR(ctx, name, dnsrr.TypeSRV)
	if err != nil || (r.Status != dnsrr.RcodeNoError && r.Status != dnsrr.RcodeNXDomain) {
		o.failed = true
		return o
	}
	var recs []report.SRVRecord
	for _, rr := range r.RRs {
		if rr.Type != dnsrr.TypeSRV {
			continue
		}
		rec, ok := parseSRV(rr.Data)
		if !ok {
			o.bad++
			continue
		}
		recs = append(recs, rec)
	}
	if len(recs) == 1 && recs[0].Target == "." {
		o.svc.NotOffered = true
		o.svc.Records = recs
		return o
	}
	good := recs[:0]
	for _, rec := range recs {
		if rec.Target == "." || !deps.Gate.ValidShape(rec.Target) {
			o.bad++
			continue
		}
		good = append(good, rec)
	}
	sort.Slice(good, func(i, j int) bool {
		a, b := good[i], good[j]
		if a.Priority != b.Priority {
			return a.Priority < b.Priority
		}
		if a.Weight != b.Weight {
			return a.Weight > b.Weight
		}
		if a.Port != b.Port {
			return a.Port < b.Port
		}
		return strings.Compare(a.Target, b.Target) < 0
	})
	if len(good) > maxRecords {
		good = good[:maxRecords]
	}
	o.svc.Records = good
	o.svc.Offered = len(good) > 0
	return o
}
