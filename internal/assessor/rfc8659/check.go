// Package rfc8659 collects CAA records (RFC 8659), including issuemail (RFC 9495) and issuevmc.
package rfc8659

import (
	"context"
	"fmt"
	"sort"
	"strings"

	"seclens/internal/assessor/dnsrr"
	"seclens/internal/report"
)

const (
	// MaxNames caps the names queried while climbing. Each name costs one query.
	MaxNames = 8
	// MaxRecords caps the records analysed in one RRset.
	MaxRecords = 32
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

// Check finds the relevant CAA RRset (RFC 8659 section 3) and classifies it.
// It is unscored.
//
// Query budget: one CAA query per name, from the domain up to the TLD,
// stopping at the first non-empty RRset and never beyond MaxNames. A domain
// two labels deep without CAA costs two queries.
func Check(ctx context.Context, req Request, deps Deps) report.CAAResult {
	domain := dnsrr.TrimDot(req.Domain)
	if deps.Gate == nil || !deps.Gate.ValidShape(domain) || !deps.Gate.Allowed(domain) {
		return report.CAAResult{Status: "info", Message: "skipped (input gated)"}
	}

	res := report.CAAResult{}
	rrs, failedAt, capped := climb(ctx, domain, deps.DNS, &res)

	switch {
	case failedAt != "":
		res.Status = "info"
		res.Message = "CAA lookup failed"
		res.Findings = []string{fmt.Sprintf("The CAA lookup for %s failed, so the applicable RRset could not be determined; this does not show that no CAA exists.", failedAt)}
	case res.RRSetName == "":
		res.Status = "info"
		res.Message = "No CAA RRset found on the path"
		if capped {
			res.Findings = []string{fmt.Sprintf("The search stopped after %d names without finding a CAA RRset.", MaxNames)}
		} else {
			res.Findings = []string{"No CAA RRset is published for the domain or any parent, so CAA does not restrict which CAs may issue."}
		}
	default:
		analyse(&res, rrs)
	}
	return res
}

// climb queries the domain and then each parent until a name publishes CAA.
// failedAt names the name whose lookup failed: climbing past it could pick a
// parent RRset that a closer, unreadable one overrides.
func climb(ctx context.Context, domain string, dns dnsrr.Lookup, res *report.CAAResult) (rrs []dnsrr.RR, failedAt string, capped bool) {
	labels := strings.Split(domain, ".")
	for i := range labels {
		if len(res.Queried) == MaxNames {
			return nil, "", true
		}
		name := strings.Join(labels[i:], ".")
		if dns == nil || ctx.Err() != nil {
			return nil, name, false
		}
		res.Queried = append(res.Queried, name)
		r, err := dns.LookupRR(ctx, name, dnsrr.TypeCAA)
		if err != nil || (r.Status != dnsrr.RcodeNoError && r.Status != dnsrr.RcodeNXDomain) {
			return nil, name, false
		}
		var found []dnsrr.RR
		for _, rr := range r.RRs {
			if rr.Type == dnsrr.TypeCAA {
				found = append(found, rr)
			}
		}
		if len(found) > 0 {
			res.RRSetName = name
			return found, "", false
		}
	}
	return nil, "", false
}

// registeredTags are properties in the IANA "Certification Authority
// Restriction Properties" registry that this collector records but does not
// interpret. A CA is expected to recognize them, so the issuer-critical flag
// on one of them is not a finding.
var registeredTags = map[string]bool{
	"contactemail": true,
	"contactphone": true,
}

// property accumulates what one issue-style tag says.
type property struct {
	seen    int // records with this tag
	valid   int // records with a valid value
	issuers map[string]struct{}
}

func (p *property) add(value string) (ok bool) {
	p.seen++
	domain, empty, ok := issuerDomain(value)
	if !ok {
		return false
	}
	p.valid++
	if !empty {
		if p.issuers == nil {
			p.issuers = map[string]struct{}{}
		}
		p.issuers[domain] = struct{}{}
	}
	return true
}

func (p *property) list() []string {
	if len(p.issuers) == 0 {
		return nil
	}
	out := make([]string, 0, len(p.issuers))
	for d := range p.issuers {
		out = append(out, d)
	}
	sort.Strings(out)
	return out
}

// forbids reports whether the property is present, valid, and names no issuer.
func (p *property) forbids() bool { return p.valid > 0 && len(p.issuers) == 0 }

// analyse parses the RRset and fills the result, status and findings.
func analyse(res *report.CAAResult, rrs []dnsrr.RR) {
	data := make([]string, 0, len(rrs))
	for _, rr := range rrs {
		data = append(data, rr.Data)
	}
	sort.Strings(data)
	total := len(data)
	if total > MaxRecords {
		data = data[:MaxRecords]
	}

	var issue, wild, mail, vmc property
	iodef := map[string]struct{}{}
	var unparseable, badIssuer int
	var critical []string

	for _, d := range data {
		rec, err := parseRecord(d)
		if err != nil {
			unparseable++
			continue
		}
		res.Records = append(res.Records, rec)
		var prop *property
		switch rec.Tag {
		case "issue":
			prop = &issue
		case "issuewild":
			prop = &wild
		case "issuemail":
			prop = &mail
		case "issuevmc":
			prop = &vmc
		case "iodef":
			if rec.Value != "" {
				iodef[rec.Value] = struct{}{}
			}
		default:
			if rec.Critical && !registeredTags[rec.Tag] {
				critical = append(critical, rec.Tag)
			}
		}
		if prop != nil && !prop.add(rec.Value) {
			badIssuer++
		}
	}

	res.Issue, res.IssueWild = issue.list(), wild.list()
	res.IssueMail, res.IssueVMC = mail.list(), vmc.list()
	for u := range iodef {
		res.IODEF = append(res.IODEF, u)
	}
	sort.Strings(res.IODEF)
	sort.Strings(critical)

	var f []string
	if total > MaxRecords {
		f = append(f, fmt.Sprintf("The CAA RRset has %d records; only the first %d were analysed.", total, MaxRecords))
	}
	if unparseable > 0 {
		f = append(f, fmt.Sprintf("%d CAA record%s could not be parsed.", unparseable, plural(unparseable)))
	}
	for i, tag := range critical {
		if i > 0 && critical[i-1] == tag {
			continue
		}
		f = append(f, fmt.Sprintf("The CAA record with the unrecognized property %q sets the issuer-critical flag, so a CA that does not recognize it must not issue.", tag))
	}
	if badIssuer > 0 {
		verb := "ies have"
		if badIssuer == 1 {
			verb = "y has"
		}
		f = append(f, fmt.Sprintf("%d CAA propert%s a value that is not a valid issuer domain name.", badIssuer, verb))
	}
	if issue.forbids() {
		f = append(f, "The issue property forbids certificate issuance by every CA.")
	}
	switch {
	case wild.forbids():
		f = append(f, "The issuewild property forbids wildcard certificate issuance by every CA.")
	case wild.seen == 0 && issue.valid > 0:
		f = append(f, "No issuewild property is published, so wildcard certificates follow the issue property.")
	}
	for _, s := range []string{
		restriction(&mail, "The issuemail property forbids S/MIME certificate issuance for the domain.",
			"The issuemail property restricts S/MIME certificate issuance to: %s.",
			"No issuemail property is published, so CAA does not restrict S/MIME certificate issuance."),
		// An absent issuevmc carries no consequence worth a sentence on
		// every domain; the empty IssueVMC list already says it.
		restriction(&vmc, "The issuevmc property forbids mark certificate issuance for the domain.",
			"The issuevmc property restricts mark certificate issuance to: %s.",
			""),
	} {
		if s != "" {
			f = append(f, s)
		}
	}
	res.Findings = f

	switch {
	case unparseable > 0 || badIssuer > 0 || len(critical) > 0:
		res.Status, res.Message = "warn", "CAA RRset has records that need attention"
	case issue.valid+wild.valid+mail.valid+vmc.valid > 0:
		res.Status, res.Message = "pass", "CAA restricts certificate issuance"
	default:
		res.Status, res.Message = "pass", "CAA RRset present without issuance restrictions"
	}
}

// restriction words one property: forbidden, restricted to issuers, or absent.
// A property whose values were all invalid yields no sentence here; the
// invalid-value finding already covers it.
func restriction(p *property, forbidden, restrictedFmt, absent string) string {
	switch {
	case p.forbids():
		return forbidden
	case len(p.issuers) > 0:
		return fmt.Sprintf(restrictedFmt, strings.Join(p.list(), ", "))
	case p.seen == 0:
		return absent
	}
	return ""
}

func plural(n int) string {
	if n == 1 {
		return ""
	}
	return "s"
}
