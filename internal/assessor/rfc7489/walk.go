package rfc7489

import (
	"context"
	"strings"

	"seclens/internal/assessor/dnsask"
)

// maxDMARCQueries is the RFC 9989 §4.10 cap, including the assessed name.
const maxDMARCQueries = 8

// discoveredPolicy is the single DMARC TXT the tree walk selected.
// Domain is the name the TXT was published at, without the _dmarc label.
type discoveredPolicy struct {
	Domain       string
	Raw          string
	Record       Record
	FromAncestor bool
}

type walkOutcome struct {
	policy      *discoveredPolicy
	authorMulti bool
	authorIssue string
	lookupErr   error
	// ignoredAt lists the queried names that publish a TXT which fails the
	// version rule of RFC 9989 §4.7. Receivers skip such a record and walk on.
	ignoredAt []string
}

// discoverPolicy queries _dmarc at the assessed name, then parents, until one policy is selected.
// A name with 8 or more labels jumps so the next query has 7 labels (RFC 9989 §4.10 steps 4–7).
func discoverPolicy(ctx context.Context, domain string, dns DNS) walkOutcome {
	originLabels := labelCount(domain)
	name := domain
	var found []discoveredPolicy
	var out walkOutcome

	for queried := 0; name != "" && queried < maxDMARCQueries; queried++ {
		txts, err := dns.LookupTXT(ctx, DMARCHost(name))
		// "No record" for the assessed name is not taken from one provider alone.
		if err == nil && len(txts) == 0 && queried == 0 {
			txts, err = dns.LookupTXT(dnsask.WithSecondOpinion(ctx), DMARCHost(name))
		}
		if err != nil {
			out.lookupErr = err
			return out
		}
		raw, present, issue, ignored := SelectRecord(txts)
		if len(ignored) > 0 {
			out.ignoredAt = append(out.ignoredAt, name)
		}
		switch {
		case issue != "":
			if name == domain {
				out.authorMulti = true
				out.authorIssue = issue
			}
		case present:
			rec := ParseRecord(raw)
			item := discoveredPolicy{Domain: name, Raw: raw, Record: rec}
			if name == domain {
				out.policy = &item
				return out
			}
			item.FromAncestor = true
			found = append(found, item)
			if rec.PSD == "y" || rec.PSD == "n" {
				name = ""
				continue
			}
		}
		if queried == 0 && originLabels >= 8 {
			name = rightmostLabels(domain, 7)
			continue
		}
		name = parentName(name)
	}

	out.policy = selectInherited(domain, found)
	return out
}

// selectInherited picks the organizational-domain record, or the PSD record when that org name published none.
// Walk order is longest to shortest. psd=n wins. psd=y makes the name one label below the org domain.
// Otherwise the fewest labels that published a record is the org domain (RFC 9989 §4.10.2).
func selectInherited(author string, found []discoveredPolicy) *discoveredPolicy {
	if len(found) == 0 {
		return nil
	}
	for i := range found {
		if found[i].Record.PSD == "n" {
			p := found[i]
			return &p
		}
	}
	for i := range found {
		if found[i].Record.PSD != "y" {
			continue
		}
		org := oneLabelBelow(author, found[i].Domain)
		for j := range found {
			if found[j].Domain == org {
				p := found[j]
				return &p
			}
		}
		p := found[i]
		return &p
	}
	best := 0
	bestN := labelCount(found[0].Domain)
	for i := 1; i < len(found); i++ {
		n := labelCount(found[i].Domain)
		if n < bestN {
			best = i
			bestN = n
		}
	}
	p := found[best]
	return &p
}

func oneLabelBelow(author, psd string) string {
	a := splitLabels(author)
	p := splitLabels(psd)
	if len(a) < len(p)+1 {
		return ""
	}
	suffix := a[len(a)-len(p):]
	for i := range p {
		if suffix[i] != p[i] {
			return ""
		}
	}
	return strings.Join(a[len(a)-(len(p)+1):], ".")
}

func splitLabels(domain string) []string {
	domain = strings.TrimSuffix(strings.TrimSpace(domain), ".")
	if domain == "" {
		return nil
	}
	return strings.Split(domain, ".")
}

func labelCount(domain string) int {
	return len(splitLabels(domain))
}

func parentName(domain string) string {
	labels := splitLabels(domain)
	if len(labels) <= 1 {
		return ""
	}
	return strings.Join(labels[1:], ".")
}

func rightmostLabels(domain string, n int) string {
	labels := splitLabels(domain)
	if len(labels) <= n {
		return strings.Join(labels, ".")
	}
	return strings.Join(labels[len(labels)-n:], ".")
}

// appliedPolicy is the disposition for this name: p on an author record, sp (else p) when inherited, then t=y steps down once.
func appliedPolicy(rec Record, inherited bool) string {
	_, policy := publishedPolicy(rec, inherited)
	if testMode(rec) {
		switch policy {
		case "reject":
			return "quarantine"
		case "quarantine":
			return "none"
		}
	}
	return policy
}
