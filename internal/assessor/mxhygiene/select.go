package mxhygiene

import (
	"sort"

	"seclens/internal/assessor/dnsrr"
	"seclens/internal/report"
)

// selectHosts drops null MX entries, orders by preference then name, removes
// repeated names (the lowest preference wins) and keeps the first maxHosts.
// omitted counts the distinct names left out.
func selectHosts(mxs []report.MXRecord) (kept []report.MXRecord, omitted int) {
	var items []report.MXRecord
	for _, m := range mxs {
		host := dnsrr.TrimDot(m.Host)
		if host == "" || host == "." {
			continue
		}
		items = append(items, report.MXRecord{Pref: m.Pref, Host: host})
	}
	sort.SliceStable(items, func(i, j int) bool {
		if items[i].Pref != items[j].Pref {
			return items[i].Pref < items[j].Pref
		}
		return items[i].Host < items[j].Host
	})
	seen := map[string]bool{}
	for _, m := range items {
		if seen[m.Host] {
			continue
		}
		seen[m.Host] = true
		if len(kept) < maxHosts {
			kept = append(kept, m)
		} else {
			omitted++
		}
	}
	return kept, omitted
}
