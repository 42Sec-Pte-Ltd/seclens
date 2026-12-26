package assessor

import (
	"strings"

	"seclens/internal/report"
)

const (
	pqMsgHybrid     = "Post-quantum key exchange negotiated with every MX host reached (hybrid group)"
	pqMsgPartial    = "Post-quantum key exchange negotiated with some of the MX hosts reached"
	pqMsgClassical  = "Classical key exchange negotiated with every MX host reached"
	pqMsgNotChecked = "Post-quantum key exchange not checked (no TLS session with an MX host)"
)

// BuildPostQuantum reports the TLS group negotiated in the probes the assessment
// already ran: the MTA-STS MX probe, the live DANE rows, and the policy fetch.
// It opens no connection. It returns nil for a domain without a mail profile.
// The result is informational and no scoring function reads it.
func BuildPostQuantum(r *report.Report) *report.PostQuantumResult {
	if r == nil || r.Profile == ProfileNoMX || r.Profile == ProfileNullMX {
		return nil
	}
	var hosts []report.PostQuantumHost
	index := map[string]int{}
	addMX := func(name, kx string) {
		key := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(name)), ".")
		if key == "" {
			return
		}
		if i, ok := index[key]; ok {
			if !hosts[i].Checked && kx != "" {
				hosts[i].KeyExchange, hosts[i].Checked = kx, true
			}
			return
		}
		index[key] = len(hosts)
		hosts = append(hosts, report.PostQuantumHost{Host: key, Role: report.PQRoleMX, KeyExchange: kx, Checked: kx != ""})
	}
	if r.MTASTS != nil && r.MTASTS.MXTLS != nil {
		for _, h := range r.MTASTS.MXTLS.Hosts {
			addMX(h.Host, h.KeyExchange)
		}
	}
	if r.DANE != nil {
		for _, h := range r.DANE.Hosts {
			addMX(h.Host, h.KeyExchange)
		}
	}
	if m := r.MTASTS; m != nil && (m.PolicyFetch == report.PolicyFetchFetched || m.PolicyFetch == report.PolicyFetchFailed) {
		hosts = append(hosts, report.PostQuantumHost{
			Host: "mta-sts." + strings.TrimSuffix(strings.ToLower(r.Domain), "."), Role: report.PQRoleMTASTS,
			KeyExchange: m.PolicyKeyExchange, Checked: m.PolicyKeyExchange != "",
		})
	}
	checked, hybrid := 0, 0
	for i := range hosts {
		if !hosts[i].Checked {
			continue
		}
		hosts[i].Hybrid = report.KeyExchangeIsPostQuantum(hosts[i].KeyExchange)
		// Status speaks about mail transport only. The policy host stays listed as extra information.
		if hosts[i].Role != report.PQRoleMX {
			continue
		}
		checked++
		if hosts[i].Hybrid {
			hybrid++
		}
	}
	res := &report.PostQuantumResult{Hosts: hosts}
	switch {
	case checked == 0:
		res.Status, res.Message = report.PQStatusNotChecked, pqMsgNotChecked
	case hybrid == checked:
		res.Status, res.Message = report.PQStatusHybrid, pqMsgHybrid
	case hybrid > 0:
		res.Status, res.Message = report.PQStatusPartial, pqMsgPartial
	default:
		res.Status, res.Message = report.PQStatusClassical, pqMsgClassical
	}
	return res
}
