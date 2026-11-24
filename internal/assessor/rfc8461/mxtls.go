package rfc8461

import (
	"context"
	"fmt"
	"net"
	"strings"
	"sync"
	"time"

	"seclens/internal/assessor/smtptls"
	"seclens/internal/report"
)

const (
	maxProbedMX   = 3
	mxProbeBudget = 15 * time.Second

	mxTLSNoteUnreachable = "MX TLS not verified (port 25 unreachable from scanner)"
	mxTLSRecommend       = "Install a certificate that covers the MX hostname, or publish mode: testing until that is fixed. Add TLS-RPT so you receive failure reports."
	mxTLSExpirySoon      = "MX certificate expires in under 14 days."
	mxTLSLegacy          = "MX accepts TLS 1.0 or TLS 1.1."
	mxTLSWeakCipher      = "MX negotiated a weak TLS cipher."
)

// considerMXTLS probes policy-covered MX hosts and folds the result into res.
// It leaves res unchanged when the mode cannot affect delivery or nothing is covered.
func considerMXTLS(ctx context.Context, res *report.MTASTSResult, deps Deps, mxHosts []string) {
	if res.Mode != "enforce" && res.Mode != "testing" {
		return
	}
	if !res.PolicyFetched {
		return
	}
	hosts := coveredMXHosts(mxHosts, res.MXPatterns, maxProbedMX)
	if len(hosts) == 0 {
		return
	}
	applyMXTLS(res, probeMXHosts(ctx, deps, hosts))
}

func coveredMXHosts(hosts, patterns []string, limit int) []string {
	var out []string
	seen := map[string]bool{}
	for _, h := range hosts {
		h = asciiHost(h)
		if h == "" || seen[h] {
			continue
		}
		if !mxListed(h, patterns) {
			continue
		}
		seen[h] = true
		out = append(out, h)
		if limit > 0 && len(out) >= limit {
			break
		}
	}
	return out
}

func mxListed(host string, patterns []string) bool {
	for _, p := range patterns {
		if mxHostMatchesPattern(host, p) {
			return true
		}
	}
	return false
}

func probeMXHosts(ctx context.Context, deps Deps, hosts []string) []report.MXTLSHost {
	ctx, cancel := context.WithTimeout(ctx, mxProbeBudget)
	defer cancel()
	if deps.MXProbe != nil {
		out := make([]report.MXTLSHost, len(hosts))
		var wg sync.WaitGroup
		for i, host := range hosts {
			wg.Add(1)
			go func(i int, host string) {
				defer wg.Done()
				out[i] = deps.MXProbe.ProbeMX(ctx, host)
			}(i, host)
		}
		wg.Wait()
		return out
	}
	sess := deps.Session
	if sess == nil {
		sess = smtptls.NewSession(smtptls.Deps{
			DNS:     dnsResolver{deps.DNS},
			Gate:    gateAdapter{deps.Gate},
			IPGuard: ipAdapter{deps.IPGuard},
		})
	}
	out := make([]report.MXTLSHost, len(hosts))
	var wg sync.WaitGroup
	for i, host := range hosts {
		wg.Add(1)
		go func(i int, host string) {
			defer wg.Done()
			out[i] = sess.Probe(ctx, host).Host
		}(i, host)
	}
	wg.Wait()
	return out
}

// dnsResolver adapts the MTA-STS DNS interface to the probe resolver.
type dnsResolver struct{ dns DNS }

func (r dnsResolver) ResolveHostIPs(ctx context.Context, host string) ([]net.IP, error) {
	if r.dns == nil {
		return nil, fmt.Errorf("no dns")
	}
	return r.dns.ResolveHostIPs(ctx, host)
}

type gateAdapter struct{ g Gate }

func (a gateAdapter) ValidShape(host string) bool {
	return a.g != nil && a.g.ValidShape(host)
}

type ipAdapter struct{ g IPGuard }

func (a ipAdapter) PublicIPs(ips []net.IP) []net.IP {
	if a.g == nil {
		return nil
	}
	return a.g.PublicIPs(ips)
}

func (a ipAdapter) IsPrivateOrLocal(ip net.IP) bool {
	return a.g != nil && a.g.IsPrivateOrLocal(ip)
}

func applyMXTLS(res *report.MTASTSResult, hosts []report.MXTLSHost) {
	if res == nil || len(hosts) == 0 {
		return
	}
	out := &report.MXTLSResult{Hosts: hosts}
	var failed []report.MXTLSHost
	unreachable := false
	for _, h := range hosts {
		switch h.Error {
		case "":
			if !h.Reachable {
				unreachable = true
			}
		case report.MXTLSErrUnreachable:
			unreachable = true
		default:
			failed = append(failed, h)
		}
	}
	switch {
	case len(failed) > 0:
		detail := mxTLSDetail(failed)
		if res.Mode == "testing" {
			res.Status = "warn"
			res.Message = detail + " mode=testing does not block mail yet. Enforce would refuse delivery."
		} else {
			res.Status = "fail"
			res.Message = detail + " Senders that honour MTA-STS, including Gmail, will refuse delivery."
		}
		res.Issues = append(res.Issues, mxTLSRecommend)
	case unreachable:
		out.Note = mxTLSNoteUnreachable
		res.Issues = append(res.Issues, mxTLSNoteUnreachable)
	default:
		out.Verified = true
	}
	if anyHost(hosts, func(h report.MXTLSHost) bool { return h.ExpiringSoon }) {
		res.Issues = append(res.Issues, mxTLSExpirySoon)
	}
	if anyHost(hosts, func(h report.MXTLSHost) bool { return h.LegacyTLS == report.MXTLSLegacyAccepted }) {
		res.Issues = append(res.Issues, mxTLSLegacy)
	}
	if anyHost(hosts, func(h report.MXTLSHost) bool { return h.CipherWeak }) {
		res.Issues = append(res.Issues, mxTLSWeakCipher)
	}
	res.MXTLS = out
}

func anyHost(hosts []report.MXTLSHost, pred func(report.MXTLSHost) bool) bool {
	for _, h := range hosts {
		if pred(h) {
			return true
		}
	}
	return false
}

func mxTLSDetail(failed []report.MXTLSHost) string {
	parts := make([]string, 0, len(failed))
	for _, h := range failed {
		host := h.Host
		if host == "" {
			host = "MX"
		}
		if h.Error == report.MXTLSErrHostnameMismatch && len(h.Names) > 0 {
			parts = append(parts, fmt.Sprintf("%s presents a certificate for %s.", host, strings.Join(h.Names, ", ")))
			continue
		}
		parts = append(parts, fmt.Sprintf("%s MX TLS failed (%s).", host, h.Error))
	}
	return strings.Join(parts, " ")
}
