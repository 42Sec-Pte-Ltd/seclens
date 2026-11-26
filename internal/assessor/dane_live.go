package assessor

import (
	"context"
	"net"
	"time"

	"seclens/internal/assessor/rfc7672"
	"seclens/internal/assessor/rfc8461"
	"seclens/internal/assessor/smtptls"
	"seclens/internal/report"
)

// maxExtraDANEProbes bounds port-25 dials for TLSA hosts the MTA-STS probe did not already open.
// MTA-STS itself still caps policy-covered hosts at 3. Shared Session cache means an overlap dials once.
const maxExtraDANEProbes = 3

// smtpDialHook, when set, replaces the production dial. Assessment tests set it so they do not open port 25.
var smtpDialHook func(ctx context.Context, network, address string) (net.Conn, error)

// newSMTPSession returns the per-assessment port-25 session cache.
// extensions turns on the SMTP extension inventory (CollectSMTPExt).
func newSMTPSession(extensions bool) *smtptls.Session {
	return smtptls.NewSession(smtptls.Deps{
		DNS:        mtastsDNS{},
		Gate:       stdGate{},
		IPGuard:    mtastsIPGuard{},
		Dial:       smtpDialHook,
		PTR:        lookupPTR,
		Extensions: extensions,
	})
}

func lookupPTR(ctx context.Context, ip net.IP) ([]string, error) {
	if ip == nil {
		return nil, nil
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	return net.DefaultResolver.LookupAddr(ctx, ip.String())
}

func checkMTASTSSession(ctx context.Context, domain string, mxHosts []string, skipFetch bool, sess *smtptls.Session) report.MTASTSResult {
	deps := rfc8461Deps
	deps.Session = sess
	return rfc8461.Check(ctx, rfc8461.Request{Domain: domain, MXHosts: mxHosts, SkipPolicyFetch: skipFetch}, deps)
}

func applyDANELive(ctx context.Context, r *report.Report, sess *smtptls.Session) {
	if r == nil || r.DANE == nil || sess == nil || len(r.DANE.AdvertisedFor) == 0 {
		return
	}
	extra := 0
	hosts := make([]rfc7672.LiveMX, 0, len(r.DANE.AdvertisedFor))
	for _, name := range r.DANE.AdvertisedFor {
		if obs, ok := sess.Cached(name); ok {
			hosts = append(hosts, rfc7672.LiveMX{Name: name, Probed: true, Rec: obs.Host, Certs: obs.Certs})
			continue
		}
		if extra >= maxExtraDANEProbes {
			hosts = append(hosts, rfc7672.LiveMX{Name: name})
			continue
		}
		obs := sess.Probe(ctx, name)
		extra++
		hosts = append(hosts, rfc7672.LiveMX{Name: name, Probed: true, Rec: obs.Host, Certs: obs.Certs})
	}
	rfc7672.ApplyLive(r.DANE, r.Domain, hosts, time.Now())
}
