package assessor

import (
	"context"
	"net"
	"sync"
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

func newSMTPSession() *smtptls.Session {
	return smtptls.NewSession(smtptls.Deps{
		DNS:     mtastsDNS{},
		Gate:    stdGate{},
		IPGuard: mtastsIPGuard{},
		Dial:    smtpDialHook,
		PTR:     lookupPTR,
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

// liveProbes are the running port-25 probes of the live DANE step.
type liveProbes struct {
	observed []int // indexes into DANE.AdvertisedFor that get an observation
	wg       sync.WaitGroup
}

// startDANEProbes chooses the TLSA hosts to observe and dials those that the
// session does not know yet, together: a blocked or dead host costs the whole step
// one dial timeout, not one per host. It returns nil when there is nothing to
// observe. It must run after MTA-STS, whose hosts do not count against the cap,
// and at most once per assessment.
func startDANEProbes(ctx context.Context, dane *report.DANEResult, sess *smtptls.Session) *liveProbes {
	if dane == nil || sess == nil || dane.Unmeasured || len(dane.AdvertisedFor) == 0 {
		return nil
	}
	p := &liveProbes{}
	dialing := map[string]bool{}
	for i, name := range dane.AdvertisedFor {
		key := smtptls.HostKey(name)
		if _, ok := sess.Cached(name); !ok && !dialing[key] {
			if len(dialing) >= maxExtraDANEProbes {
				continue
			}
			dialing[key] = true
			p.wg.Add(1)
			go func() {
				defer p.wg.Done()
				sess.Probe(ctx, name)
			}()
		}
		p.observed = append(p.observed, i)
	}
	return p
}

// applyDANELive folds the observed MX hosts into the DANE result. probes are the
// ones started earlier; nil starts them here.
func applyDANELive(ctx context.Context, r *report.Report, sess *smtptls.Session, probes *liveProbes) {
	if r == nil || r.DANE == nil {
		return
	}
	if probes == nil {
		probes = startDANEProbes(ctx, r.DANE, sess)
	}
	if probes == nil {
		return
	}
	probes.wg.Wait()
	names := r.DANE.AdvertisedFor
	hosts := make([]rfc7672.LiveMX, len(names))
	for i, name := range names {
		hosts[i].Name = name
	}
	for _, i := range probes.observed {
		obs, _ := sess.Cached(names[i])
		hosts[i] = rfc7672.LiveMX{Name: names[i], Probed: true, Rec: obs.Host, Certs: obs.Certs}
	}
	rfc7672.ApplyLive(r.DANE, r.Domain, hosts, time.Now())
}
