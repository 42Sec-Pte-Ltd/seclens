package rfc8461

import (
	"context"
	"net"

	"seclens/internal/assessor/smtptls"
	"seclens/internal/report"
)

// DNS provides TXT and host resolution for RFC 8461 policy discovery.
type DNS interface {
	LookupTXT(ctx context.Context, name string) ([]string, error)
	ResolveHostIPs(ctx context.Context, host string) ([]net.IP, error)
}

type Gate interface {
	ValidShape(domain string) bool
	Allowed(domain string) bool
}

// IPGuard classifies resolved addresses for SSRF-safe HTTPS dials.
type IPGuard interface {
	PublicIPs(ips []net.IP) []net.IP
	IsPrivateOrLocal(ip net.IP) bool
}

// PolicyFetcher retrieves the HTTPS MTA-STS policy file (tests inject mocks).
type PolicyFetcher interface {
	FetchPolicy(ctx context.Context, deps Deps, domain string) (policyFetchResult, error)
}

// MXProbe opens SMTP STARTTLS to one MX hostname. Tests inject it.
// A nil Deps.MXProbe uses the production dialer.
type MXProbe interface {
	ProbeMX(ctx context.Context, host string) report.MXTLSHost
}

type Deps struct {
	DNS           DNS
	Gate          Gate
	IPGuard       IPGuard
	PolicyFetcher PolicyFetcher // nil → production fetchPolicy
	MXProbe       MXProbe       // nil → production STARTTLS probe
	// Session is the per-assessment probe cache. Nil builds a one-shot session.
	Session *smtptls.Session
}
