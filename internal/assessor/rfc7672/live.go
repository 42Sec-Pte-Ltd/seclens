package rfc7672

import (
	"fmt"
	"strings"
	"time"

	"seclens/internal/report"
)

const (
	daneLiveRefuse = " Senders that validate DANE will refuse delivery."
	danePKIXIssue  = "TLSA certificate usage 0 or 1 is not used for SMTP (RFC 7672). Publish usage 3 (DANE-EE) or 2 (DANE-TA)."
	daneLiveIssue  = "A DNSSEC-validated TLSA record does not match the certificate presented on port 25."
)

// LiveMismatchInsecureMXIssue is the finding for a reached MX host whose
// certificate matches none of its validated TLSA records while the MX records of
// the mail domain are not validated. RFC 7672 §2.2.1 lets a sender use DANE
// there; it does not require it, so the check does not fail.
func LiveMismatchInsecureMXIssue(host string) string {
	return displayHost(host) + " presents no certificate matching its DNSSEC-validated TLSA records on port 25: a sender that uses DANE with unvalidated MX records (RFC 7672 §2.2.1) refuses delivery to this host"
}

// LivePlaintextInsecureMXIssue is the same finding for a host that offers no STARTTLS.
func LivePlaintextInsecureMXIssue(host string) string {
	return displayHost(host) + " offers no STARTTLS on port 25 although its TLSA records are DNSSEC-validated: a sender that uses DANE with unvalidated MX records (RFC 7672 §2.2.1) refuses delivery to this host"
}

// ApplyLive records per-host TLSA results and, when DNSSEC-validated usable
// TLSA does not match a reached MX, fails the check.
// Unprobed and unreachable hosts stay not_verified and do not change status.
// With validated TLSA behind unvalidated MX records, the same observation is
// reported as a finding: status and points stay.
func ApplyLive(dane *report.DANEResult, mailDomain string, hosts []LiveMX, now time.Time) {
	if dane == nil || len(hosts) == 0 {
		return
	}
	if now.IsZero() {
		now = time.Now()
	}
	var failed []string
	// hints: findings for hosts with validated TLSA, used when the MX records are not validated.
	var hints []string
	pkixOnly := false
	sawMatch := false
	for _, h := range hosts {
		row := report.DANEHost{Host: h.Name}
		if !h.Probed || h.Rec.Error == report.MXTLSErrUnreachable || !h.Rec.Reachable {
			row.Live = report.DANELiveNotVerified
			dane.Hosts = append(dane.Hosts, row)
			continue
		}
		row.STARTTLS = h.Rec.STARTTLS
		row.TLSVersion = h.Rec.TLSVersion
		row.Cipher = h.Rec.Cipher
		row.KeyExchange = h.Rec.KeyExchange
		row.CipherWeak = h.Rec.CipherWeak
		row.Chain = h.Rec.Chain
		row.SelfSigned = h.Rec.SelfSigned
		row.ExpiringSoon = h.Rec.ExpiringSoon
		row.DaysUntilExpiry = h.Rec.DaysUntilExpiry
		recs := parsedTLSA(dane, h.Name)
		if h.Rec.STARTTLS == report.MXTLSSTARTTLSPlain || h.Rec.Error == report.MXTLSErrNoSTARTTLS {
			live, pkix := MatchTLSA(recs, nil, nil, now)
			if pkix && live == report.DANELivePKIXOnly {
				row.Live = report.DANELivePKIXOnly
				pkixOnly = true
			} else if live == report.DANELiveMismatch || hasUsable(recs) {
				row.Live = report.DANELivePlaintext
				failed = append(failed, fmt.Sprintf("%s does not offer STARTTLS.", displayHost(h.Name)))
				if tlsaSecure(dane, h.Name) {
					hints = append(hints, LivePlaintextInsecureMXIssue(h.Name))
				}
			} else {
				row.Live = report.DANELiveNotVerified
			}
			dane.Hosts = append(dane.Hosts, row)
			continue
		}
		names := []string{h.Name, mailDomain}
		live, pkix := MatchTLSA(recs, h.Certs, names, now)
		switch live {
		case report.DANELiveMatch:
			row.Live = live
			sawMatch = true
		case report.DANELiveMismatch:
			row.Live = live
			failed = append(failed, fmt.Sprintf("%s presented no certificate matching a DANE-EE or DANE-TA record.", displayHost(h.Name)))
			if tlsaSecure(dane, h.Name) {
				hints = append(hints, LiveMismatchInsecureMXIssue(h.Name))
			}
		case report.DANELivePKIXOnly:
			row.Live = live
			pkixOnly = true
		default:
			row.Live = report.DANELiveNotVerified
		}
		if pkix && live == report.DANELivePKIXOnly {
			pkixOnly = true
		}
		dane.Hosts = append(dane.Hosts, row)
	}
	if len(failed) > 0 && dane.DNSSECValidated {
		dane.Status = "fail"
		dane.Message = strings.Join(failed, " ") + daneLiveRefuse
		dane.Issues = appendUniqueIssue(dane.Issues, daneLiveIssue)
		return
	}
	if insecureMXOnly(dane) {
		for _, hint := range hints {
			dane.Issues = appendUniqueIssue(dane.Issues, hint)
		}
	}
	if pkixOnly && !sawMatch && dane.Status == "pass" {
		dane.Status = "warn"
		dane.Message = danePKIXIssue
		dane.Issues = appendUniqueIssue(dane.Issues, danePKIXIssue)
	}
}

// tlsaSecure reports a host whose TLSA answer the resolver validated.
func tlsaSecure(dane *report.DANEResult, host string) bool {
	if !dane.TLSAADChecked {
		return false
	}
	host = strings.TrimSuffix(host, ".")
	for _, h := range dane.SecureFor {
		if strings.TrimSuffix(h, ".") == host {
			return true
		}
	}
	return false
}

// insecureMXOnly reports the RFC 7672 §2.2.1 case as the enrichment measured it:
// validated TLSA answers, MX records of the mail domain not validated.
func insecureMXOnly(dane *report.DANEResult) bool {
	if !dane.TLSAADChecked || dane.DNSSECValidated {
		return false
	}
	for _, issue := range dane.Issues {
		if issue == issueInsecureMX {
			return true
		}
	}
	return false
}

func parsedTLSA(dane *report.DANEResult, host string) []TLSAParsed {
	raw := dane.ParsedRecords[host]
	if raw == nil {
		raw = dane.ParsedRecords[strings.TrimSuffix(host, ".")]
	}
	out := make([]TLSAParsed, 0, len(raw))
	for _, rec := range raw {
		if rec.Raw != "" {
			out = append(out, ParseTLSA(rec.Raw))
			continue
		}
		out = append(out, TLSAParsed{
			Usage:        rec.Usage,
			Selector:     rec.Selector,
			MatchingType: rec.MatchingType,
			SyntaxOK:     rec.SyntaxOK,
		})
	}
	return out
}

func hasUsable(recs []TLSAParsed) bool {
	for _, rec := range recs {
		if rec.SyntaxOK && (rec.Usage == usageDANEEE || rec.Usage == usageDANETA) {
			return true
		}
	}
	return false
}

func displayHost(host string) string {
	if host == "" {
		return "MX"
	}
	return host
}
