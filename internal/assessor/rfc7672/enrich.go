package rfc7672

import (
	"strings"

	"seclens/internal/report"
)

const (
	messageValidated      = "DANE TLSA published for all public MX hosts; resolver AD observed"
	messageNotValidated   = "DANE TLSA advertised but DNSSEC validation incomplete (resolver AD not observed)"
	messageInsecureMX     = "DANE TLSA is DNSSEC-validated, but the MX records of the mail domain are not"
	messageSomeHostsValid = "DANE TLSA is DNSSEC-validated for some but not all MX hosts"

	issueNoDNSSEC   = "TLSA records without DNSSEC validation provide no security benefit (RFC 7672 §2.1 requires DNSSEC)"
	issueInsecureMX = "the MX records of the mail domain are not DNSSEC-validated: senders may still use the validated TLSA records (RFC 7672 §2.2.1), but a forged MX answer bypasses DANE"
)

// InsecureTLSAIssue is the finding for an MX host whose TLSA answer was not validated.
func InsecureTLSAIssue(host string) string {
	return "TLSA for " + host + " is not DNSSEC-validated (answer without the AD bit), so DANE does not apply to this host (RFC 7672 §2.2)"
}

// EnrichWithDNSSEC sets DNSSECValidated and the final DANE status once the DNSSEC
// check of the mail domain is known.
//
// Two facts decide the outcome (RFC 7672 §2.2, §2.2.1):
//   - the AD bit of each TLSA answer: DANE applies to a host only when its TLSA
//     RRset is secure (SecureFor);
//   - the DNSSEC status of the mail domain: with an insecure MX RRset a sender may
//     still use the host's secure TLSA records, but cannot rule out a forged MX answer.
//
// When the resolver did not report AD for the TLSA answers, the mail domain's
// status stands in for them.
func EnrichWithDNSSEC(dane *report.DANEResult, dnssec *report.DNSSECResult) {
	if dane == nil {
		return
	}
	mxSecure := dnssecFullyValidated(dnssec)
	if !dane.TLSAADChecked {
		dane.DNSSECValidated = mxSecure
		enrichByMailDomain(dane)
		return
	}

	advertised, secure := len(dane.AdvertisedFor), len(dane.SecureFor)
	dane.DNSSECValidated = mxSecure && advertised > 0 && secure == advertised
	if dane.Unmeasured || advertised == 0 {
		return
	}

	full := dane.MXCovered && dane.SyntaxOK
	insecure := insecureHosts(dane)
	switch {
	case secure == 0:
		// No TLSA answer was validated: DANE applies to no host.
		dane.Status = "warn"
		dane.Issues = appendUniqueIssue(dane.Issues, issueNoDNSSEC)
		if mxSecure {
			// The mail domain validates, so the gap is in the zone of the MX hosts. Name them.
			for _, h := range insecure {
				dane.Issues = appendUniqueIssue(dane.Issues, InsecureTLSAIssue(h))
			}
		}
		if full || dane.Message == "" || strings.Contains(dane.Message, "pending DNSSEC") {
			dane.Message = messageNotValidated
		}
	case !mxSecure:
		dane.Status = "warn"
		for _, h := range insecure {
			dane.Issues = appendUniqueIssue(dane.Issues, InsecureTLSAIssue(h))
		}
		// An unmeasured DNSSEC check says nothing about the MX records. The pending message stays.
		if dnssec != nil && !dnssec.Unmeasured {
			dane.Issues = appendUniqueIssue(dane.Issues, issueInsecureMX)
			if full {
				dane.Message = messageInsecureMX
			}
		}
	case secure < advertised:
		dane.Status = "warn"
		for _, h := range insecure {
			dane.Issues = appendUniqueIssue(dane.Issues, InsecureTLSAIssue(h))
		}
		if full {
			dane.Message = messageSomeHostsValid
		}
	case full:
		dane.Status = "pass"
		dane.Message = messageValidated
	}
}

// enrichByMailDomain is the rule for results without per-host AD information.
func enrichByMailDomain(dane *report.DANEResult) {
	if dane.Unmeasured || len(dane.AdvertisedFor) == 0 {
		return
	}

	if dane.MXCovered && dane.SyntaxOK {
		if dane.DNSSECValidated {
			dane.Status = "pass"
			dane.Message = messageValidated
		} else {
			dane.Status = "warn"
			dane.Issues = appendUniqueIssue(dane.Issues, issueNoDNSSEC)
			dane.Message = messageNotValidated
		}
		return
	}

	if !dane.DNSSECValidated {
		dane.Issues = appendUniqueIssue(dane.Issues, issueNoDNSSEC)
		if dane.Status != "info" {
			dane.Status = "warn"
			if dane.Message == "" || strings.Contains(dane.Message, "pending DNSSEC") {
				dane.Message = messageNotValidated
			}
		}
	}
}

// insecureHosts lists the advertised hosts that are not in SecureFor, in advertised order.
func insecureHosts(dane *report.DANEResult) []string {
	secure := make(map[string]bool, len(dane.SecureFor))
	for _, h := range dane.SecureFor {
		secure[h] = true
	}
	var out []string
	for _, h := range dane.AdvertisedFor {
		if !secure[h] {
			out = append(out, h)
		}
	}
	return out
}

func dnssecFullyValidated(dnssec *report.DNSSECResult) bool {
	return dnssec.FullyValidated()
}

func appendUniqueIssue(issues []string, msg string) []string {
	for _, i := range issues {
		if i == msg {
			return issues
		}
	}
	return append(issues, msg)
}
