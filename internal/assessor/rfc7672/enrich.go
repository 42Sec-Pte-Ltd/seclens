package rfc7672

import (
	"strings"

	"seclens/internal/report"
)

const (
	dnssecIncompleteMessage = "DANE TLSA advertised but DNSSEC validation incomplete (resolver AD not observed)"
	dnssecIncompleteIssue   = "TLSA records without DNSSEC validation provide no security benefit (RFC 7672 §2.1 requires DNSSEC)"
	// dnssecUnknownMessage and dnssecUnknownIssue stand in for the two above when a
	// failed DS or DNSKEY lookup or AD probe is why the chain is not validated.
	// That is an unknown state, not a finding that the TLSA records are unvalidated.
	dnssecUnknownMessage = "DANE TLSA advertised but DNSSEC validation unknown (DNSSEC lookup failed)"
	dnssecUnknownIssue   = "DNSSEC lookup failed — DNSSEC validation of the TLSA records could not be determined; this does not show that the domain is unsigned"
)

// EnrichWithDNSSEC sets DNSSECValidated and adjusts DANE status after parallel DNSSEC check completes.
func EnrichWithDNSSEC(dane *report.DANEResult, dnssec *report.DNSSECResult) {
	if dane == nil {
		return
	}
	dane.DNSSECValidated = dnssecFullyValidated(dnssec)

	if len(dane.AdvertisedFor) == 0 {
		return
	}

	notValidatedMessage, notValidatedIssue := dnssecIncompleteMessage, dnssecIncompleteIssue
	if dnssec.ValidationUnknown() {
		notValidatedMessage, notValidatedIssue = dnssecUnknownMessage, dnssecUnknownIssue
	}

	if dane.MXCovered && dane.SyntaxOK {
		if dane.DNSSECValidated {
			dane.Status = "pass"
			dane.Message = "DANE TLSA published for all public MX hosts; resolver AD observed"
		} else {
			dane.Status = "warn"
			dane.Issues = appendUniqueIssue(dane.Issues, notValidatedIssue)
			dane.Message = notValidatedMessage
		}
		return
	}

	if !dane.DNSSECValidated && len(dane.AdvertisedFor) > 0 {
		dane.Issues = appendUniqueIssue(dane.Issues, notValidatedIssue)
		if dane.Status == "warn" && dane.MXCovered && dane.SyntaxOK {
			dane.Message = notValidatedMessage
		} else if dane.Status != "info" {
			dane.Status = "warn"
			if dane.Message == "" || strings.Contains(dane.Message, "pending DNSSEC") {
				dane.Message = notValidatedMessage
			}
		}
	}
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
