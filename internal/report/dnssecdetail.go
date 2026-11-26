package report

import (
	"fmt"
	"io"
	"strings"
)

// DNSSECDetailResult is the unscored inventory of a signed zone: keys, the
// DS to DNSKEY link, denial-of-existence parameters, and CDS/CDNSKEY signals.
// It never changes the score. The scored DNSSEC check is DNSSECResult.
type DNSSECDetailResult struct {
	Status  string // pass, warn, fail, or info
	Message string
	Keys    []DNSKEYInfo
	// DSKeyTags are the key tags the parent DS RRset refers to.
	DSKeyTags []int
	// DSMatchesKey is "yes", "no", or "unknown". "no" means no DS key tag and
	// algorithm pair matches a published DNSKEY.
	DSMatchesKey string
	// Denial is "nsec", "nsec3", or "unknown".
	Denial  string
	NSEC3   *NSEC3Info
	CDS     []string // raw CDS RDATA
	CDNSKEY []string // raw CDNSKEY RDATA

	Findings    []string
	MessageRef  *CopyRef  `json:"messageRef,omitempty"`
	FindingRefs []CopyRef `json:"findingRefs,omitempty"`
}

// DNSKEYInfo is one published DNSKEY.
type DNSKEYInfo struct {
	Flags         uint16
	Role          string // KSK, ZSK, or other
	Algorithm     uint8
	AlgorithmName string
	Bits          int // key size in bits, 0 when not measured
	KeyTag        int
	Revoked       bool
}

// NSEC3Info is the NSEC3PARAM record of the zone (RFC 5155).
type NSEC3Info struct {
	HashAlgorithm uint8
	Flags         uint8
	Iterations    uint16
	SaltLength    int // bytes
}

func (x *DNSSECDetailResult) printText(w io.Writer) {
	if x == nil {
		return
	}
	var details []string
	for _, k := range x.Keys {
		line := fmt.Sprintf("DNSKEY %s tag %d, %s", k.Role, k.KeyTag, k.AlgorithmName)
		if k.Bits > 0 {
			line += fmt.Sprintf(", %d bits", k.Bits)
		}
		if k.Revoked {
			line += ", revoked"
		}
		details = append(details, line)
	}
	if len(x.DSKeyTags) > 0 {
		tags := make([]string, len(x.DSKeyTags))
		for i, t := range x.DSKeyTags {
			tags[i] = fmt.Sprint(t)
		}
		details = append(details, fmt.Sprintf("DS key tags: %s (match a DNSKEY: %s)", strings.Join(tags, ", "), x.DSMatchesKey))
	}
	if x.Denial != "" && x.Denial != "unknown" || x.NSEC3 != nil {
		line := "Denial of existence: " + x.Denial
		if n := x.NSEC3; n != nil {
			line += fmt.Sprintf(" (hash %d, flags %d, iterations %d, salt %d bytes)", n.HashAlgorithm, n.Flags, n.Iterations, n.SaltLength)
		}
		details = append(details, line)
	}
	if len(x.CDS) > 0 {
		details = append(details, fmt.Sprintf("CDS records: %d", len(x.CDS)))
	}
	if len(x.CDNSKEY) > 0 {
		details = append(details, fmt.Sprintf("CDNSKEY records: %d", len(x.CDNSKEY)))
	}
	printInfoSection(w, "DNSSEC detail", x.Status, x.Message, details, x.Findings)
}
