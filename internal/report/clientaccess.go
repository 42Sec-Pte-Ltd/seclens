package report

import (
	"fmt"
	"io"
	"strings"
)

// ClientAccessResult is the unscored SRV service discovery for mail clients
// (RFC 6186, RFC 8314). It never changes the score.
type ClientAccessResult struct {
	Status   string // pass, warn, fail, or info
	Message  string
	Services []SRVService

	Findings    []string
	MessageRef  *CopyRef  `json:"messageRef,omitempty"`
	FindingRefs []CopyRef `json:"findingRefs,omitempty"`
}

// SRVService is one service label and the SRV RRset found there.
// The collector always queries the same labels (submission, submissions, imap,
// imaps, pop3, pop3s, jmap, autodiscover) and lists, in that order, only the
// ones that publish records. Records are ordered by priority, then weight
// (highest first), port, target, and capped per service.
type SRVService struct {
	Service     string // submission, submissions, imap, imaps, pop3, pop3s, jmap, autodiscover
	Name        string // owner name queried, for example _imaps._tcp.example.com
	ImplicitTLS bool   // the service label means TLS from the first byte
	Offered     bool   // at least one record names a usable target
	NotOffered  bool   // a single record with target "." (service explicitly not available)
	Records     []SRVRecord
}

// SRVRecord is one parsed SRV resource record (RFC 2782).
type SRVRecord struct {
	Priority uint16
	Weight   uint16
	Port     uint16
	Target   string
}

func (x *ClientAccessResult) printText(w io.Writer) {
	if x == nil {
		return
	}
	var details []string
	for _, s := range x.Services {
		switch {
		case s.NotOffered:
			details = append(details, fmt.Sprintf("%s: not offered (target \".\")", s.Name))
		case len(s.Records) > 0:
			parts := make([]string, len(s.Records))
			for i, r := range s.Records {
				parts[i] = fmt.Sprintf("%s:%d (prio %d, weight %d)", r.Target, r.Port, r.Priority, r.Weight)
			}
			details = append(details, fmt.Sprintf("%s: %s", s.Name, strings.Join(parts, ", ")))
		}
	}
	printInfoSection(w, "Mail client access", x.Status, x.Message, details, x.Findings)
}
