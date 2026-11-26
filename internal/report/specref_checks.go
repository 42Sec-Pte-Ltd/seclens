package report

// bimiDraft is the Internet-Draft that BIMI is assessed against. It has no
// RFC number, so it is cited at document level only.
const bimiDraft = "draft-brand-indicators-for-message-identification"

// checkSpecs maps a scored or informational check to the documents behind it.
type checkSpecs struct {
	name    string
	present func(*Report) bool
	specs   []SpecRef
}

// checkTable covers the built-in checks. Collectors declare their own specs in
// collectorCopies and only need an entry in collectorPresence.
var checkTable = []checkSpecs{
	{"NullMX", func(r *Report) bool { return r.NullMX != nil }, []SpecRef{RFC(7505, "")}},
	{"SPF", func(r *Report) bool { return r.SPF != nil }, []SpecRef{RFC(7208, "")}},
	// The repository implements the RFC 9989 policy discovery and keeps RFC 7489 for the tag semantics.
	{"DMARC", func(r *Report) bool { return r.DMARC != nil }, []SpecRef{RFC(9989, ""), RFC(7489, "")}},
	{"DKIM", func(r *Report) bool { return r.DKIM != nil }, []SpecRef{RFC(6376, ""), RFC(8301, ""), RFC(8463, "")}},
	{"MTASTS", func(r *Report) bool { return r.MTASTS != nil }, []SpecRef{RFC(8461, "")}},
	{"TLSRPT", func(r *Report) bool { return r.TLSRPT != nil }, []SpecRef{RFC(8460, "")}},
	{"DANE", func(r *Report) bool { return r.DANE != nil }, []SpecRef{RFC(7672, ""), RFC(6698, ""), RFC(7671, "")}},
	{"DNSSEC", func(r *Report) bool { return r.DNSSEC != nil }, []SpecRef{RFC(4033, ""), RFC(4034, ""), RFC(4035, ""), RFC(9906, "")}},
	{"BIMI", func(r *Report) bool { return r.BIMI != nil }, []SpecRef{Draft(bimiDraft)}},
}

// collectorPresence maps the check name of a collectorCopy to the Report field
// being non-nil. A test fails when a collectorCopies entry is missing here.
var collectorPresence = map[string]func(*Report) bool{
	"CAA":                func(r *Report) bool { return r.CAA != nil },
	"ClientAccess":       func(r *Report) bool { return r.ClientAccess != nil },
	"MXHygiene":          func(r *Report) bool { return r.MXHygiene != nil },
	"DNSSECDetail":       func(r *Report) bool { return r.DNSSECDetail != nil },
	"ReportDestinations": func(r *Report) bool { return r.ReportDestinations != nil },
	"Providers":          func(r *Report) bool { return r.Providers != nil },
}
