package assessor

import (
	"math"
	"strings"

	"seclens/internal/assessor/rfc6376"
	"seclens/internal/assessor/rfc7505"
	"seclens/internal/report"
)

// Per-check maximum point values (SSOT for scoring).
const (
	MaxPointsSPF    = 20
	MaxPointsDMARC  = 25
	MaxPointsDKIM   = 10
	MaxPointsMTASTS = 15
	MaxPointsTLSRPT = 10
	MaxPointsDANE   = 10
	MaxPointsDNSSEC = 10

	// Null MX profile raw point buckets (sum = 100 when DNSSEC applicable).
	MaxPointsNullMXRecord = 25
	MaxPointsNullMXSPF    = 25
	MaxPointsNullMXDMARC  = 35
	MaxPointsNullMXDNSSEC = 15

	// Redistributed when TLD does not support DNSSEC (+5 each from DNSSEC bucket).
	MaxPointsNullMXRecordNoDNSSEC = 30
	MaxPointsNullMXSPFNoDNSSEC    = 30
	MaxPointsNullMXDMARCNoDNSSEC  = 40

	// MaxSPFLookupTerms is the RFC 7208 §4.6.4 limit on DNS-querying terms
	// (include, a, mx, ptr, exists, redirect) across the whole record tree.
	// Above it every conforming receiver returns PermError.
	MaxSPFLookupTerms = 10

	// PointsDMARCSPNone is deducted when p=reject or p=quarantine and sp=none.
	// RFC 7489 applies p= to subdomains when sp= is absent. Explicit sp=none
	// leaves every subdomain unenforced while the organizational name enforces.
	// Five points records that hole. The apex policy is still enforcing, so this
	// is not a full DMARC failure. The same five points come off the mail
	// bucket and the no-mail reject bucket. The result is never below 0.
	PointsDMARCSPNone = 5
)

const dnssecNotApplicableMessage = "DNSSEC not applicable (TLD does not support DNSSEC)"

// effectiveProfile returns the scoring profile, inferring from MX records for legacy reports.
func effectiveProfile(r report.Report) string {
	switch r.Profile {
	case ProfileMail, ProfileNullMX, ProfileNoMX, ProfileNXDOMAIN:
		return r.Profile
	}
	// Prefer explicit MX set when present.
	if len(r.MXs) > 0 {
		return ProfileFromMXs(r.MXs)
	}
	if r.HasNullMX {
		return ProfileNullMX
	}
	// Explicit mail-enabled with empty MXs is inconsistent; trust the flag for legacy.
	if r.IsMailEnabled {
		return ProfileMail
	}
	// Empty MXs and not mail-enabled → no_mx.
	// Do not promote leftover DKIM/MTASTS/DANE objects to mail (stale fields of an older report).
	return ProfileNoMX
}

// nullMXDNSSECApplicable reports whether the DNSSEC bucket applies for null_mx scoring.
func nullMXDNSSECApplicable(d *report.DNSSECResult) bool {
	if d == nil {
		return true
	}
	if d.Message == dnssecNotApplicableMessage {
		return false
	}
	return true
}

// PopulateCheckScores sets EarnedPoints and MaxPoints on each sub-result using the
// same rules as ComputeScore. Call after checks complete (and when re-scoring a stored report).
func PopulateCheckScores(r *report.Report) {
	if r == nil {
		return
	}
	if IsNoMailProfile(*r) {
		populateNullMXCheckScores(r)
		return
	}
	if r.SPF != nil {
		r.SPF.EarnedPoints, r.SPF.MaxPoints = scoreSPF(r.SPF)
	}
	if r.DMARC != nil {
		r.DMARC.EarnedPoints, r.DMARC.MaxPoints = scoreDMARC(r.DMARC)
	}
	if r.DKIM != nil {
		r.DKIM.EarnedPoints, r.DKIM.MaxPoints = scoreDKIM(r.DKIM)
	}
	if r.MTASTS != nil {
		r.MTASTS.EarnedPoints, r.MTASTS.MaxPoints = scoreMTASTS(r.MTASTS)
	}
	if r.TLSRPT != nil {
		r.TLSRPT.EarnedPoints, r.TLSRPT.MaxPoints = scoreTLSRPT(r.TLSRPT)
	}
	if r.DANE != nil {
		r.DANE.EarnedPoints, r.DANE.MaxPoints = scoreDANE(r.DANE)
	}
	if r.DNSSEC != nil {
		r.DNSSEC.EarnedPoints, r.DNSSEC.MaxPoints = scoreDNSSEC(r.DNSSEC)
	}
}

func populateNullMXCheckScores(r *report.Report) {
	tldSupported := nullMXDNSSECApplicable(r.DNSSEC)

	nullMXMax := MaxPointsNullMXRecord
	spfMax := MaxPointsNullMXSPF
	dmarcMax := MaxPointsNullMXDMARC
	dnssecMax := MaxPointsNullMXDNSSEC
	if !tldSupported {
		nullMXMax = MaxPointsNullMXRecordNoDNSSEC
		spfMax = MaxPointsNullMXSPFNoDNSSEC
		dmarcMax = MaxPointsNullMXDMARCNoDNSSEC
		dnssecMax = 0
	}

	if r.NullMX != nil {
		r.NullMX.EarnedPoints, r.NullMX.MaxPoints = rfc7505.ScoreNullMXRecord(r.MXs, nullMXMax)
	}
	if r.SPF != nil {
		r.SPF.EarnedPoints, r.SPF.MaxPoints = scoreSPFStrictNullMX(r.SPF, spfMax)
	}
	if r.DMARC != nil {
		r.DMARC.EarnedPoints, r.DMARC.MaxPoints = scoreDMARCNullMX(r.DMARC, dmarcMax)
	}
	if r.DNSSEC != nil {
		r.DNSSEC.EarnedPoints, r.DNSSEC.MaxPoints = scoreDNSSECNullMX(r.DNSSEC, dnssecMax, tldSupported)
	}
}

// ComputeApplicableMax returns the maximum score achievable for this domain's profile.
// Both profiles always sum to 100 applicable raw points.
func ComputeApplicableMax(r report.Report) int {
	_ = effectiveProfile(r)
	return 100
}

// ComputeScore calculates the normalized 0–100 score from individual check results
// without performing any new network operations.
func ComputeScore(r report.Report) int {
	var earned int
	if IsNoMailProfile(r) {
		earned = scoreNullMXProfile(r)
	} else {
		earned = scoreMailProfile(r)
	}
	return normalizeScore(earned, ComputeApplicableMax(r))
}

func normalizeScore(earned, applicableMax int) int {
	if applicableMax <= 0 {
		return 0
	}
	score := int(math.Round(float64(earned) / float64(applicableMax) * 100))
	if score > 100 {
		score = 100
	}
	return score
}

func scoreMailProfile(r report.Report) int {
	score := 0
	if r.SPF != nil {
		earned, _ := scoreSPF(r.SPF)
		score += earned
	}
	if r.DMARC != nil {
		earned, _ := scoreDMARC(r.DMARC)
		score += earned
	}
	if r.MTASTS != nil {
		earned, _ := scoreMTASTS(r.MTASTS)
		score += earned
	}
	if r.DNSSEC != nil {
		earned, _ := scoreDNSSEC(r.DNSSEC)
		score += earned
	}
	if r.DKIM != nil {
		earned, _ := scoreDKIM(r.DKIM)
		score += earned
	}
	if r.DANE != nil {
		earned, _ := scoreDANE(r.DANE)
		score += earned
	}
	if r.TLSRPT != nil {
		earned, _ := scoreTLSRPT(r.TLSRPT)
		score += earned
	}
	return score
}

func scoreNullMXProfile(r report.Report) int {
	tldSupported := nullMXDNSSECApplicable(r.DNSSEC)

	nullMXMax := MaxPointsNullMXRecord
	spfMax := MaxPointsNullMXSPF
	dmarcMax := MaxPointsNullMXDMARC
	dnssecMax := MaxPointsNullMXDNSSEC
	if !tldSupported {
		nullMXMax = MaxPointsNullMXRecordNoDNSSEC
		spfMax = MaxPointsNullMXSPFNoDNSSEC
		dmarcMax = MaxPointsNullMXDMARCNoDNSSEC
		dnssecMax = 0
	}

	score := 0
	earned, _ := rfc7505.ScoreNullMXRecord(r.MXs, nullMXMax)
	score += earned
	if r.SPF != nil {
		earned, _ := scoreSPFStrictNullMX(r.SPF, spfMax)
		score += earned
	}
	if r.DMARC != nil {
		earned, _ := scoreDMARCNullMX(r.DMARC, dmarcMax)
		score += earned
	}
	if r.DNSSEC != nil {
		earned, _ := scoreDNSSECNullMX(r.DNSSEC, dnssecMax, tldSupported)
		score += earned
	}
	return score
}

func scoreSPFStrictNullMX(spf *report.SPFResult, max int) (earned, maxOut int) {
	if spf != nil && spf.Present && rfc7505.IsStrictNullMXSPF(spf.Raw) {
		return max, max
	}
	return 0, max
}

func scoreDMARCNullMX(dmarc *report.DMARCResult, max int) (earned, maxOut int) {
	if dmarc != nil && dmarc.SyntaxOK && dmarc.Policy == "reject" {
		return deductSPNone(max, dmarc), max
	}
	return 0, max
}

func scoreDNSSECNullMX(dnssec *report.DNSSECResult, max int, applicable bool) (earned, maxOut int) {
	if !applicable || max == 0 {
		return 0, 0
	}
	return dnssecEarnedPoints(dnssec, max), max
}

// spfHasSyntaxPermError reports RFC 7208 syntax PermErrors that forfeit all SPF points.
func spfHasSyntaxPermError(spf *report.SPFResult) bool {
	if spf == nil {
		return false
	}
	for _, iss := range spf.Issues {
		l := strings.ToLower(iss)
		switch {
		case strings.Contains(l, "invalid ip4"),
			strings.Contains(l, "invalid ip6"),
			strings.Contains(l, "invalid include domain-spec"),
			strings.Contains(l, "invalid redirect domain-spec"),
			strings.Contains(l, "does not start with v=spf1"),
			strings.Contains(l, "empty spf record"),
			strings.Contains(l, "multiple redirect= modifiers"),
			strings.Contains(l, "multiple 'all' mechanisms"):
			return true
		}
	}
	if spf.Message == "Invalid SPF (wrong version/start)" || spf.Message == "Empty SPF record" {
		return true
	}
	return false
}

// SPF points: publish + policy tier (-all/~all) + evaluation (see scoring_status_matrix_test).
// The evaluation points need the whole record tree to stay within MaxSPFLookupTerms
// and to evaluate without PermError (every include/redirect target publishes SPF).
// The count is the tree total. A redirect hop and the terms before it count too.
func scoreSPF(spf *report.SPFResult) (earned, max int) {
	max = MaxPointsSPF
	if spf == nil || spf.Unmeasured || !spf.Present {
		return 0, max
	}
	if spfHasSyntaxPermError(spf) {
		return 0, max
	}
	earned += 5
	switch spf.AllQualifier {
	case "-":
		earned += 10
	case "~":
		if spf.Status != "fail" {
			earned += 5
		}
	}
	if spf.LookupCount <= MaxSPFLookupTerms && !spf.PermError {
		earned += 5
	}
	return earned, max
}

// DMARC points from the applied policy. Invalid syntax scores 0.
// p=reject or p=quarantine with sp=none deducts PointsDMARCSPNone, floored at 0.
// pct does not change points. Null-MX uses scoreDMARCNullMX.
func scoreDMARC(dmarc *report.DMARCResult) (earned, max int) {
	max = MaxPointsDMARC
	if dmarc == nil || dmarc.Unmeasured || !dmarc.SyntaxOK {
		return 0, max
	}
	var base int
	switch dmarc.Policy {
	case "reject":
		base = 25
	case "quarantine":
		base = 15
	default:
		return 0, max
	}
	return deductSPNone(base, dmarc), max
}

func deductSPNone(earned int, dmarc *report.DMARCResult) int {
	if dmarc == nil || dmarc.SubPolicy != "none" {
		return earned
	}
	if dmarc.Policy != "reject" && dmarc.Policy != "quarantine" {
		return earned
	}
	earned -= PointsDMARCSPNone
	if earned < 0 {
		return 0
	}
	return earned
}

// DKIM: 10 only if at least one key meets rfc6376.KeyScores (active ed25519, or active RSA of at least 1024 bits).
// 0 if no selectors, wildcard, or every discovered key fails that rule. ENT subtree alone does not score.
func scoreDKIM(dkim *report.DKIMResult) (earned, max int) {
	max = MaxPointsDKIM
	if dkim == nil || dkim.Unmeasured || len(dkim.SelectorsFound) == 0 || dkim.WildcardDetected {
		return 0, max
	}
	for _, k := range dkim.Keys {
		if rfc6376.KeyScores(k) {
			return max, max
		}
	}
	return 0, max
}

// MTA-STS tier: 0 (absent or fail) / 5 (DNS) / 10 (policy body) / 15 (full pass).
func scoreMTASTS(mtasts *report.MTASTSResult) (earned, max int) {
	max = MaxPointsMTASTS
	if mtasts == nil || mtasts.Unmeasured || !mtasts.DNSAdvertised || mtasts.Status == "fail" {
		return 0, max
	}
	if mtasts.Status == "pass" {
		return 15, max
	}
	if mtasts.PolicyFetched {
		return 10, max
	}
	return 5, max
}

// scoreTLSRPT awards tiered points (max MaxPointsTLSRPT) per RFC 8460 assessor scope:
// - 0 if no DNS advertisement
// - 5 if TXT present only (no valid rua)
// - 10 only for Status=="pass" (≥1 valid mailto:/https: rua URI)
func scoreTLSRPT(tlsrpt *report.TLSRPTResult) (earned, max int) {
	max = MaxPointsTLSRPT
	if tlsrpt == nil || tlsrpt.Unmeasured || !tlsrpt.Present || !tlsrpt.SyntaxOK {
		return 0, max
	}
	if tlsrpt.Status == "pass" {
		return 10, max
	}
	return 5, max
}

// scoreDANE awards tiered DANE points:
//   - 0 when no TLSA is advertised, when no TLSA answer was DNSSEC-validated
//     (DANE then applies to no host, RFC 7672 §2.2), or when live
//     DNSSEC-validated TLSA does not match
//   - 5 when TLSA is present and validated for any MX host
//   - 10 when all MX hosts are covered, syntax is OK, and DNSSECValidated
//     (mail domain and every TLSA answer validated; set post-enrich)
//
// A result without per-host AD information (TLSAADChecked false: a report from
// before that field, or a resolver without AD) keeps 5 for any advertised TLSA.
func scoreDANE(dane *report.DANEResult) (earned, max int) {
	max = MaxPointsDANE
	if dane == nil || dane.Unmeasured || len(dane.AdvertisedFor) == 0 || dane.LiveBreaksDelivery() {
		return 0, max
	}
	if dane.TLSAADChecked && len(dane.SecureFor) == 0 {
		return 0, max
	}
	if dane.MXCovered && dane.SyntaxOK && dane.DNSSECValidated {
		return max, max
	}
	return max / 2, max
}

func dnssecFullyValidated(dnssec *report.DNSSECResult) bool {
	return dnssec.FullyValidated()
}

func dnssecEarnedPoints(dnssec *report.DNSSECResult, max int) int {
	if dnssec == nil || dnssec.Unmeasured || dnssec.ValidationFailed || !dnssec.TLDSupported || dnssec.InsecureOnly {
		return 0
	}
	if dnssecFullyValidated(dnssec) {
		return max
	}
	if dnssec.DSPresent && dnssec.SyntaxOK {
		return max / 2
	}
	return 0
}

// UnmeasuredChecks names the scored checks of the report's profile that could not
// be measured (DNS failure or timeout). A report with any of them has no score:
// counting an unknown as absent would state something that was not observed.
func UnmeasuredChecks(r report.Report) []string {
	var out []string
	add := func(name string, unmeasured bool) {
		if unmeasured {
			out = append(out, name)
		}
	}
	add("SPF", r.SPF != nil && r.SPF.Unmeasured)
	add("DMARC", r.DMARC != nil && r.DMARC.Unmeasured)
	add("DNSSEC", r.DNSSEC != nil && r.DNSSEC.Unmeasured)
	if IsNoMailProfile(r) {
		return out
	}
	add("DKIM", r.DKIM != nil && r.DKIM.Unmeasured)
	add("MTA-STS", r.MTASTS != nil && r.MTASTS.Unmeasured)
	add("TLS-RPT", r.TLSRPT != nil && r.TLSRPT.Unmeasured)
	add("DANE", r.DANE != nil && r.DANE.Unmeasured)
	return out
}

// scoreDNSSEC awards half points for DS only and full points for DS+DNSKEY+resolver AD.
// SecLens does not perform its own cryptographic chain validation and opens no DNS TCP.
func scoreDNSSEC(dnssec *report.DNSSECResult) (earned, max int) {
	max = MaxPointsDNSSEC
	return dnssecEarnedPoints(dnssec, max), max
}
