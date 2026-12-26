package assessor

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"seclens/internal/assessor/dnsask"
	"seclens/internal/assessor/rfc7505"
	"seclens/internal/report"
)

const (
	// dohHedgeDelay is how long one provider may stay silent before the next one
	// is asked too.
	dohHedgeDelay      = time.Second
	dohRetryPause      = 120 * time.Millisecond
	dohMaxConnsPerHost = 64
	dohTLSSessionCache = 256

	// dohQueryBudget bounds one logical query across all providers and retries.
	// The per-request HTTP timeout is 6 s, so the budget leaves room for one retry
	// after a timed-out attempt and no more.
	dohQueryBudget = 8 * time.Second
)

// DNS RCODEs the assessor distinguishes (RFC 1035 §4.1.1).
const (
	rcodeNoError  = 0
	rcodeServFail = 2
	rcodeNXDomain = 3
)

// RCodeError is a DNS answer that is neither NOERROR nor NXDOMAIN.
// RFC 7208 §4.4 treats such an answer as a temporary error, not as "no record".
type RCodeError struct {
	Name  string
	QType uint16
	RCode int
}

func (e *RCodeError) Error() string {
	return fmt.Sprintf("dns rcode %d (%s) for %s type %d", e.RCode, rcodeName(e.RCode), e.Name, e.QType)
}

func rcodeName(rcode int) string {
	switch rcode {
	case 0:
		return "NOERROR"
	case 1:
		return "FORMERR"
	case 2:
		return "SERVFAIL"
	case 3:
		return "NXDOMAIN"
	case 4:
		return "NOTIMP"
	case 5:
		return "REFUSED"
	default:
		return "RCODE" + fmt.Sprint(rcode)
	}
}

// rcodeFailed reports an RCODE that says nothing about whether the record exists.
func rcodeFailed(rcode int) bool {
	return rcode != rcodeNoError && rcode != rcodeNXDomain
}

// DoH provider base URLs (JSON API)
var dohProviders = map[string]string{
	"cloudflare": "https://cloudflare-dns.com/dns-query",
	"google":     "https://dns.google/resolve",
	"quad9":      "https://dns.quad9.net/dns-query",
}

// DoHResponse is the minimal JSON shape returned by Cloudflare/Google/Quad9 JSON DoH.
type DoHResponse struct {
	Status int  `json:"Status"`
	AD     bool `json:"AD"`
	Answer []struct {
		Name string `json:"name"`
		Type int    `json:"type"`
		TTL  int    `json:"TTL"`
		Data string `json:"data"`
	} `json:"Answer"`
	// Authority carries the SOA of a negative answer, which bounds its caching.
	Authority []dohRecord `json:"Authority"`
	Comment   dohComment  `json:"Comment,omitempty"`
	size      int         // length of the JSON body
}

type dohRecord struct {
	Name string `json:"name"`
	Type int    `json:"type"`
	TTL  int    `json:"TTL"`
	Data string `json:"data"`
}

// dohComment is the informational Comment member of a JSON DoH answer.
// Cloudflare sends an array of strings, Google sends one string. Either form,
// or any other JSON value, must leave the rest of the answer usable.
type dohComment []string

func (c *dohComment) UnmarshalJSON(b []byte) error {
	*c = nil
	b = bytes.TrimSpace(b)
	if len(b) == 0 {
		return nil
	}
	switch b[0] {
	case '"':
		var one string
		if err := json.Unmarshal(b, &one); err == nil && one != "" {
			*c = dohComment{one}
		}
	case '[':
		var many []string
		if err := json.Unmarshal(b, &many); err == nil {
			*c = many
		}
	}
	return nil
}

// RR is a generic resource record result (used for DS, TLSA, etc.).
type RR struct {
	Name string
	Type uint16
	Data string
	TTL  int
}

// QueryResult carries DNS answers plus DoH metadata (RFC 4035 AD bit, RCODE).
// Status is the RCODE. Callers must check Failed before reading an empty RRs as
// "no record": SERVFAIL and the other failure RCODEs also arrive with no RRs.
type QueryResult struct {
	RRs           []RR
	AD            bool
	Status        int
	ADUnavailable bool
	// Detail is the resolver's own comment on a failed answer, for example an
	// Extended DNS Error text. Empty on NOERROR and NXDOMAIN.
	Detail string
	// NoAlias is set when the answer carried no CNAME. A recursive resolver returns
	// the alias also when its target has no such record (RFC 2308 §2).
	NoAlias bool
}

// Failed reports an RCODE other than NOERROR and NXDOMAIN.
func (q QueryResult) Failed() bool { return rcodeFailed(q.Status) }

// DoHClient is JSON-DoH (stdlib only). One provider answers a question; the others
// are asked when it fails or is slow, or when a check wants a second opinion (see
// package dnsask).
type DoHClient struct {
	baseURLs   []string
	HTTPClient *http.Client
	// retryCount: extra attempts on transient network/5xx/decode errors (default 0).
	retryCount int
	// queryBudget overrides dohQueryBudget when positive (tests).
	queryBudget time.Duration
	// hedgeDelay overrides dohHedgeDelay when positive (tests).
	hedgeDelay time.Duration
	health     providerHealth
	// cache holds answers shared between assessments; nil shares nothing.
	cache *dnsCache
}

// NewDoHClient returns a client for the named provider(s) (cloudflare, google, quad9).
// Accepts a comma-separated pool ("cloudflare,google"), asked in this order.
// Unknown/empty input falls back to the cloudflare+google pool.
func NewDoHClient(provider string) *DoHClient {
	var urls []string
	seen := map[string]bool{}
	for _, part := range strings.Split(provider, ",") {
		p := strings.ToLower(strings.TrimSpace(part))
		if base, ok := dohProviders[p]; ok && !seen[base] {
			urls = append(urls, base)
			seen[base] = true
		}
	}
	if len(urls) == 0 {
		urls = []string{dohProviders["cloudflare"], dohProviders["google"]}
	}
	return &DoHClient{
		baseURLs: urls,
		cache:    newDNSCache(),
		HTTPClient: &http.Client{
			Timeout: 6 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
			Transport: &http.Transport{
				// No Proxy: do not honor HTTP_PROXY (SSRF).
				Proxy: nil,
				// Answers are a few hundred bytes; gzip would only cost CPU.
				DisableCompression: true,
				DialContext: (&net.Dialer{
					Timeout:   5 * time.Second,
					KeepAlive: 30 * time.Second,
				}).DialContext,
				ForceAttemptHTTP2:     true,
				MaxIdleConns:          1024,
				MaxIdleConnsPerHost:   dohMaxConnsPerHost,
				MaxConnsPerHost:       dohMaxConnsPerHost,
				IdleConnTimeout:       90 * time.Second,
				TLSHandshakeTimeout:   10 * time.Second,
				ExpectContinueTimeout: 1 * time.Second,
				TLSClientConfig: &tls.Config{
					NextProtos:         []string{"h2", "http/1.1"},
					ClientSessionCache: tls.NewLRUClientSessionCache(dohTLSSessionCache),
				},
			},
		},
		retryCount: 2, // two retries (total 3 attempts) on transient DoH flakes (http errors, timeouts, decode) — fixes flaky include lookups like spf.smtp2go.com seen in reports
	}
}

// doOneQueryAttempt performs exactly one DoH GET+JSON request (no retry inside).
// Returns the decoded response, plus the raw JSON body when the trace of ctx keeps it.
func (c *DoHClient) doOneQueryAttempt(ctx context.Context, baseURL, name string, qtype uint16) (*DoHResponse, []byte, error) {
	qname := strings.TrimSuffix(name, ".")
	u := baseURL + "?name=" + url.QueryEscape(qname) + "&type=" + strconv.Itoa(int(qtype))

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, nil, err
	}
	req.Header.Set("Accept", "application/dns-json")
	req.Header.Set("User-Agent", "seclens/0.1 (+https://github.com/42Sec-Pte-Ltd/seclens; email-security-assessor)")

	resp, err := c.HTTPClient.Do(req)
	if err != nil {
		return nil, nil, fmt.Errorf("doh http: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return nil, nil, fmt.Errorf("doh status %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}

	buf := dohBodies.Get().(*bytes.Buffer)
	defer func() {
		if buf.Cap() <= 64<<10 {
			buf.Reset()
			dohBodies.Put(buf)
		}
	}()
	if _, err := buf.ReadFrom(io.LimitReader(resp.Body, 2<<20)); err != nil {
		return nil, nil, fmt.Errorf("doh read: %w", err)
	}
	var dr DoHResponse
	if err := json.Unmarshal(buf.Bytes(), &dr); err != nil {
		return nil, nil, fmt.Errorf("doh decode: %w", err)
	}
	dr.size = buf.Len()
	// The buffer is reused; only a trace with raw bodies keeps a copy.
	var raw []byte
	if dnsTraceFrom(ctx).wantsRaw() {
		raw = bytes.Clone(buf.Bytes())
	}
	return &dr, raw, nil
}

// dohBodies holds read buffers for DoH answers.
var dohBodies = sync.Pool{New: func() any { return new(bytes.Buffer) }}

// providerNameForURL maps a base URL back to its provider name (falls back to the URL).
func providerNameForURL(base string) string {
	for name, u := range dohProviders {
		if u == base {
			return name
		}
	}
	return base
}

// dohResponseRank orders responses by usefulness for best-result selection:
// NOERROR with answers > NOERROR empty > NXDOMAIN > other RCODEs (SERVFAIL etc.).
func dohResponseRank(dr *DoHResponse) int {
	switch {
	case dr == nil:
		return 0
	case dr.Status == 0 && len(dr.Answer) > 0:
		return 4
	case dr.Status == 0:
		return 3
	case dr.Status == 3:
		return 2
	default:
		return 1
	}
}

// betterDoHResponse reports whether a beats b. Ties are broken by answer count,
// then by the AD (DNSSEC-validated) bit; otherwise the earlier provider wins.
func betterDoHResponse(a, b *DoHResponse) bool {
	ra, rb := dohResponseRank(a), dohResponseRank(b)
	if ra != rb {
		return ra > rb
	}
	if a == nil || b == nil {
		return false
	}
	if len(a.Answer) != len(b.Answer) {
		return len(a.Answer) > len(b.Answer)
	}
	return a.AD && !b.AD
}

func dohAnswerHasQType(dr *DoHResponse, qtype uint16) bool {
	if dr == nil {
		return false
	}
	want := int(qtype)
	for i := range dr.Answer {
		if dr.Answer[i].Type == want {
			return true
		}
	}
	return false
}

// preferDoHResponse reports whether a should replace b for this query.
// A response that contains the queried type beats one that does not.
// Two complete answers, or two incomplete ones, stay on betterDoHResponse.
func preferDoHResponse(a, b *DoHResponse, qtype uint16) bool {
	aHas := dohAnswerHasQType(a, qtype)
	bHas := dohAnswerHasQType(b, qtype)
	if aHas != bHas {
		return aHas
	}
	return betterDoHResponse(a, b)
}

// concatTXTSegments takes the raw "data" value from a DoH TXT answer
// (which for long records is often multiple quoted character-strings in
// presentation form, e.g. "v=DKIM1;...part1" "part2...") and returns the
// single properly concatenated string per RFC 1035 §3.3.14 and RFC 7208 §3.3.
// Adjacent strings are joined with no separator or added whitespace.
// If the data has no quotes (some providers return decoded), we fall back to
// trimming outer quotes while preserving internal spaces (for SPF/DMARC etc.).
func concatTXTSegments(data string) string {
	data = strings.TrimSpace(data)
	if data == "" {
		return ""
	}
	// No quote chars present: treat as (mostly) already decoded single value.
	// Preserve internal spaces; only strip any surrounding quotes like before.
	if !strings.Contains(data, `"`) {
		return strings.Trim(data, `"`)
	}
	// Has quotes: extract content strictly between "..." pairs and concatenate.
	var b strings.Builder
	i := 0
	for i < len(data) {
		if data[i] == '"' {
			i++
			start := i
			for i < len(data) && data[i] != '"' {
				i++
			}
			b.WriteString(data[start:i])
			if i < len(data) && data[i] == '"' {
				i++
			}
			// Skip whitespace that separates this segment from the next quoted one
			for i < len(data) && (data[i] == ' ' || data[i] == '\t' || data[i] == '\n' || data[i] == '\r') {
				i++
			}
			continue
		}
		// Non-quote char outside a quoted segment (uncommon); copy through
		b.WriteByte(data[i])
		i++
	}
	return b.String()
}

// LookupTXT returns all TXT record strings for the name (type 16).
// Multi-string TXT records (common for long DKIM/SPF keys) are concatenated
// into a single contiguous value with no extra characters (RFC compliant).
// Returns empty slice (no error) when the name exists but has no TXT records
// and on NXDOMAIN. Any other RCODE is an *RCodeError.
func (c *DoHClient) LookupTXT(ctx context.Context, name string) ([]string, error) {
	txts, _, err := c.LookupTXTMeta(ctx, name)
	return txts, err
}

// LookupTXTMeta returns TXT RDATA and the DNS RCODE from the DoH response.
// RCODE: 0=NOERROR, 3=NXDOMAIN, -1 on transport error / unavailable.
// Any other RCODE is returned together with an *RCodeError.
// A recursive resolver follows CNAMEs itself, so an answer that carries only the
// alias means there is no TXT behind it.
func (c *DoHClient) LookupTXTMeta(ctx context.Context, name string) ([]string, int, error) {
	name = strings.TrimSuffix(name, ".")
	dr, err := c.doQuery(ctx, name, 16)
	if err != nil {
		return nil, -1, err
	}
	if dr.Status == rcodeNXDomain {
		return nil, 3, nil
	}
	if rcodeFailed(dr.Status) {
		// SERVFAIL and the like say nothing about the record. An empty list
		// here would read as "not published".
		return nil, dr.Status, &RCodeError{Name: name, QType: 16, RCode: dr.Status}
	}
	var out []string
	for _, a := range dr.Answer {
		if a.Type == 16 {
			if d := concatTXTSegments(a.Data); d != "" {
				out = append(out, d)
			}
		}
	}
	return out, dr.Status, nil
}

// LookupMX returns MX records for the name (type 15).
// Data format from DoH is usually "10 mail.example.com." (preference + host).
// NODATA (NOERROR, no answers) is an empty MX set.
// NXDOMAIN is errMXNXDOMAIN. Transport errors and any other RCODE are errors
// so callers do not treat resolver failure as empty MX.
func (c *DoHClient) LookupMX(ctx context.Context, name string) ([]report.MXRecord, error) {
	dr, err := c.doQuery(ctx, name, 15)
	if err != nil {
		return nil, err
	}
	var answers []string
	for _, a := range dr.Answer {
		if a.Type == 15 {
			answers = append(answers, a.Data)
		}
	}
	return mxFromDoH(dr.Status, answers...)
}

// errMXNXDOMAIN is MX RCODE 3. NODATA (NOERROR, no answers) is not this error.
var errMXNXDOMAIN = errors.New("mx nxdomain")

// mxFromDoH maps a DoH MX RCODE + rdata into records.
// RCODE 3 is errMXNXDOMAIN. NOERROR with no answers is empty MX.
// Any other RCODE is an error.
func mxFromDoH(status int, answers ...string) ([]report.MXRecord, error) {
	switch status {
	case 3: // NXDOMAIN
		return nil, errMXNXDOMAIN
	case 0: // NOERROR (including NODATA)
		var out []report.MXRecord
		for _, data := range answers {
			fields := strings.Fields(data)
			if len(fields) >= 2 {
				var pref uint16
				_, _ = fmt.Sscanf(fields[0], "%d", &pref)
				host := rfc7505.NormalizeExchange(fields[1])
				out = append(out, report.MXRecord{Pref: pref, Host: host})
			}
		}
		return out, nil
	default:
		return nil, fmt.Errorf("mx doh rcode %d", status)
	}
}

// LookupRRWithMeta performs a generic query and returns RRs plus DoH AD/Status metadata.
func (c *DoHClient) LookupRRWithMeta(ctx context.Context, name string, qtype uint16) (QueryResult, error) {
	dr, err := c.doQuery(ctx, name, qtype)
	if err != nil {
		return QueryResult{}, err
	}
	noAlias := !dohAnswerHasQType(dr, 5)
	if dr.Status == 3 {
		return QueryResult{Status: dr.Status, NoAlias: noAlias}, nil
	}
	var out []RR
	for _, a := range dr.Answer {
		// Answer type already filtered against qtype (uint16); use qtype to avoid int→uint16 cast noise.
		if a.Type != int(qtype) {
			continue
		}
		var data string
		if qtype == 16 {
			data = concatTXTSegments(a.Data)
		} else {
			data = strings.Trim(a.Data, `"`)
		}
		out = append(out, RR{
			Name: a.Name,
			Type: qtype,
			Data: data,
			TTL:  a.TTL,
		})
	}
	qr := QueryResult{RRs: out, AD: dr.AD, Status: dr.Status, ADUnavailable: !c.reportsAD(), NoAlias: noAlias}
	if qr.Failed() {
		qr.Detail = strings.Join(dr.Comment, "; ")
	}
	return qr, nil
}

// LookupRR performs a generic query and returns raw RR data for the requested type.
// Useful for DS (43), TLSA (52), DNSKEY, etc.
// TXT-like data is concatenated for multi-string records.
// An RCODE other than NOERROR and NXDOMAIN is an *RCodeError.
func (c *DoHClient) LookupRR(ctx context.Context, name string, qtype uint16) ([]RR, error) {
	qr, err := c.LookupRRWithMeta(ctx, name, qtype)
	if err == nil && qr.Failed() {
		return nil, &RCodeError{Name: strings.TrimSuffix(name, "."), QType: qtype, RCode: qr.Status}
	}
	return qr.RRs, err
}

// LookupNS returns NS records (nameservers) for the name (type 2).
func (c *DoHClient) LookupNS(ctx context.Context, name string) ([]string, error) {
	dr, err := c.doQuery(ctx, name, 2)
	if err != nil {
		return nil, err
	}
	if dr.Status == rcodeNXDomain {
		return nil, nil
	}
	if rcodeFailed(dr.Status) {
		return nil, &RCodeError{Name: strings.TrimSuffix(name, "."), QType: 2, RCode: dr.Status}
	}
	var out []string
	for _, a := range dr.Answer {
		if a.Type == 2 {
			host := strings.TrimSuffix(strings.Trim(a.Data, `"`), ".")
			if host != "" {
				out = append(out, host)
			}
		}
	}
	return out, nil
}

// --- Outbound hardening: early gating, private-range guards, observability ---

// Apex scan targets only (no underscore labels); stricter than raw DNS names to limit query amplification.
var domainLabelRE = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// RFC 7208 mechanism targets may use underscore labels (_spf.google.com).
var spfMechanismLabelRE = regexp.MustCompile(`^[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?$`)

// Apex shape gate before any DNS/HTTPS work (not a full IDNA validator; punycode preferred).
func isValidDomainShape(d string) bool {
	d = strings.ToLower(strings.TrimSpace(strings.TrimSuffix(d, ".")))
	if d == "" || len(d) > 253 || strings.HasPrefix(d, ".") || strings.HasSuffix(d, ".") || strings.Contains(d, "..") {
		return false
	}
	labels := strings.Split(d, ".")
	if len(labels) < 2 {
		return false
	}
	for _, l := range labels {
		if l == "" || len(l) > 63 || !domainLabelRE.MatchString(l) {
			return false
		}
	}
	return true
}

func IsValidDomainShape(d string) bool { return isValidDomainShape(d) }

// RFC 7208 domain-spec in include/exists/redirect/exp (allows _ labels and §8 macros).
func isValidSPFMechanismDomain(d string) bool {
	d = strings.ToLower(strings.TrimSpace(strings.TrimSuffix(d, ".")))
	if d == "" || len(d) > 253 || strings.HasPrefix(d, ".") || strings.HasSuffix(d, ".") || strings.Contains(d, "..") {
		return false
	}
	labels := strings.Split(d, ".")
	if len(labels) < 1 {
		return false
	}
	for _, l := range labels {
		if l == "" || len(l) > 63 {
			return false
		}
		if strings.Contains(l, "%{") {
			if !validSPFMacroLabel(l) {
				return false
			}
			continue
		}
		if !spfMechanismLabelRE.MatchString(l) {
			return false
		}
	}
	return true
}

// validSPFMacroLabel accepts a single domain-spec label that may contain RFC 7208 macros.
func validSPFMacroLabel(label string) bool {
	for i := 0; i < len(label); {
		switch label[i] {
		case '%':
			if i+2 >= len(label) || label[i+1] != '{' {
				return false
			}
			j := i + 2
			for j < len(label) && label[j] != '}' {
				c := label[j]
				if !((c >= 'a' && c <= 'z') || c == '-' || (c >= '0' && c <= '9')) {
					return false
				}
				j++
			}
			if j >= len(label) || label[j] != '}' {
				return false
			}
			i = j + 1
		default:
			c := label[i]
			if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '-') {
				return false
			}
			i++
		}
	}
	return len(label) > 0
}

func IsValidSPFMechanismDomain(d string) bool { return isValidSPFMechanismDomain(d) }

// Optional SECLENS_DOMAIN_ALLOWLIST (comma-separated); empty = unrestricted (research default).
var domainAllowlist = loadDomainAllowlist()

func loadDomainAllowlist() []string {
	s := os.Getenv("SECLENS_DOMAIN_ALLOWLIST")
	if s == "" {
		return nil
	}
	var list []string
	for _, part := range strings.Split(s, ",") {
		p := strings.ToLower(strings.TrimSpace(part))
		if p != "" {
			list = append(list, p)
		}
	}
	return list
}

func isAllowedDomain(d string) bool {
	if len(domainAllowlist) == 0 {
		return true
	}
	d = strings.ToLower(strings.TrimSpace(strings.TrimSuffix(d, ".")))
	for _, a := range domainAllowlist {
		if d == a || strings.HasSuffix(d, "."+a) {
			return true
		}
	}
	return false
}

func IsAllowedDomain(d string) bool { return isAllowedDomain(d) }

// Resolvability is the outcome of the pre-assessment DNS gate probe.
type Resolvability int

const (
	// NotFound: every probe gave a definitive negative (NXDOMAIN or NODATA), or the name is malformed.
	NotFound Resolvability = iota
	// Resolvable: at least one probe returned an answer.
	Resolvable
	// DNSFailure: no answer, but a resolver answered with an RCODE error (SERVFAIL, REFUSED, ...).
	// The name's DNS is broken; the assessor reports that as an incomplete result.
	DNSFailure
	// LookupUnavailable: no answer and no RCODE error, but a transport error or timeout.
	// Our side or the DoH provider is down, so nothing is known about the name.
	LookupUnavailable
)

// resolvableStatus probes NS, MX, A, AAAA and TXT.
// Precedence: any answer, then any RCODE error, then any transport error, else not found.
func resolvableStatus(ctx context.Context, domain string) Resolvability {
	d := strings.ToLower(strings.TrimSpace(strings.TrimSuffix(domain, ".")))
	if d == "" || !isValidDomainShape(d) {
		return NotFound
	}

	pctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	var rcodeErr, otherErr bool
	note := func(err error) {
		if err == nil || errors.Is(err, errMXNXDOMAIN) {
			return
		}
		var rc *RCodeError
		if errors.As(err, &rc) {
			rcodeErr = true
		} else {
			otherErr = true
		}
	}

	// Traced, so that the assessment that follows can reuse the answers: a traced
	// report needs their trace entries.
	pctx, _ = withDNSTrace(withDNSMemo(pctx))
	ns, nsErr := DefaultClient.LookupNS(pctx, d)
	if nsErr == nil && len(ns) > 0 {
		return Resolvable
	}
	note(nsErr)
	mx, err := DefaultClient.LookupMX(pctx, d)
	if err == nil && len(mx) > 0 {
		return Resolvable
	}
	note(err)
	// A name that does not exist has no other records either. NS says nothing
	// about NXDOMAIN by itself, so read its RCODE, both times with a second opinion.
	if nsErr == nil && errors.Is(err, errMXNXDOMAIN) {
		sctx := dnsask.WithSecondOpinion(pctx)
		qr, qerr := DefaultClient.LookupRRWithMeta(sctx, d, 2)
		if qerr == nil && len(qr.RRs) > 0 {
			return Resolvable
		}
		mx, err = DefaultClient.LookupMX(sctx, d)
		if err == nil && len(mx) > 0 {
			return Resolvable
		}
		if qerr == nil && qr.Status == rcodeNXDomain && errors.Is(err, errMXNXDOMAIN) {
			return NotFound
		}
	}
	for _, qt := range []uint16{1, 28} {
		rrs, err := DefaultClient.LookupRR(pctx, d, qt)
		if err == nil && len(rrs) > 0 {
			return Resolvable
		}
		note(err)
	}
	txt, err := DefaultClient.LookupTXT(pctx, d)
	if err == nil && len(txt) > 0 {
		return Resolvable
	}
	note(err)

	switch {
	case rcodeErr:
		return DNSFailure
	case otherErr:
		return LookupUnavailable
	}
	return NotFound
}

// ResolvableStatus classifies a domain for the pre-assessment gate.
func ResolvableStatus(ctx context.Context, domain string) Resolvability {
	return resolvableStatus(ctx, domain)
}

// IsResolvable is true only when a probe returned an answer.
func IsResolvable(ctx context.Context, domain string) bool {
	return resolvableStatus(ctx, domain) == Resolvable
}

// SSRF guard ranges for direct HTTPS (MTA-STS policy fetch), not for DoH.
var privateCIDRs []*net.IPNet

func init() {
	for _, c := range []string{
		"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
		"172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24", "192.168.0.0/16",
		"198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24",
		"224.0.0.0/4", "240.0.0.0/4",
		"::/128", "::1/128", "64:ff9b::/96", "64:ff9b:1::/48", "2002::/16",
		"fe80::/10", "fec0::/10", "fc00::/7", "ff00::/8",
	} {
		if _, n, err := net.ParseCIDR(c); err == nil {
			privateCIDRs = append(privateCIDRs, n)
		}
	}
}

// isPrivateOrLocalIP returns true for any IP in the private/local/special ranges above.
func isPrivateOrLocalIP(ip net.IP) bool {
	if ip == nil || ip.IsUnspecified() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() {
		return true
	}
	for _, n := range privateCIDRs {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

// A/AAAA via DoH only (SSRF guard must not use the OS resolver).
func (c *DoHClient) resolveHostIPs(ctx context.Context, host string) ([]net.IP, error) {
	host = strings.TrimSuffix(strings.TrimSpace(host), ".")
	if host == "" {
		return nil, errors.New("empty host")
	}
	var ips []net.IP
	var errs []error
	// A (type 1)
	rrs, err := c.LookupRR(ctx, host, 1)
	if err != nil {
		errs = append(errs, err)
	}
	for _, rr := range rrs {
		if ip := net.ParseIP(strings.TrimSpace(rr.Data)); ip != nil && ip.To4() != nil {
			ips = append(ips, ip)
		}
	}
	// Every user takes the first public address, A first. AAAA (type 28) only
	// matters without a public A.
	if !hasPublicIP(ips) {
		rrs, err = c.LookupRR(ctx, host, 28)
		if err != nil {
			errs = append(errs, err)
		}
		for _, rr := range rrs {
			if ip := net.ParseIP(strings.TrimSpace(rr.Data)); ip != nil && ip.To4() == nil {
				ips = append(ips, ip)
			}
		}
	}
	// No address and a failed lookup is "could not resolve", not "has no address".
	if len(ips) == 0 && len(errs) > 0 {
		return nil, errors.Join(errs...)
	}
	return ips, nil
}

// Fail-closed: empty or all-private ⇒ do not dial / do not use host for DANE feed.
func hasPublicIP(ips []net.IP) bool {
	return len(publicIPs(ips)) > 0
}

func publicIPs(ips []net.IP) []net.IP {
	out := make([]net.IP, 0, len(ips))
	for _, ip := range ips {
		if !isPrivateOrLocalIP(ip) {
			out = append(out, ip)
		}
	}
	return out
}

// SECLENS_LOG_QUERIES enables sanitized DoH query logs (off when unset/0/false).
var logDNSQueries bool

func init() {
	if v := os.Getenv("SECLENS_LOG_QUERIES"); v != "" && v != "0" && strings.ToLower(v) != "false" {
		logDNSQueries = true
	}
}

// dnsResolver is the lookup surface Assess uses.
// DoH reports the AD bit. A system or host:port stub does not.
type dnsResolver interface {
	LookupTXT(ctx context.Context, name string) ([]string, error)
	LookupTXTMeta(ctx context.Context, name string) ([]string, int, error)
	LookupMX(ctx context.Context, name string) ([]report.MXRecord, error)
	LookupRRWithMeta(ctx context.Context, name string, qtype uint16) (QueryResult, error)
	LookupRR(ctx context.Context, name string, qtype uint16) ([]RR, error)
	LookupNS(ctx context.Context, name string) ([]string, error)
	resolveHostIPs(ctx context.Context, host string) ([]net.IP, error)
	reportsAD() bool
}

// Default multi-provider pool: the first provider answers, the second one on need.
var (
	DefaultClient dnsResolver = NewDoHClient("cloudflare,google")

	defaultResolverMu  sync.Mutex
	defaultResolverKey = "cloudflare,google"
)

func (c *DoHClient) reportsAD() bool { return true }

func resolverReportsAD() bool {
	if DefaultClient == nil {
		return true
	}
	return DefaultClient.reportsAD()
}

// SetDefaultResolver sets the global DoH pool (CLI --resolver; comma-separated).
// Same pool string is a no-op so bulk Assess jobs keep one Transport and reuse
// HTTP/2 + TLS sessions instead of opening a handshake per domain.
func SetDefaultResolver(provider string) {
	provider = strings.TrimSpace(provider)
	if provider == "" {
		return
	}
	defaultResolverMu.Lock()
	defer defaultResolverMu.Unlock()
	if provider == defaultResolverKey && DefaultClient != nil {
		return
	}
	switch kind, addr := classifyResolver(provider); kind {
	case resolverSystem:
		a, err := systemResolverAddr()
		if err != nil {
			DefaultClient = &stubClient{initErr: err}
		} else {
			DefaultClient = &stubClient{addr: a}
		}
	case resolverStub:
		DefaultClient = &stubClient{addr: addr}
	default:
		DefaultClient = NewDoHClient(provider)
	}
	defaultResolverKey = provider
}
