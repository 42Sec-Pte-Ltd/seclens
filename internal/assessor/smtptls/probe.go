// Package smtptls opens one passive SMTP session per MX host.
// The sequence is connect, greeting, EHLO, STARTTLS, handshake, QUIT.
// It never sends MAIL FROM, RCPT TO, or DATA.
package smtptls

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/idna"

	"seclens/internal/report"
)

const (
	dialTimeout   = 8 * time.Second
	legacyTimeout = 3 * time.Second

	// Bounds for one SMTP reply. RFC 5321 §4.5.3.1.5 allows 512 bytes per line, and
	// real EHLO replies stay far below 100 lines.
	maxReplyLine  = 2 * 1024
	maxReplyLines = 100
	maxReplyBytes = 64 * 1024
)

// errReplyTooLong says nothing about the server's TLS, so the host counts as not
// verified.
var errReplyTooLong = errors.New("smtp reply too long")

// Observation is one MX host. Certs is the presented chain, leaf first.
// Certs is not part of the JSON report.
type Observation struct {
	Host  report.MXTLSHost
	Certs []*x509.Certificate
	IP    net.IP
}

// Resolver looks up public addresses for an MX hostname.
type Resolver interface {
	ResolveHostIPs(ctx context.Context, host string) ([]net.IP, error)
}

// Gate accepts or rejects a hostname before any dial.
type Gate interface {
	ValidShape(host string) bool
}

// IPGuard drops addresses that are not safe to dial.
type IPGuard interface {
	PublicIPs(ips []net.IP) []net.IP
	IsPrivateOrLocal(ip net.IP) bool
}

// Deps is the network edge. Nil Dial uses net.Dialer. Nil Now uses time.Now.
// Nil PTR skips the reverse lookup. Nil Roots uses the system WebPKI pool.
// Nil Blocks uses the process-wide memory, but only when Dial is nil too: a replaced
// dialer says nothing about the real port 25.
type Deps struct {
	DNS     Resolver
	Gate    Gate
	IPGuard IPGuard
	Dial    func(ctx context.Context, network, address string) (net.Conn, error)
	PTR     func(ctx context.Context, ip net.IP) ([]string, error)
	Now     func() time.Time
	Roots   *x509.CertPool
	Blocks  *BlockMemory
}

// Session caches one Observation per host for a single assessment.
type Session struct {
	deps Deps
	id   uint64 // tells the sessions apart in the BlockMemory

	mu       sync.Mutex
	cache    map[string]Observation
	inflight map[string]*call
}

type call struct {
	done chan struct{}
	obs  Observation
}

// NewSession returns an empty per-assessment cache.
func NewSession(deps Deps) *Session {
	return &Session{id: sessionIDs.Add(1), deps: deps, cache: map[string]Observation{}, inflight: map[string]*call{}}
}

var sessionIDs atomic.Uint64

// Cached reports a previous observation without dialing.
func (s *Session) Cached(host string) (Observation, bool) {
	if s == nil {
		return Observation{}, false
	}
	key := normalizeHost(host)
	s.mu.Lock()
	defer s.mu.Unlock()
	obs, ok := s.cache[key]
	return obs, ok
}

// HostKey is the name under which a Session caches a host.
func HostKey(host string) string { return normalizeHost(host) }

// Probe returns the cached observation or dials once.
func (s *Session) Probe(ctx context.Context, host string) Observation {
	key := normalizeHost(host)
	if s == nil {
		return unreachable(key)
	}
	s.mu.Lock()
	if obs, ok := s.cache[key]; ok {
		s.mu.Unlock()
		return obs
	}
	if c, ok := s.inflight[key]; ok {
		s.mu.Unlock()
		<-c.done
		return c.obs
	}
	c := &call{done: make(chan struct{})}
	s.inflight[key] = c
	s.mu.Unlock()

	obs := s.probe(ctx, key)
	s.mu.Lock()
	s.cache[key] = obs
	delete(s.inflight, key)
	s.mu.Unlock()
	c.obs = obs
	close(c.done)
	return obs
}

func (s *Session) probe(ctx context.Context, host string) Observation {
	rec := unreachable(host)
	if host == "" || s.deps.Gate == nil || s.deps.DNS == nil || s.deps.IPGuard == nil {
		return rec
	}
	if !s.deps.Gate.ValidShape(host) {
		return rec
	}
	// Ask before the lookup: no DNS query for a dial that will not happen.
	mem := s.memory()
	if ok, retry := mem.admit(); !ok {
		if retry {
			go s.retryPort(context.WithoutCancel(ctx), mem, host)
		}
		return rec
	}
	ips, err := s.deps.DNS.ResolveHostIPs(ctx, host)
	if err != nil {
		return rec
	}
	allowed := s.deps.IPGuard.PublicIPs(ips)
	if len(allowed) == 0 || s.deps.IPGuard.IsPrivateOrLocal(allowed[0]) {
		return rec
	}
	ip := allowed[0]
	addr := net.JoinHostPort(ip.String(), "25")
	deadline, limited := ctx.Deadline()
	short := limited && time.Until(deadline) < dialTimeout
	conn, err := s.dial(ctx, addr, dialTimeout)
	mem.record(ctx, s.id, ip.String(), short, err)
	if err != nil {
		return rec
	}
	obs := readSession(ctx, conn, host, s.deps.Roots, s.now())
	obs.IP = ip
	// The legacy probe and the PTR lookup do not depend on each other, so the host
	// costs the slower of the two and not the sum.
	var wg sync.WaitGroup
	var legacy string
	if obs.Host.Reachable && obs.Host.STARTTLS == report.MXTLSSTARTTLSOffered {
		wg.Add(1)
		go func() {
			defer wg.Done()
			legacy = s.legacy(ctx, addr, host)
		}()
	}
	if obs.Host.Reachable && s.deps.PTR != nil {
		names, err := s.deps.PTR(ctx, ip)
		if err == nil {
			obs.Host.PTRNames = normalizePTR(names)
			obs.Host.PTRMatch = matchName(firstEqual(obs.Host.PTRNames, host), host, true)
		}
	}
	wg.Wait()
	obs.Host.LegacyTLS = legacy
	return obs
}

// retryPort tries the blocked port once, beside the scan, which does not wait for
// it. It only connects: a server that answers is probed by the next assessment.
func (s *Session) retryPort(ctx context.Context, mem *BlockMemory, host string) {
	dialed := false
	defer func() { mem.retried(dialed) }()
	ctx, cancel := context.WithTimeout(ctx, retryBudget)
	defer cancel()
	ips, err := s.deps.DNS.ResolveHostIPs(ctx, host)
	if err != nil {
		return
	}
	allowed := s.deps.IPGuard.PublicIPs(ips)
	if len(allowed) == 0 || s.deps.IPGuard.IsPrivateOrLocal(allowed[0]) {
		return
	}
	dialed = true
	conn, err := s.dial(ctx, net.JoinHostPort(allowed[0].String(), "25"), dialTimeout)
	mem.record(ctx, s.id, allowed[0].String(), false, err)
	if err == nil {
		_ = conn.Close()
	}
}

func (s *Session) dial(ctx context.Context, addr string, timeout time.Duration) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	if s.deps.Dial != nil {
		return s.deps.Dial(ctx, "tcp", addr)
	}
	return (&net.Dialer{Timeout: timeout}).DialContext(ctx, "tcp", addr)
}

func (s *Session) memory() *BlockMemory {
	if s.deps.Blocks != nil || s.deps.Dial != nil {
		return s.deps.Blocks
	}
	return processBlocks
}

func (s *Session) now() time.Time {
	if s.deps.Now != nil {
		return s.deps.Now()
	}
	return time.Now()
}

// legacy opens a second session that offers only TLS 1.0 and 1.1. It returns "" when
// the server was never asked, for example when it answers the second connection with
// 421, or when it did not answer in time.
func (s *Session) legacy(ctx context.Context, addr, host string) string {
	ctx, cancel := context.WithTimeout(ctx, legacyTimeout)
	defer cancel()
	conn, err := s.dial(ctx, addr, legacyTimeout)
	if err != nil {
		return ""
	}
	defer conn.Close()
	offered, err := legacyHandshake(ctx, conn, host)
	switch {
	case err == nil:
		return report.MXTLSLegacyAccepted
	case !offered || ctx.Err() != nil || errors.Is(err, os.ErrDeadlineExceeded):
		return ""
	default:
		// A TLS alert, or a closed connection as the answer to the ClientHello.
		return report.MXTLSLegacyRejected
	}
}

func unreachable(host string) Observation {
	return Observation{Host: report.MXTLSHost{Host: host, Error: report.MXTLSErrUnreachable}}
}

func normalizeHost(host string) string {
	host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if host == "" {
		return ""
	}
	ascii, err := idna.Lookup.ToASCII(host)
	if err != nil {
		return host
	}
	return strings.ToLower(ascii)
}

func normalizePTR(names []string) []string {
	out := make([]string, 0, len(names))
	for _, n := range names {
		n = normalizeHost(n)
		if n != "" {
			out = append(out, n)
		}
	}
	return out
}

func firstEqual(names []string, host string) bool {
	for _, n := range names {
		if strings.EqualFold(n, host) {
			return true
		}
	}
	return false
}

func matchName(equal bool, host string, seen bool) string {
	if !seen || host == "" {
		return ""
	}
	if equal {
		return report.MXTLSNameMatch
	}
	return report.MXTLSNameMismatch
}

// readSession speaks SMTP on an already-open connection and closes it.
func readSession(ctx context.Context, conn net.Conn, host string, roots *x509.CertPool, now time.Time) Observation {
	obs := Observation{Host: report.MXTLSHost{Host: host}}
	var tlsConn *tls.Conn
	defer func() {
		var w io.Writer = conn
		if tlsConn != nil {
			w = tlsConn
		}
		_, _ = fmt.Fprintf(w, "QUIT\r\n")
		if tlsConn != nil {
			_ = tlsConn.Close()
			return
		}
		_ = conn.Close()
	}()

	deadline := time.Now().Add(dialTimeout)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	_ = conn.SetDeadline(deadline)

	br := bufio.NewReaderSize(conn, maxReplyLine)
	code, lines, err := readSMTPReply(br)
	if err != nil || code != 220 {
		obs.Host.Error = report.MXTLSErrUnreachable
		return obs
	}
	obs.Host.Reachable = true
	obs.Host.BannerHost = smtpHostname(lines)
	obs.Host.BannerMatch = matchName(strings.EqualFold(obs.Host.BannerHost, host), host, obs.Host.BannerHost != "")

	if _, err := fmt.Fprintf(conn, "EHLO seclens.one\r\n"); err != nil {
		obs.Host.Reachable = false
		obs.Host.Error = report.MXTLSErrUnreachable
		return obs
	}
	code, lines, err = readSMTPReply(br)
	if err != nil || code != 250 {
		obs.Host.Reachable = false
		obs.Host.Error = report.MXTLSErrUnreachable
		return obs
	}
	obs.Host.EHLOHost = smtpHostname(lines)
	obs.Host.EHLOMatch = matchName(strings.EqualFold(obs.Host.EHLOHost, host), host, obs.Host.EHLOHost != "")
	if !ehloAdvertisesSTARTTLS(lines) {
		obs.Host.STARTTLS = report.MXTLSSTARTTLSPlain
		obs.Host.Error = report.MXTLSErrNoSTARTTLS
		return obs
	}
	obs.Host.STARTTLS = report.MXTLSSTARTTLSOffered
	// From here on the server has offered STARTTLS. A broken or temporary answer says
	// nothing about its TLS, so the host is not verified.
	if _, err := fmt.Fprintf(conn, "STARTTLS\r\n"); err != nil {
		return notVerified(obs)
	}
	code, _, err = readSMTPReply(br)
	// A 4xx reply is temporary (RFC 3207: 454).
	if err != nil || code/100 == 4 {
		return notVerified(obs)
	}
	if code != 220 {
		obs.Host.Error = report.MXTLSErrNoSTARTTLS
		return obs
	}

	cfg := &tls.Config{ServerName: host, RootCAs: roots}
	tlsConn = tls.Client(conn, cfg)
	hsErr := tlsConn.HandshakeContext(ctx)
	state := tlsConn.ConnectionState()
	// Out of time before a certificate arrived: there is nothing to judge.
	if (isTimeout(hsErr) || errors.Is(hsErr, context.Canceled)) && len(state.PeerCertificates) == 0 {
		return notVerified(obs)
	}
	fillTLS(&obs, state, hsErr, roots, now)
	return obs
}

// notVerified marks a host whose TLS could not be observed. The DANE and MTA-STS
// checks leave the status unchanged for it.
func notVerified(obs Observation) Observation {
	obs.Host.Reachable = false
	obs.Host.Error = report.MXTLSErrUnreachable
	return obs
}

// KeyExchangeName names the negotiated TLS group. A group without a known name
// gets a stable hex fallback such as group-0x11ec. Zero (no group) gives "".
func KeyExchangeName(id tls.CurveID) string {
	switch id {
	case 0:
		return ""
	case tls.X25519MLKEM768:
		return "X25519MLKEM768"
	case tls.SecP256r1MLKEM768:
		return "SecP256r1MLKEM768"
	case tls.SecP384r1MLKEM1024:
		return "SecP384r1MLKEM1024"
	case tls.MLKEM1024:
		return "MLKEM1024"
	case tls.X25519:
		return "X25519"
	case tls.CurveP256:
		return "P-256"
	case tls.CurveP384:
		return "P-384"
	case tls.CurveP521:
		return "P-521"
	}
	return fmt.Sprintf("group-0x%04x", uint16(id))
}

// KeyExchangeObserved returns the group of a TLS 1.2 or 1.3 session, else "".
func KeyExchangeObserved(state tls.ConnectionState) string {
	if state.Version != tls.VersionTLS12 && state.Version != tls.VersionTLS13 {
		return ""
	}
	return KeyExchangeName(state.CurveID)
}

func fillTLS(obs *Observation, state tls.ConnectionState, hsErr error, roots *x509.CertPool, now time.Time) {
	obs.Host.TLSVersion = tlsVersionName(state.Version)
	obs.Host.KeyExchange = KeyExchangeObserved(state)
	if state.CipherSuite != 0 {
		obs.Host.Cipher = tls.CipherSuiteName(state.CipherSuite)
		obs.Host.CipherWeak = cipherWeak(state.CipherSuite)
	}
	certs, verr := peerCerts(state, hsErr)
	obs.Certs = certs
	if len(certs) > 0 {
		leaf := certs[0]
		obs.Host.Names = certPresentedNames(leaf)
		if !leaf.NotAfter.IsZero() {
			obs.Host.NotAfter = leaf.NotAfter.UTC().Format(time.RFC3339)
			days := daysUntil(leaf.NotAfter, now)
			obs.Host.DaysUntilExpiry = &days
		}
		if selfSigned(leaf) {
			obs.Host.SelfSigned = report.MXTLSSelfSignedYes
		} else {
			obs.Host.SelfSigned = report.MXTLSSelfSignedNo
		}
		if chainTrusted(certs, roots, now) {
			obs.Host.Chain = report.MXTLSChainTrusted
		} else {
			obs.Host.Chain = report.MXTLSChainUntrusted
		}
	}
	if hsErr == nil && verr == nil {
		if state.Version != 0 && state.Version < tls.VersionTLS12 {
			obs.Host.Error = report.MXTLSErrTLSTooOld
		}
	} else {
		err := hsErr
		if err == nil {
			err = verr
		}
		obs.Host.Error = classifyTLSError(err, state.Version)
	}
	if obs.Host.Error != report.MXTLSErrExpired && obs.Host.DaysUntilExpiry != nil {
		days := *obs.Host.DaysUntilExpiry
		if days >= 0 && days < 14 {
			obs.Host.ExpiringSoon = true
		}
	}
}

// sentConn records whether anything was written through it.
type sentConn struct {
	net.Conn
	sent atomic.Bool
}

func (c *sentConn) Write(b []byte) (int, error) {
	n, err := c.Conn.Write(b)
	if n > 0 {
		c.sent.Store(true)
	}
	return n, err
}

// legacyHandshake returns nil when the server completed a TLS 1.0 or 1.1 handshake.
// offered is true when a ClientHello went out, so the error is the server's answer.
func legacyHandshake(ctx context.Context, conn net.Conn, host string) (offered bool, err error) {
	deadline := time.Now().Add(legacyTimeout)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	_ = conn.SetDeadline(deadline)
	br := bufio.NewReaderSize(conn, maxReplyLine)
	if err := expectReply(br, 220); err != nil {
		return false, err
	}
	if _, err := fmt.Fprintf(conn, "EHLO seclens.one\r\n"); err != nil {
		return false, err
	}
	code, lines, err := readSMTPReply(br)
	if err != nil {
		return false, err
	}
	if code != 250 {
		return false, fmt.Errorf("smtp reply %d, want 250", code)
	}
	if !ehloAdvertisesSTARTTLS(lines) {
		return false, errors.New("no starttls")
	}
	if _, err := fmt.Fprintf(conn, "STARTTLS\r\n"); err != nil {
		return false, err
	}
	if err := expectReply(br, 220); err != nil {
		return false, err
	}
	out := &sentConn{Conn: conn}
	tlsConn := tls.Client(out, &tls.Config{
		ServerName:         host,
		MinVersion:         tls.VersionTLS10,
		MaxVersion:         tls.VersionTLS11,
		InsecureSkipVerify: true, // #nosec G402 -- legacy probe discards the certificate and only records version acceptance
	})
	err = tlsConn.HandshakeContext(ctx)
	offered = out.sent.Load()
	_ = tlsConn.Close()
	return offered, err
}

func expectReply(r *bufio.Reader, want int) error {
	code, _, err := readSMTPReply(r)
	if err != nil {
		return err
	}
	if code != want {
		return fmt.Errorf("smtp reply %d, want %d", code, want)
	}
	return nil
}

func peerCerts(state tls.ConnectionState, handshakeErr error) ([]*x509.Certificate, error) {
	if handshakeErr == nil {
		return state.PeerCertificates, nil
	}
	var ve *tls.CertificateVerificationError
	if errors.As(handshakeErr, &ve) {
		return ve.UnverifiedCertificates, ve.Err
	}
	return state.PeerCertificates, handshakeErr
}

func certPresentedNames(cert *x509.Certificate) []string {
	if cert == nil {
		return nil
	}
	if len(cert.DNSNames) > 0 {
		return append([]string(nil), cert.DNSNames...)
	}
	cn := strings.TrimSpace(cert.Subject.CommonName)
	if cn == "" {
		return nil
	}
	return []string{cn}
}

func tlsVersionName(v uint16) string {
	switch v {
	case tls.VersionTLS10:
		return "TLS1.0"
	case tls.VersionTLS11:
		return "TLS1.1"
	case tls.VersionTLS12:
		return "TLS1.2"
	case tls.VersionTLS13:
		return "TLS1.3"
	default:
		if v == 0 {
			return ""
		}
		return fmt.Sprintf("0x%04x", v)
	}
}

func classifyTLSError(err error, version uint16) string {
	if err == nil {
		if version != 0 && version < tls.VersionTLS12 {
			return report.MXTLSErrTLSTooOld
		}
		return ""
	}
	if version != 0 && version < tls.VersionTLS12 {
		return report.MXTLSErrTLSTooOld
	}
	msg := strings.ToLower(err.Error())
	if strings.Contains(msg, "protocol version") || strings.Contains(msg, "unsupported protocol") {
		return report.MXTLSErrTLSTooOld
	}
	var invalid x509.CertificateInvalidError
	if errors.As(err, &invalid) && invalid.Reason == x509.Expired {
		return report.MXTLSErrExpired
	}
	var hostErr x509.HostnameError
	if errors.As(err, &hostErr) {
		return report.MXTLSErrHostnameMismatch
	}
	return report.MXTLSErrUntrustedChain
}

func ehloAdvertisesSTARTTLS(lines []string) bool {
	for _, line := range lines {
		if strings.Contains(strings.ToUpper(line), "STARTTLS") {
			return true
		}
	}
	return false
}

// readSMTPReply reads one reply. A line longer than the buffer of r (maxReplyLine),
// too many lines, or too many bytes give errReplyTooLong.
func readSMTPReply(r *bufio.Reader) (int, []string, error) {
	var lines []string
	total := 0
	for {
		raw, err := r.ReadSlice('\n')
		if errors.Is(err, bufio.ErrBufferFull) {
			return 0, lines, errReplyTooLong
		}
		if err != nil {
			return 0, lines, err
		}
		total += len(raw)
		if len(lines) == maxReplyLines || total > maxReplyBytes {
			return 0, lines, errReplyTooLong
		}
		line := strings.TrimRight(string(raw), "\r\n")
		if len(line) < 3 {
			return 0, lines, fmt.Errorf("short smtp reply %q", line)
		}
		code, err := strconv.Atoi(line[:3])
		if err != nil {
			return 0, lines, fmt.Errorf("smtp reply %q", line)
		}
		lines = append(lines, line)
		if len(line) == 3 || line[3] != '-' {
			return code, lines, nil
		}
	}
}

func smtpHostname(lines []string) string {
	if len(lines) == 0 {
		return ""
	}
	line := lines[0]
	if len(line) < 4 {
		return ""
	}
	rest := strings.TrimSpace(line[4:])
	fields := strings.Fields(rest)
	if len(fields) == 0 {
		return ""
	}
	name := strings.Trim(fields[0], "[]")
	if name == "" || strings.EqualFold(name, "ESMTP") {
		return ""
	}
	return strings.TrimSuffix(name, ".")
}

func cipherWeak(id uint16) bool {
	if id == 0 {
		return false
	}
	for _, c := range tls.InsecureCipherSuites() {
		if c.ID == id {
			return true
		}
	}
	name := strings.ToUpper(tls.CipherSuiteName(id))
	return strings.Contains(name, "NULL") || strings.Contains(name, "ANON") || strings.Contains(name, "EXPORT")
}

func selfSigned(c *x509.Certificate) bool {
	if c == nil || !bytes.Equal(c.RawIssuer, c.RawSubject) {
		return false
	}
	return c.CheckSignatureFrom(c) == nil
}

func chainTrusted(certs []*x509.Certificate, roots *x509.CertPool, now time.Time) bool {
	if len(certs) == 0 {
		return false
	}
	inter := x509.NewCertPool()
	for _, c := range certs[1:] {
		inter.AddCert(c)
	}
	opts := x509.VerifyOptions{
		Roots:         roots,
		Intermediates: inter,
		CurrentTime:   now,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	_, err := certs[0].Verify(opts)
	return err == nil
}

func daysUntil(notAfter, now time.Time) int {
	d := notAfter.Sub(now)
	day := 24 * time.Hour
	if d < 0 {
		n := int(d / day)
		if d%day != 0 {
			n--
		}
		return n
	}
	return int(d / day)
}
