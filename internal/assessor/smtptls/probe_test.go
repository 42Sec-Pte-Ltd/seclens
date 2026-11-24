package smtptls

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"seclens/internal/report"
)

func TestCipherWeakFollowsInsecureList(t *testing.T) {
	if !cipherWeak(tls.TLS_RSA_WITH_RC4_128_SHA) {
		t.Fatal("RC4 should be weak")
	}
	if !cipherWeak(tls.TLS_RSA_WITH_3DES_EDE_CBC_SHA) {
		t.Fatal("3DES should be weak")
	}
	if cipherWeak(tls.TLS_AES_128_GCM_SHA256) {
		t.Fatal("TLS 1.3 AES-GCM is not weak")
	}
	if cipherWeak(tls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA) {
		t.Fatal("Go still offers ECDHE AES-CBC-SHA")
	}
}

func TestProbeRefusesPrivateAddress(t *testing.T) {
	stub := &resolveStub{ips: []net.IP{net.ParseIP("10.1.2.3")}}
	sess := NewSession(Deps{DNS: stub, Gate: shapeGate{}, IPGuard: ipGuardStub{}})
	got := sess.Probe(context.Background(), "mail.example.com").Host
	if got.Error != report.MXTLSErrUnreachable || got.Reachable {
		t.Fatalf("%+v", got)
	}
	if stub.gotHost != "mail.example.com" {
		t.Fatalf("resolved %q", stub.gotHost)
	}
}

func TestReadSessionHostnameMismatch(t *testing.T) {
	now := time.Now()
	ca, caKey := mintCA(t, now)
	leaf := mintPair(t, ca, caKey, []string{"*.example.net", "example.net"}, now.Add(-time.Hour), now.Add(time.Hour))
	pool := x509.NewCertPool()
	pool.AddCert(ca)
	got := speak(t, leaf, "220 other.example ESMTP\r\n", "250-other.example\r\n250 STARTTLS\r\n", pool, now)
	if got.Host.Error != report.MXTLSErrHostnameMismatch || !got.Host.Reachable {
		t.Fatalf("%+v", got.Host)
	}
	if strings.Join(got.Host.Names, ",") != "*.example.net,example.net" {
		t.Fatalf("names=%v", got.Host.Names)
	}
	if got.Host.STARTTLS != report.MXTLSSTARTTLSOffered || got.Host.Chain != report.MXTLSChainTrusted {
		t.Fatalf("starttls=%s chain=%s", got.Host.STARTTLS, got.Host.Chain)
	}
	if got.Host.BannerMatch != report.MXTLSNameMismatch || got.Host.EHLOMatch != report.MXTLSNameMismatch {
		t.Fatalf("banner=%s ehlo=%s", got.Host.BannerMatch, got.Host.EHLOMatch)
	}
}

func TestReadSessionExpired(t *testing.T) {
	now := time.Now()
	ca, caKey := mintCA(t, now)
	leaf := mintPair(t, ca, caKey, []string{"mail.example.com"}, now.Add(-3*time.Hour), now.Add(-time.Hour))
	pool := x509.NewCertPool()
	pool.AddCert(ca)
	got := speak(t, leaf, "220 mail.example.com ESMTP\r\n", "250-mail.example.com\r\n250 STARTTLS\r\n", pool, now)
	if got.Host.Error != report.MXTLSErrExpired {
		t.Fatalf("error=%s", got.Host.Error)
	}
	if got.Host.ExpiringSoon {
		t.Fatal("expired is not the 14-day warning")
	}
	if got.Host.DaysUntilExpiry == nil || *got.Host.DaysUntilExpiry >= 0 {
		t.Fatalf("days=%v", got.Host.DaysUntilExpiry)
	}
}

func TestReadSessionExpiringSoon(t *testing.T) {
	now := time.Now()
	ca, caKey := mintCA(t, now)
	leaf := mintPair(t, ca, caKey, []string{"mail.example.com"}, now.Add(-time.Hour), now.Add(10*24*time.Hour))
	pool := x509.NewCertPool()
	pool.AddCert(ca)
	got := speak(t, leaf, "220 mail.example.com ESMTP\r\n", "250-mail.example.com\r\n250 STARTTLS\r\n", pool, now)
	if got.Host.Error != "" || !got.Host.ExpiringSoon {
		t.Fatalf("%+v", got.Host)
	}
	if got.Host.DaysUntilExpiry == nil || *got.Host.DaysUntilExpiry != 9 && *got.Host.DaysUntilExpiry != 10 {
		t.Fatalf("days=%v", got.Host.DaysUntilExpiry)
	}
	if got.Host.SelfSigned != report.MXTLSSelfSignedNo || got.Host.Chain != report.MXTLSChainTrusted {
		t.Fatalf("self=%s chain=%s", got.Host.SelfSigned, got.Host.Chain)
	}
	if got.Host.BannerMatch != report.MXTLSNameMatch || got.Host.EHLOMatch != report.MXTLSNameMatch {
		t.Fatalf("banner=%s ehlo=%s", got.Host.BannerMatch, got.Host.EHLOMatch)
	}
}

func TestReadSessionPlaintext(t *testing.T) {
	ln := listenLocal(t)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		fmt.Fprint(c, "220 local ESMTP\r\n")
		br := bufio.NewReader(c)
		_, _ = br.ReadString('\n')
		fmt.Fprint(c, "250-local\r\n250 HELP\r\n")
		_, _ = br.ReadString('\n')
	}()
	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	got := readSession(context.Background(), conn, "mail.example.com", nil, time.Now())
	if got.Host.Error != report.MXTLSErrNoSTARTTLS || !got.Host.Reachable {
		t.Fatalf("%+v", got.Host)
	}
	if got.Host.STARTTLS != report.MXTLSSTARTTLSPlain {
		t.Fatalf("starttls=%s", got.Host.STARTTLS)
	}
}

func TestReadSessionSelfSigned(t *testing.T) {
	now := time.Now()
	leaf := mintSelfSigned(t, []string{"mail.example.com"}, now.Add(-time.Hour), now.Add(24*time.Hour))
	got := speak(t, leaf, "220 mail.example.com ESMTP\r\n", "250-mail.example.com\r\n250 STARTTLS\r\n", nil, now)
	if got.Host.Error != report.MXTLSErrUntrustedChain {
		t.Fatalf("error=%s", got.Host.Error)
	}
	if got.Host.SelfSigned != report.MXTLSSelfSignedYes || got.Host.Chain != report.MXTLSChainUntrusted {
		t.Fatalf("self=%s chain=%s", got.Host.SelfSigned, got.Host.Chain)
	}
}

func TestSessionCachesOneDial(t *testing.T) {
	now := time.Now()
	ca, caKey := mintCA(t, now)
	leaf := mintPair(t, ca, caKey, []string{"mail.example.com"}, now.Add(-time.Hour), now.Add(48*time.Hour))
	ln := listenLocal(t)
	var dials int
	var mu sync.Mutex
	go serveN(ln, leaf, 4)
	sess := NewSession(Deps{
		DNS:     &resolveStub{ips: []net.IP{net.ParseIP("1.2.3.4")}},
		Gate:    shapeGate{},
		IPGuard: ipGuardStub{},
		Now:     func() time.Time { return now },
		Roots:   poolOf(ca),
		PTR: func(context.Context, net.IP) ([]string, error) {
			return []string{"other.example."}, nil
		},
		Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
			mu.Lock()
			dials++
			mu.Unlock()
			return net.Dial("tcp", ln.Addr().String())
		},
	})
	first := sess.Probe(context.Background(), "mail.example.com")
	second := sess.Probe(context.Background(), "mail.example.com")
	if first.Host.Error != "" {
		t.Fatalf("first=%+v", first.Host)
	}
	if second.Host.PTRMatch != report.MXTLSNameMismatch {
		t.Fatalf("ptr=%s names=%v", second.Host.PTRMatch, second.Host.PTRNames)
	}
	mu.Lock()
	defer mu.Unlock()
	if dials != 2 {
		t.Fatalf("dials=%d, want 2 (primary plus legacy)", dials)
	}
}

func TestLegacyTLSAccepted(t *testing.T) {
	now := time.Now()
	ca, caKey := mintCA(t, now)
	leaf := mintPair(t, ca, caKey, []string{"mail.example.com"}, now.Add(-time.Hour), now.Add(48*time.Hour))
	ln := listenLocal(t)
	go serveLegacy(t, ln, leaf)
	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	ok, err := legacyHandshake(context.Background(), conn, "mail.example.com")
	if err != nil || !ok {
		t.Fatalf("ok=%v err=%v", ok, err)
	}
}

type resolveStub struct {
	gotHost string
	ips     []net.IP
}

func (s *resolveStub) ResolveHostIPs(_ context.Context, host string) ([]net.IP, error) {
	s.gotHost = host
	return s.ips, nil
}

type shapeGate struct{}

func (shapeGate) ValidShape(domain string) bool {
	return domain != "" && strings.Contains(domain, ".")
}

type ipGuardStub struct{}

func (ipGuardStub) PublicIPs(ips []net.IP) []net.IP {
	var out []net.IP
	for _, ip := range ips {
		if ip != nil && !ip.IsPrivate() && !ip.IsLoopback() {
			out = append(out, ip)
		}
	}
	return out
}

func (ipGuardStub) IsPrivateOrLocal(ip net.IP) bool {
	return ip != nil && (ip.IsPrivate() || ip.IsLoopback())
}

func speak(t *testing.T, leaf tls.Certificate, greeting, ehlo string, roots *x509.CertPool, now time.Time) Observation {
	t.Helper()
	ln := listenLocal(t)
	errCh := make(chan error, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			errCh <- err
			return
		}
		defer c.Close()
		if _, err := fmt.Fprint(c, greeting); err != nil {
			errCh <- err
			return
		}
		br := bufio.NewReader(c)
		if _, err := br.ReadString('\n'); err != nil {
			errCh <- err
			return
		}
		if _, err := fmt.Fprint(c, ehlo); err != nil {
			errCh <- err
			return
		}
		if _, err := br.ReadString('\n'); err != nil {
			errCh <- err
			return
		}
		if _, err := fmt.Fprint(c, "220 go ahead\r\n"); err != nil {
			errCh <- err
			return
		}
		srv := tls.Server(c, &tls.Config{Certificates: []tls.Certificate{leaf}})
		errCh <- srv.Handshake()
	}()
	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	got := readSession(context.Background(), conn, "mail.example.com", roots, now)
	if err := <-errCh; err != nil && got.Host.Error == "" {
		t.Fatal(err)
	}
	return got
}

func serveN(ln net.Listener, leaf tls.Certificate, n int) {
	for i := 0; i < n; i++ {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		go func(c net.Conn) {
			defer c.Close()
			fmt.Fprint(c, "220 mail.example.com ESMTP\r\n")
			br := bufio.NewReader(c)
			_, _ = br.ReadString('\n')
			fmt.Fprint(c, "250-mail.example.com\r\n250 STARTTLS\r\n")
			_, _ = br.ReadString('\n')
			fmt.Fprint(c, "220 go ahead\r\n")
			srv := tls.Server(c, &tls.Config{Certificates: []tls.Certificate{leaf}})
			_ = srv.Handshake()
		}(c)
	}
}

func serveLegacy(t *testing.T, ln net.Listener, leaf tls.Certificate) {
	t.Helper()
	c, err := ln.Accept()
	if err != nil {
		return
	}
	defer c.Close()
	fmt.Fprint(c, "220 mail.example.com ESMTP\r\n")
	br := bufio.NewReader(c)
	_, _ = br.ReadString('\n')
	fmt.Fprint(c, "250-mail.example.com\r\n250 STARTTLS\r\n")
	_, _ = br.ReadString('\n')
	fmt.Fprint(c, "220 go ahead\r\n")
	cfg := &tls.Config{
		Certificates: []tls.Certificate{leaf},
		MinVersion:   tls.VersionTLS10,
		MaxVersion:   tls.VersionTLS10,
	}
	srv := tls.Server(c, cfg)
	_ = srv.Handshake()
}

func listenLocal(t *testing.T) net.Listener {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	return ln
}

func poolOf(ca *x509.Certificate) *x509.CertPool {
	p := x509.NewCertPool()
	p.AddCert(ca)
	return p
}

func mintCA(t *testing.T, now time.Time) (*x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test-ca"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(48 * time.Hour),
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert, key
}

func mintPair(t *testing.T, ca *x509.Certificate, caKey *ecdsa.PrivateKey, names []string, notBefore, notAfter time.Time) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: names[0]},
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		DNSNames:     names,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, &key.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	return pair
}

func mintSelfSigned(t *testing.T, names []string, notBefore, notAfter time.Time) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(3),
		Subject:               pkix.Name{CommonName: names[0]},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		DNSNames:              names,
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	return pair
}
