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
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"strings"
	"sync"
	"sync/atomic"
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
	offered, err := legacyHandshake(context.Background(), conn, "mail.example.com")
	if err != nil || !offered {
		t.Fatalf("offered=%v err=%v", offered, err)
	}
}

// probeScripted runs Probe against a server that handles the main connection with
// first and the legacy TLS connection with second.
func probeScripted(t *testing.T, first, second func(c net.Conn)) report.MXTLSHost {
	t.Helper()
	ln := listenLocal(t)
	go func() {
		for _, serve := range []func(net.Conn){first, second} {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			serve(c)
			_ = c.Close()
		}
	}()
	sess := NewSession(Deps{
		DNS:     &resolveStub{ips: []net.IP{net.ParseIP("1.2.3.4")}},
		Gate:    shapeGate{},
		IPGuard: ipGuardStub{},
		Dial: func(context.Context, string, string) (net.Conn, error) {
			return net.Dial("tcp", ln.Addr().String())
		},
	})
	return sess.Probe(context.Background(), "mail.example.com").Host
}

// upToSTARTTLS speaks SMTP until the client may start TLS.
func upToSTARTTLS(c net.Conn) {
	br := bufio.NewReader(c)
	fmt.Fprint(c, "220 mail.example.com ESMTP\r\n")
	_, _ = br.ReadString('\n')
	fmt.Fprint(c, "250-mail.example.com\r\n250 STARTTLS\r\n")
	_, _ = br.ReadString('\n')
	fmt.Fprint(c, "220 go ahead\r\n")
}

func TestLegacyTLSNeedsAnAnsweredHandshake(t *testing.T) {
	now := time.Now()
	ca, caKey := mintCA(t, now)
	leaf := mintPair(t, ca, caKey, []string{"mail.example.com"}, now.Add(-time.Hour), now.Add(48*time.Hour))
	modern := func(c net.Conn) {
		upToSTARTTLS(c)
		_ = tls.Server(c, &tls.Config{Certificates: []tls.Certificate{leaf}, MinVersion: tls.VersionTLS12}).Handshake()
	}
	readHello := func(c net.Conn) {
		_, _ = c.Read(make([]byte, 4096))
	}
	for name, tc := range map[string]struct {
		second func(c net.Conn)
		want   string
	}{
		"421 on the second connection": {func(c net.Conn) { fmt.Fprint(c, "421 too many connections\r\n") }, ""},
		"closed before the greeting":   {func(net.Conn) {}, ""},
		"no STARTTLS this time": {func(c net.Conn) {
			fmt.Fprint(c, "220 mail.example.com ESMTP\r\n")
			_, _ = bufio.NewReader(c).ReadString('\n')
			fmt.Fprint(c, "250 mail.example.com\r\n")
		}, ""},
		"STARTTLS refused": {func(c net.Conn) {
			br := bufio.NewReader(c)
			fmt.Fprint(c, "220 mail.example.com ESMTP\r\n")
			_, _ = br.ReadString('\n')
			fmt.Fprint(c, "250 STARTTLS\r\n")
			_, _ = br.ReadString('\n')
			fmt.Fprint(c, "454 TLS not available\r\n")
		}, ""},
		"no answer to the ClientHello": {func(c net.Conn) {
			upToSTARTTLS(c)
			readHello(c)
			readHello(c) // returns when the client gives up
		}, ""},
		"TLS alert":                    {modern, report.MXTLSLegacyRejected},
		"closed after the ClientHello": {func(c net.Conn) { upToSTARTTLS(c); readHello(c) }, report.MXTLSLegacyRejected},
		"TLS 1.0 handshake": {func(c net.Conn) {
			upToSTARTTLS(c)
			_ = tls.Server(c, &tls.Config{Certificates: []tls.Certificate{leaf}, MinVersion: tls.VersionTLS10, MaxVersion: tls.VersionTLS10}).Handshake()
		}, report.MXTLSLegacyAccepted},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if got := probeScripted(t, modern, tc.second); got.LegacyTLS != tc.want {
				t.Fatalf("LegacyTLS=%q, want %q", got.LegacyTLS, tc.want)
			}
		})
	}
}

// A server that never ends its reply must not fill memory, and it says nothing about
// its TLS: the host is not verified, which is not a failure.
func TestEndlessReplyIsNotVerified(t *testing.T) {
	flood := func(c net.Conn, chunk string) (sent int) {
		for sent < 64<<20 {
			n, err := fmt.Fprint(c, chunk)
			sent += n
			if err != nil {
				return sent
			}
		}
		return sent
	}
	line := strings.Repeat("x", 32*1024)
	lines := strings.Repeat("250-SIZE 1000000\r\n", 1000)
	for name, talk := range map[string]func(c net.Conn) int{
		"greeting line": func(c net.Conn) int { return flood(c, line) },
		"EHLO lines": func(c net.Conn) int {
			fmt.Fprint(c, "220 mail.example.com ESMTP\r\n")
			_, _ = bufio.NewReader(c).ReadString('\n')
			return flood(c, lines)
		},
		"STARTTLS reply": func(c net.Conn) int {
			br := bufio.NewReader(c)
			fmt.Fprint(c, "220 mail.example.com ESMTP\r\n")
			_, _ = br.ReadString('\n')
			fmt.Fprint(c, "250 STARTTLS\r\n")
			_, _ = br.ReadString('\n')
			return flood(c, line)
		},
	} {
		t.Run(name, func(t *testing.T) {
			sent := make(chan int, 1)
			got := probeScripted(t, func(c net.Conn) { sent <- talk(c) }, func(net.Conn) {})
			if got.Error != report.MXTLSErrUnreachable || got.Reachable {
				t.Fatalf("want not verified, got %+v", got)
			}
			// What the client did not read is in the socket buffers.
			if n := <-sent; n >= 64<<20 {
				t.Fatalf("the client read %d bytes", n)
			}
		})
	}
}

// Once STARTTLS is offered, only a lasting refusal or a real TLS answer is a verdict.
func TestSTARTTLSOutcome(t *testing.T) {
	// alert answers the ClientHello with a fatal TLS alert.
	alert := func(code byte) func(net.Conn) {
		return func(c net.Conn) {
			fmt.Fprint(c, "220 go ahead\r\n")
			_, _ = c.Read(make([]byte, 4096))
			_, _ = c.Write([]byte{0x15, 0x03, 0x03, 0x00, 0x02, 0x02, code})
			_, _ = io.Copy(io.Discard, c)
		}
	}
	reply := func(line string) func(net.Conn) {
		return func(c net.Conn) {
			fmt.Fprint(c, line)
			_, _ = io.Copy(io.Discard, c)
		}
	}
	// silent keeps the connection open until the client gives up.
	silent := reply("")
	for name, tc := range map[string]struct {
		answer    func(net.Conn) // what follows the STARTTLS command
		reachable bool
		err       string
	}{
		"454":                          {reply("454 4.3.0 Try again later\r\n"), false, report.MXTLSErrUnreachable},
		"421":                          {reply("421 4.7.0 closing\r\n"), false, report.MXTLSErrUnreachable},
		"502":                          {reply("502 5.5.1 not implemented\r\n"), true, report.MXTLSErrNoSTARTTLS},
		"554":                          {reply("554 5.7.0 refused\r\n"), true, report.MXTLSErrNoSTARTTLS},
		"closed after STARTTLS":        {func(net.Conn) {}, false, report.MXTLSErrUnreachable},
		"malformed reply":              {reply("?\r\n"), false, report.MXTLSErrUnreachable},
		"no answer to STARTTLS":        {silent, false, report.MXTLSErrUnreachable},
		"silence during the handshake": {reply("220 go ahead\r\n"), false, report.MXTLSErrUnreachable},
		"TLS alert handshake failure":  {alert(40), true, report.MXTLSErrUntrustedChain},
		"TLS alert protocol version":   {alert(70), true, report.MXTLSErrTLSTooOld},
		"connection closed in the handshake": {func(c net.Conn) {
			fmt.Fprint(c, "220 go ahead\r\n")
			_, _ = c.Read(make([]byte, 4096))
		}, true, report.MXTLSErrUntrustedChain},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ln := listenLocal(t)
			go func() {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				defer c.Close()
				br := bufio.NewReader(c)
				fmt.Fprint(c, "220 mail.example.com ESMTP\r\n")
				_, _ = br.ReadString('\n')
				fmt.Fprint(c, "250-mail.example.com\r\n250 STARTTLS\r\n")
				_, _ = br.ReadString('\n')
				tc.answer(c)
			}()
			conn, err := net.Dial("tcp", ln.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
			defer cancel()
			got := readSession(ctx, conn, "mail.example.com", nil, time.Now()).Host
			if got.Reachable != tc.reachable || got.Error != tc.err || got.STARTTLS != report.MXTLSSTARTTLSOffered {
				t.Fatalf("reachable=%v error=%q starttls=%q, want %v %q offered", got.Reachable, got.Error, got.STARTTLS, tc.reachable, tc.err)
			}
		})
	}
}

// A host that is not verified gets no legacy probe and no PTR lookup.
func TestTemporaryRefusalStopsTheProbe(t *testing.T) {
	ln := listenLocal(t)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		br := bufio.NewReader(c)
		fmt.Fprint(c, "220 mail.example.com ESMTP\r\n")
		_, _ = br.ReadString('\n')
		fmt.Fprint(c, "250 STARTTLS\r\n")
		_, _ = br.ReadString('\n')
		fmt.Fprint(c, "454 4.3.0 Try again later\r\n")
		_, _ = br.ReadString('\n')
	}()
	var dials, lookups atomic.Int32
	sess := NewSession(Deps{
		DNS:     &resolveStub{ips: []net.IP{net.ParseIP("1.2.3.4")}},
		Gate:    shapeGate{},
		IPGuard: ipGuardStub{},
		PTR: func(context.Context, net.IP) ([]string, error) {
			lookups.Add(1)
			return nil, nil
		},
		Dial: func(context.Context, string, string) (net.Conn, error) {
			dials.Add(1)
			return net.Dial("tcp", ln.Addr().String())
		},
	})
	got := sess.Probe(context.Background(), "mail.example.com").Host
	if got.Reachable || got.LegacyTLS != "" || dials.Load() != 1 || lookups.Load() != 0 {
		t.Fatalf("dials=%d lookups=%d %+v", dials.Load(), lookups.Load(), got)
	}
}

func TestReadSMTPReplyLimits(t *testing.T) {
	read := func(s string) (int, int, error) {
		code, lines, err := readSMTPReply(bufio.NewReaderSize(strings.NewReader(s), maxReplyLine))
		return code, len(lines), err
	}
	long := "250-" + strings.Repeat("a", 1000) + "\r\n"
	if code, n, err := read(strings.Repeat(long, 40) + "250 end\r\n"); err != nil || code != 250 || n != 41 {
		t.Fatalf("a long EHLO reply must pass: code=%d lines=%d err=%v", code, n, err)
	}
	for name, s := range map[string]string{
		"line":  "250 " + strings.Repeat("a", maxReplyLine) + "\r\n",
		"lines": strings.Repeat("250-a\r\n", maxReplyLines) + "250 end\r\n",
		"bytes": strings.Repeat(long, maxReplyBytes/len(long)+1) + "250 end\r\n",
	} {
		if _, _, err := read(s); !errors.Is(err, errReplyTooLong) {
			t.Errorf("%s: err=%v, want errReplyTooLong", name, err)
		}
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

func speakCurves(t *testing.T, curves []tls.CurveID) Observation {
	t.Helper()
	now := time.Now()
	ca, caKey := mintCA(t, now)
	leaf := mintPair(t, ca, caKey, []string{"mail.example.com"}, now.Add(-time.Hour), now.Add(time.Hour))
	pool := x509.NewCertPool()
	pool.AddCert(ca)
	ln := listenLocal(t)
	go func() {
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
		srv := tls.Server(c, &tls.Config{Certificates: []tls.Certificate{leaf}, CurvePreferences: curves})
		_ = srv.Handshake()
	}()
	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	return readSession(context.Background(), conn, "mail.example.com", pool, now)
}

func TestKeyExchangeRecordedFromHandshake(t *testing.T) {
	if got := speakCurves(t, []tls.CurveID{tls.X25519MLKEM768}).Host.KeyExchange; got != "X25519MLKEM768" {
		t.Fatalf("hybrid server: KeyExchange=%q", got)
	}
	if got := speakCurves(t, []tls.CurveID{tls.X25519}).Host.KeyExchange; got != "X25519" {
		t.Fatalf("classical server: KeyExchange=%q", got)
	}
}

func TestKeyExchangeName(t *testing.T) {
	cases := map[tls.CurveID]string{
		0: "", tls.CurveP256: "P-256", tls.CurveP384: "P-384", tls.CurveP521: "P-521",
		tls.SecP256r1MLKEM768: "SecP256r1MLKEM768", 0x1234: "group-0x1234",
	}
	for id, want := range cases {
		if got := KeyExchangeName(id); got != want {
			t.Errorf("%#x: %q, want %q", uint16(id), got, want)
		}
	}
	if got := KeyExchangeObserved(tls.ConnectionState{Version: tls.VersionTLS11, CurveID: tls.CurveP256}); got != "" {
		t.Errorf("TLS 1.1 session reported %q", got)
	}
}
