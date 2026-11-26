package smtptls

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"net"
	"reflect"
	"strings"
	"testing"
	"time"

	"seclens/internal/report"
)

const (
	extGreeting = "220 mail.example.com ESMTP\r\n"
	extPreEHLO  = "250-mail.example.com\r\n250-SIZE 52428800\r\n250-8bitmime\r\n250-AUTH PLAIN LOGIN\r\n250-pipelining\r\n250 STARTTLS\r\n"
	extPostOK   = "250-mail.example.com\r\n250-SIZE 10485760\r\n250-REQUIRETLS\r\n250-SMTPUTF8\r\n250-AUTH PLAIN\r\n250 8BITMIME\r\n"
)

// postTLS drives the server side after the handshake and returns the
// commands it saw.
type postTLS func(c net.Conn, br *bufio.Reader, seen *[]string)

// speakExt runs one session against an in-memory server. It returns the
// observation and every command line the server received, plain and TLS.
func speakExt(t *testing.T, ext bool, pre string, post postTLS) (Observation, []string) {
	t.Helper()
	now := time.Now()
	ca, caKey := mintCA(t, now)
	leaf := mintPair(t, ca, caKey, []string{"mail.example.com"}, now.Add(-time.Hour), now.Add(time.Hour))
	ln := listenLocal(t)
	done := make(chan []string, 1)
	go func() {
		var seen []string
		defer func() { done <- seen }()
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		fmt.Fprint(c, extGreeting)
		br := bufio.NewReader(c)
		for {
			line, err := br.ReadString('\n')
			if err != nil {
				return
			}
			line = strings.TrimSpace(line)
			seen = append(seen, line)
			switch {
			case strings.HasPrefix(line, "EHLO"):
				fmt.Fprint(c, pre)
			case line == "STARTTLS":
				fmt.Fprint(c, "220 go ahead\r\n")
				srv := tls.Server(c, &tls.Config{Certificates: []tls.Certificate{leaf}})
				if srv.Handshake() != nil {
					return
				}
				post(srv, bufio.NewReader(srv), &seen)
				return
			default:
				return
			}
		}
	}()
	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	got := readSessionExt(ctx, conn, "mail.example.com", poolOf(ca), now, ext)
	select {
	case seen := <-done:
		return got, seen
	case <-time.After(5 * time.Second):
		t.Fatal("server did not finish")
		return got, nil
	}
}

// serveEHLOThenQuit answers one post-TLS EHLO with reply and waits for QUIT.
func serveEHLOThenQuit(reply string) postTLS {
	return func(c net.Conn, br *bufio.Reader, seen *[]string) {
		for {
			line, err := br.ReadString('\n')
			if err != nil {
				return
			}
			line = strings.TrimSpace(line)
			*seen = append(*seen, "TLS:"+line)
			if strings.HasPrefix(line, "EHLO") {
				fmt.Fprint(c, reply)
				continue
			}
			return
		}
	}
}

func TestExtensionsOffParity(t *testing.T) {
	got, seen := speakExt(t, false, extPreEHLO, serveEHLOThenQuit(extPostOK))
	want := []string{"EHLO seclens.one", "STARTTLS", "TLS:QUIT"}
	if !reflect.DeepEqual(seen, want) {
		t.Fatalf("wire=%v want %v", seen, want)
	}
	h := got.Host
	if h.EHLOExt != nil || h.EHLOExtTLS != nil || h.RequireTLS || h.AuthBeforeTLS || h.SizeLimit != 0 {
		t.Fatalf("extension fields set with option off: %+v", h)
	}
	if h.Error != "" || !h.Reachable || h.STARTTLS != report.MXTLSSTARTTLSOffered {
		t.Fatalf("%+v", h)
	}
}

func TestMXTLSHostJSONUnchangedWhenOff(t *testing.T) {
	days := 5
	h := report.MXTLSHost{Host: "mail.example.com", Reachable: true, TLSVersion: "TLS1.3", Names: []string{"mail.example.com"},
		NotAfter: "2030-01-01T00:00:00Z", STARTTLS: "offered", DaysUntilExpiry: &days, Chain: "trusted", SelfSigned: "no",
		Cipher: "TLS_AES_128_GCM_SHA256", BannerHost: "mail.example.com", BannerMatch: "match", EHLOHost: "mail.example.com",
		EHLOMatch: "match", PTRNames: []string{"mail.example.com"}, PTRMatch: "match"}
	b, err := json.Marshal(h)
	if err != nil {
		t.Fatal(err)
	}
	// Captured from the struct before the extension fields were added.
	want := `{"Host":"mail.example.com","Reachable":true,"TLSVersion":"TLS1.3","Names":["mail.example.com"],"NotAfter":"2030-01-01T00:00:00Z","STARTTLS":"offered","DaysUntilExpiry":5,"Chain":"trusted","SelfSigned":"no","Cipher":"TLS_AES_128_GCM_SHA256","BannerHost":"mail.example.com","BannerMatch":"match","EHLOHost":"mail.example.com","EHLOMatch":"match","PTRNames":["mail.example.com"],"PTRMatch":"match"}`
	if string(b) != want {
		t.Fatalf("got  %s\nwant %s", b, want)
	}
}

func TestExtensionsBothLists(t *testing.T) {
	got, seen := speakExt(t, true, extPreEHLO, serveEHLOThenQuit(extPostOK))
	want := []string{"EHLO seclens.one", "STARTTLS", "TLS:EHLO seclens.one", "TLS:QUIT"}
	if !reflect.DeepEqual(seen, want) {
		t.Fatalf("wire=%v want %v", seen, want)
	}
	h := got.Host
	if !reflect.DeepEqual(h.EHLOExt, []string{"8BITMIME", "AUTH", "PIPELINING", "SIZE", "STARTTLS"}) {
		t.Fatalf("pre=%v", h.EHLOExt)
	}
	if !reflect.DeepEqual(h.EHLOExtTLS, []string{"8BITMIME", "AUTH", "REQUIRETLS", "SIZE", "SMTPUTF8"}) {
		t.Fatalf("post=%v", h.EHLOExtTLS)
	}
	if !h.RequireTLS || !h.AuthBeforeTLS || h.SizeLimit != 10485760 {
		t.Fatalf("%+v", h)
	}
	if h.Error != "" || h.Chain != report.MXTLSChainTrusted {
		t.Fatalf("existing fields changed: %+v", h)
	}
	for _, kw := range append(h.EHLOExt, h.EHLOExtTLS...) {
		if strings.Contains(kw, "PLAIN") || strings.Contains(kw, "LOGIN") {
			t.Fatalf("auth mechanism leaked: %s", kw)
		}
	}
}

func TestExtensionsPostTLSFailureKeepsExistingFields(t *testing.T) {
	off, _ := speakExt(t, false, extPreEHLO, func(net.Conn, *bufio.Reader, *[]string) {})
	cases := map[string]postTLS{
		"close": func(net.Conn, *bufio.Reader, *[]string) {},
		"hang": func(c net.Conn, br *bufio.Reader, _ *[]string) {
			_, _ = br.ReadString('\n')
			time.Sleep(2500 * time.Millisecond) // past the 2s test deadline
		},
		"error code": serveEHLOThenQuit("502 not implemented\r\n"),
		"garbage":    serveEHLOThenQuit("hello there\r\n"),
	}
	for name, post := range cases {
		t.Run(name, func(t *testing.T) {
			start := time.Now()
			got, _ := speakExt(t, true, extPreEHLO, post)
			if time.Since(start) > 4*time.Second {
				t.Fatalf("took %v", time.Since(start))
			}
			h := got.Host
			if h.EHLOExtTLS != nil || h.RequireTLS {
				t.Fatalf("post-TLS data despite failure: %+v", h)
			}
			if len(h.EHLOExt) == 0 || !h.AuthBeforeTLS {
				t.Fatalf("pre-TLS list lost: %+v", h)
			}
			// Every pre-existing field matches an option-off run.
			h.EHLOExt, h.AuthBeforeTLS, h.SizeLimit = nil, false, 0
			// Certificates are minted per run; compare their time-derived fields apart.
			h.NotAfter, h.DaysUntilExpiry = "", nil
			offHost := off.Host
			offHost.NotAfter, offHost.DaysUntilExpiry = "", nil
			if !reflect.DeepEqual(h, offHost) {
				t.Fatalf("got %+v\noff %+v", h, offHost)
			}
		})
	}
}

func TestExtensionsHostileReply(t *testing.T) {
	var b strings.Builder
	b.WriteString("250-mail.example.com\r\n")
	b.WriteString("250-" + strings.Repeat("A", 500) + "\r\n")
	b.WriteString("250-bad_kw x\r\n250-é\r\n250-X=Y\r\n250-AUTH=LOGIN\r\n250-STARTTLS\r\n250-size 99999999999999999999\r\n250-\r\n")
	for i := 0; i < 100; i++ {
		fmt.Fprintf(&b, "250-X%03d\r\n", i)
	}
	b.WriteString("250 ok\r\n")
	got, _ := speakExt(t, true, b.String(), serveEHLOThenQuit(b.String()))
	h := got.Host
	if len(h.EHLOExt) != maxExtKeywords || len(h.EHLOExtTLS) != maxExtKeywords {
		t.Fatalf("len=%d/%d", len(h.EHLOExt), len(h.EHLOExtTLS))
	}
	if h.EHLOExt[0] != "AUTH" || !h.AuthBeforeTLS {
		t.Fatalf("%v", h.EHLOExt[:3])
	}
	if h.SizeLimit != 0 {
		t.Fatalf("overflowing SIZE accepted: %d", h.SizeLimit)
	}
	for _, kw := range h.EHLOExt {
		if !validKeyword(kw) {
			t.Fatalf("invalid keyword kept: %q", kw)
		}
	}
}

func TestExtensionsOversizedTLSReplyDoesNotHang(t *testing.T) {
	huge := "250-mail.example.com\r\n" + strings.Repeat("250-"+strings.Repeat("Z", 900)+"\r\n", 200) + "250 ok\r\n"
	got, _ := speakExt(t, true, extPreEHLO, serveEHLOThenQuit(huge))
	if got.Host.EHLOExtTLS != nil || len(got.Host.EHLOExt) == 0 {
		t.Fatalf("%+v", got.Host)
	}
}

func TestExtensionsPlaintextServerRecordsPreList(t *testing.T) {
	ln := listenLocal(t)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		fmt.Fprint(c, extGreeting)
		br := bufio.NewReader(c)
		_, _ = br.ReadString('\n')
		fmt.Fprint(c, "250-mail.example.com\r\n250 SMTPUTF8\r\n")
		_, _ = br.ReadString('\n')
	}()
	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	got := readSessionExt(context.Background(), conn, "mail.example.com", nil, time.Now(), true)
	if got.Host.Error != report.MXTLSErrNoSTARTTLS || !reflect.DeepEqual(got.Host.EHLOExt, []string{"SMTPUTF8"}) {
		t.Fatalf("%+v", got.Host)
	}
}

func TestSessionPassesExtensionsOption(t *testing.T) {
	now := time.Now()
	ca, caKey := mintCA(t, now)
	leaf := mintPair(t, ca, caKey, []string{"mail.example.com"}, now.Add(-time.Hour), now.Add(time.Hour))
	ln := listenLocal(t)
	go serveN(ln, leaf, 2)
	sess := NewSession(Deps{
		DNS: &resolveStub{ips: []net.IP{net.ParseIP("1.2.3.4")}}, Gate: shapeGate{}, IPGuard: ipGuardStub{},
		Now: func() time.Time { return now }, Roots: poolOf(ca), Extensions: true,
		Dial: func(context.Context, string, string) (net.Conn, error) { return net.Dial("tcp", ln.Addr().String()) },
	})
	got := sess.Probe(context.Background(), "mail.example.com").Host
	if !reflect.DeepEqual(got.EHLOExt, []string{"STARTTLS"}) {
		t.Fatalf("%+v", got)
	}
}

func TestParseExtensionsDeterministic(t *testing.T) {
	lines := []string{"250-x", "250-b", "250-A", "250-b", "250 c-d"}
	a := parseExtensions(lines).keywords
	if !reflect.DeepEqual(a, []string{"A", "B", "C-D"}) {
		t.Fatalf("%v", a)
	}
}
