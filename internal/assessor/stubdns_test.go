package assessor

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"testing"
	"time"
)

func TestClassifyResolver(t *testing.T) {
	t.Parallel()
	cases := []struct {
		in, kind, addr string
	}{
		{"cloudflare,google", resolverDoH, ""},
		{"system", resolverSystem, ""},
		{"SYSTEM", resolverSystem, ""},
		{"127.0.0.1:53", resolverStub, "127.0.0.1:53"},
		{"[::1]:53", resolverStub, "[::1]:53"},
		{"dns.google", resolverDoH, ""},
	}
	for _, tc := range cases {
		kind, addr := classifyResolver(tc.in)
		if kind != tc.kind || addr != tc.addr {
			t.Errorf("classify(%q)=%s %q want %s %q", tc.in, kind, addr, tc.kind, tc.addr)
		}
	}
}

func TestStubClientMXAndNXDOMAIN(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()

	go serveStubFixture(t, pc)

	c := &stubClient{addr: pc.LocalAddr().String()}
	if c.reportsAD() {
		t.Fatal("stub resolver must not report AD")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	mxs, err := c.LookupMX(ctx, "example.com")
	if err != nil {
		t.Fatal(err)
	}
	if len(mxs) != 1 || mxs[0].Pref != 10 || mxs[0].Host != "mail.example.com" {
		t.Fatalf("mx=%+v", mxs)
	}
	txts, rcode, err := c.LookupTXTMeta(ctx, "example.com")
	if err != nil || rcode != 0 || len(txts) != 1 || txts[0] != "v=spf1 -all" {
		t.Fatalf("txt=%v rcode=%d err=%v", txts, rcode, err)
	}
	_, err = c.LookupMX(ctx, "missing.example")
	if !errors.Is(err, errMXNXDOMAIN) {
		t.Fatalf("nxdomain err=%v", err)
	}
}

func serveStubFixture(t *testing.T, pc net.PacketConn) {
	t.Helper()
	buf := make([]byte, 1500)
	for {
		n, addr, err := pc.ReadFrom(buf)
		if err != nil {
			return
		}
		query := append([]byte(nil), buf[:n]...)
		if len(query) < 12 {
			continue
		}
		name, qend, err := decodeDNSName(query, 12)
		if err != nil || qend+4 > len(query) {
			continue
		}
		qtype := binary.BigEndian.Uint16(query[qend : qend+2])
		var resp []byte
		switch {
		case name == "missing.example":
			resp = dnsResponse(query[:2], query[12:qend+4], 3, nil)
		case qtype == 16:
			resp = dnsResponse(query[:2], query[12:qend+4], 0, []byte(txtAnswer()))
		case qtype == 15:
			resp = dnsResponse(query[:2], query[12:qend+4], 0, []byte(mxAnswer()))
		default:
			resp = dnsResponse(query[:2], query[12:qend+4], 0, nil)
		}
		_, _ = pc.WriteTo(resp, addr)
	}
}

func dnsResponse(id, question []byte, rcode int, answer []byte) []byte {
	hdr := make([]byte, 12)
	copy(hdr[0:2], id)
	hdr[2] = 0x81
	hdr[3] = byte(rcode)
	binary.BigEndian.PutUint16(hdr[4:6], 1)
	if len(answer) > 0 {
		binary.BigEndian.PutUint16(hdr[6:8], 1)
	}
	out := append(hdr, question...)
	return append(out, answer...)
}

func mxAnswer() []byte {
	// pointer to the question name at offset 12, type MX, pref 10, mail.example.com
	var b []byte
	b = append(b, 0xC0, 0x0C, 0x00, 0x0F, 0x00, 0x01, 0, 0, 0, 60, 0, 0)
	rdata := append([]byte{0, 10}, encodeDNSName("mail.example.com")...)
	binary.BigEndian.PutUint16(b[len(b)-2:], uint16(len(rdata)))
	return append(b, rdata...)
}

func txtAnswer() []byte {
	txt := []byte("v=spf1 -all")
	rdata := append([]byte{byte(len(txt))}, txt...)
	var b []byte
	b = append(b, 0xC0, 0x0C, 0x00, 0x10, 0x00, 0x01, 0, 0, 0, 60, 0, 0)
	binary.BigEndian.PutUint16(b[len(b)-2:], uint16(len(rdata)))
	return append(b, rdata...)
}

func TestSetDefaultResolverHostPortDoesNotReportAD(t *testing.T) {
	defaultResolverMu.Lock()
	oldClient := DefaultClient
	oldKey := defaultResolverKey
	defaultResolverMu.Unlock()
	t.Cleanup(func() {
		defaultResolverMu.Lock()
		DefaultClient = oldClient
		defaultResolverKey = oldKey
		defaultResolverMu.Unlock()
	})
	SetDefaultResolver("127.0.0.1:9")
	if resolverReportsAD() {
		t.Fatal("host:port resolver reported AD")
	}
	SetDefaultResolver("system")
	if resolverReportsAD() {
		t.Fatal("system resolver reported AD")
	}
}

// stubServer answers UDP queries on a local port through answer. A nil reply sends nothing.
func stubServer(t testing.TB, answer func(n int, query []byte, reply func([]byte))) *stubClient {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	go func() {
		buf := make([]byte, 1500)
		for n := 0; ; n++ {
			size, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			answer(n, bytes.Clone(buf[:size]), func(b []byte) { _, _ = pc.WriteTo(b, addr) })
		}
	}()
	return &stubClient{addr: pc.LocalAddr().String()}
}

// stubTXT is the answer "v=spf1 -all" to a TXT query.
func stubTXT(query []byte) []byte {
	_, end, _ := decodeDNSName(query, 12)
	return dnsResponse(query[:2], query[12:end+4], 0, txtAnswer())
}

func TestStubAsksAgainAfterLostDatagram(t *testing.T) {
	var mu sync.Mutex
	ids := map[string]map[string]bool{}
	c := stubServer(t, func(n int, query []byte, reply func([]byte)) {
		name, _, _ := decodeDNSName(query, 12)
		mu.Lock()
		if ids[name] == nil {
			ids[name] = map[string]bool{}
		}
		if ids[name][string(query[:2])] {
			t.Errorf("%s: the same query ID was sent twice", name)
		}
		ids[name][string(query[:2])] = true
		mu.Unlock()
		if n%3 != 0 {
			reply(stubTXT(query))
		}
	})
	c.retryStep = 50 * time.Millisecond
	retried := 0
	for i := range 9 {
		name := fmt.Sprintf("d%d.example", i)
		txts, err := c.LookupTXT(context.Background(), name)
		if err != nil || len(txts) != 1 {
			t.Fatalf("%s: txts=%v err=%v", name, txts, err)
		}
		mu.Lock()
		if len(ids[name]) > 1 {
			retried++
		}
		mu.Unlock()
	}
	if retried == 0 {
		t.Fatal("no datagram was lost, the test proves nothing")
	}
}

// A resolver that needs longer than one step still gets its answer accepted.
func TestStubAcceptsLateAnswerToFirstDatagram(t *testing.T) {
	var first []byte
	c := stubServer(t, func(n int, query []byte, reply func([]byte)) {
		if n == 0 {
			first = query
			return
		}
		if n == 1 {
			reply(stubTXT(first))
		}
	})
	c.retryStep = 50 * time.Millisecond
	if txts, err := c.LookupTXT(context.Background(), "example.com"); err != nil || len(txts) != 1 {
		t.Fatalf("txts=%v err=%v", txts, err)
	}
}

func TestStubSkipsForeignID(t *testing.T) {
	c := stubServer(t, func(_ int, query []byte, reply func([]byte)) {
		foreign := stubTXT(query)
		foreign[0] ^= 0xFF
		foreign[3] = 3 // NXDOMAIN must not be believed
		reply(foreign)
		reply([]byte{1})
		reply(stubTXT(query))
	})
	if txts, err := c.LookupTXT(context.Background(), "example.com"); err != nil || len(txts) != 1 {
		t.Fatalf("txts=%v err=%v", txts, err)
	}
}

// No answer is an error for every kind of lookup, never "no record".
func TestStubSilentServerIsAnError(t *testing.T) {
	c := stubServer(t, func(int, []byte, func([]byte)) {})
	c.retryStep = 30 * time.Millisecond
	for name, lookup := range map[string]func(context.Context) error{
		"TXT": func(ctx context.Context) error { _, err := c.LookupTXT(ctx, "example.com"); return err },
		"MX":  func(ctx context.Context) error { _, err := c.LookupMX(ctx, "example.com"); return err },
		"NS":  func(ctx context.Context) error { _, err := c.LookupNS(ctx, "example.com"); return err },
		"TLSA": func(ctx context.Context) error {
			_, err := c.LookupRRWithMeta(ctx, "example.com", 52)
			return err
		},
		"address": func(ctx context.Context) error { _, err := c.resolveHostIPs(ctx, "example.com"); return err },
	} {
		ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
		if err := lookup(ctx); err == nil || errors.Is(err, errMXNXDOMAIN) {
			t.Errorf("%s: err=%v, want a timeout", name, err)
		}
		cancel()
	}
}

// A truncated answer, marked with TC or only too long for the buffer, is read over TCP.
func TestStubTruncatedAnswerUsesTCP(t *testing.T) {
	for name, truncated := range map[string]func(query []byte) []byte{
		"TC bit": func(query []byte) []byte {
			_, end, _ := decodeDNSName(query, 12)
			resp := dnsResponse(query[:2], query[12:end+4], 0, nil)
			resp[2] |= 0x02
			return resp
		},
		"too long": func(query []byte) []byte {
			_, end, _ := decodeDNSName(query, 12)
			rdata := bytes.Repeat(append([]byte{255}, make([]byte, 255)...), 18)
			rr := append([]byte{0xC0, 0x0C, 0, 16, 0, 1, 0, 0, 0, 60}, byte(len(rdata)>>8), byte(len(rdata)))
			return dnsResponse(query[:2], query[12:end+4], 0, append(rr, rdata...))
		},
	} {
		t.Run(name, func(t *testing.T) {
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			pc, err := net.ListenPacket("udp", ln.Addr().String())
			if err != nil {
				t.Skipf("no UDP on the TCP port: %v", err)
			}
			defer pc.Close()
			go func() {
				buf := make([]byte, 1500)
				n, addr, err := pc.ReadFrom(buf)
				if err == nil {
					_, _ = pc.WriteTo(truncated(buf[:n]), addr)
				}
			}()
			go func() {
				conn, err := ln.Accept()
				if err != nil {
					return
				}
				defer conn.Close()
				var size [2]byte
				if _, err := io.ReadFull(conn, size[:]); err != nil {
					return
				}
				query := make([]byte, binary.BigEndian.Uint16(size[:]))
				if _, err := io.ReadFull(conn, query); err != nil {
					return
				}
				resp := stubTXT(query)
				binary.BigEndian.PutUint16(size[:], uint16(len(resp)))
				_, _ = conn.Write(append(size[:], resp...))
			}()
			c := &stubClient{addr: ln.Addr().String()}
			if txts, err := c.LookupTXT(context.Background(), "example.com"); err != nil || len(txts) != 1 {
				t.Fatalf("txts=%v err=%v", txts, err)
			}
		})
	}
}

func BenchmarkStubLookupTXT(b *testing.B) {
	c := stubServer(b, func(_ int, query []byte, reply func([]byte)) { reply(stubTXT(query)) })
	b.ReportAllocs()
	for b.Loop() {
		if _, err := c.LookupTXT(context.Background(), "example.com"); err != nil {
			b.Fatal(err)
		}
	}
}
