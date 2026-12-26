package assessor

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"seclens/internal/report"
)

const (
	resolverDoH    = "doh"
	resolverSystem = "system"
	resolverStub   = "stub"
)

const (
	// stubTimeout bounds one query over UDP, and once more over TCP when the answer
	// is truncated.
	stubTimeout = 5 * time.Second
	// stubRetryStep is how long one datagram may stay unanswered before the next one.
	stubRetryStep = 1500 * time.Millisecond
	// stubUDPSize is the answer size the EDNS option of every query allows.
	stubUDPSize = 4096
)

const maxTXTCNAMEDepth = 5

// stubBuffers holds receive buffers. The extra byte shows an answer that is longer
// than allowed, which the socket would cut without an error.
var stubBuffers = sync.Pool{New: func() any { return new([stubUDPSize + 1]byte) }}

// stubClient speaks DNS over UDP, and TCP when the answer is truncated.
// It does not treat the AD bit as a validation result.
type stubClient struct {
	addr    string
	initErr error
	// retryStep overrides stubRetryStep when positive (tests).
	retryStep time.Duration
}

func (s *stubClient) reportsAD() bool { return false }

func classifyResolver(spec string) (kind, addr string) {
	s := strings.TrimSpace(spec)
	if strings.EqualFold(s, "system") {
		return resolverSystem, ""
	}
	host, port, err := net.SplitHostPort(s)
	if err == nil && host != "" {
		if _, nerr := strconv.Atoi(port); nerr == nil {
			return resolverStub, s
		}
	}
	return resolverDoH, ""
}

func systemResolverAddr() (string, error) {
	b, err := os.ReadFile("/etc/resolv.conf")
	if err != nil {
		return "", fmt.Errorf("system resolver: %w", err)
	}
	for _, line := range strings.Split(string(b), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 || fields[0] != "nameserver" {
			continue
		}
		host := fields[1]
		if _, _, err := net.SplitHostPort(host); err == nil {
			return host, nil
		}
		return net.JoinHostPort(host, "53"), nil
	}
	return "", fmt.Errorf("system resolver: no nameserver in /etc/resolv.conf")
}

func (s *stubClient) LookupTXT(ctx context.Context, name string) ([]string, error) {
	txts, _, err := s.LookupTXTMeta(ctx, name)
	return txts, err
}

func (s *stubClient) LookupTXTMeta(ctx context.Context, name string) ([]string, int, error) {
	return s.lookupTXTFollow(ctx, strings.TrimSuffix(name, "."), 0)
}

func (s *stubClient) lookupTXTFollow(ctx context.Context, name string, depth int) ([]string, int, error) {
	if depth > maxTXTCNAMEDepth {
		return nil, -1, fmt.Errorf("txt cname depth exceeded")
	}
	rcode, answers, err := s.query(ctx, name, 16)
	if err != nil {
		return nil, -1, err
	}
	if rcode == rcodeNXDomain {
		return nil, 3, nil
	}
	if rcodeFailed(rcode) {
		return nil, rcode, &RCodeError{Name: name, QType: 16, RCode: rcode}
	}
	var out []string
	var cname string
	for _, a := range answers {
		switch a.typ {
		case 16:
			if a.data != "" {
				out = append(out, a.data)
			}
		case 5:
			if cname == "" {
				cname = a.data
			}
		}
	}
	if len(out) > 0 {
		return out, rcode, nil
	}
	if cname != "" && !strings.EqualFold(cname, name) {
		return s.lookupTXTFollow(ctx, cname, depth+1)
	}
	return nil, rcode, nil
}

func (s *stubClient) LookupMX(ctx context.Context, name string) ([]report.MXRecord, error) {
	rcode, answers, err := s.query(ctx, name, 15)
	if err != nil {
		return nil, err
	}
	var raw []string
	for _, a := range answers {
		if a.typ == 15 {
			raw = append(raw, a.data)
		}
	}
	return mxFromDoH(rcode, raw...)
}

func (s *stubClient) LookupRRWithMeta(ctx context.Context, name string, qtype uint16) (QueryResult, error) {
	rcode, answers, err := s.query(ctx, name, qtype)
	if err != nil {
		return QueryResult{}, err
	}
	noAlias := !slices.ContainsFunc(answers, func(a wireRR) bool { return a.typ == 5 })
	if rcode == 3 {
		return QueryResult{Status: rcode, ADUnavailable: true, NoAlias: noAlias}, nil
	}
	var out []RR
	for _, a := range answers {
		if a.typ != qtype {
			continue
		}
		out = append(out, RR{Name: name, Type: qtype, Data: a.data, TTL: a.ttl})
	}
	return QueryResult{RRs: out, Status: rcode, ADUnavailable: true, NoAlias: noAlias}, nil
}

func (s *stubClient) LookupRR(ctx context.Context, name string, qtype uint16) ([]RR, error) {
	qr, err := s.LookupRRWithMeta(ctx, name, qtype)
	if err == nil && qr.Failed() {
		return nil, &RCodeError{Name: strings.TrimSuffix(name, "."), QType: qtype, RCode: qr.Status}
	}
	return qr.RRs, err
}

func (s *stubClient) LookupNS(ctx context.Context, name string) ([]string, error) {
	rcode, answers, err := s.query(ctx, name, 2)
	if err != nil {
		return nil, err
	}
	if rcode == rcodeNXDomain {
		return nil, nil
	}
	if rcodeFailed(rcode) {
		return nil, &RCodeError{Name: strings.TrimSuffix(name, "."), QType: 2, RCode: rcode}
	}
	var out []string
	for _, a := range answers {
		if a.typ == 2 && a.data != "" {
			out = append(out, strings.TrimSuffix(a.data, "."))
		}
	}
	return out, nil
}

func (s *stubClient) resolveHostIPs(ctx context.Context, host string) ([]net.IP, error) {
	var ips []net.IP
	var errs []error
	for _, qtype := range []uint16{1, 28} {
		// AAAA only matters without a public A.
		if qtype == 28 && hasPublicIP(ips) {
			break
		}
		rcode, answers, err := s.query(ctx, host, qtype)
		if err == nil && rcodeFailed(rcode) {
			err = &RCodeError{Name: strings.TrimSuffix(host, "."), QType: qtype, RCode: rcode}
		}
		if err != nil {
			errs = append(errs, err)
			continue
		}
		for _, a := range answers {
			if a.typ == qtype {
				if ip := net.ParseIP(a.data); ip != nil {
					ips = append(ips, ip)
				}
			}
		}
	}
	if len(ips) == 0 && len(errs) > 0 {
		return nil, errors.Join(errs...)
	}
	return ips, nil
}

type wireRR struct {
	typ  uint16
	ttl  int
	data string
}

// query asks the server, once per question within an assessment.
func (s *stubClient) query(ctx context.Context, name string, qtype uint16) (int, []wireRR, error) {
	a, err := dnsMemoFrom(ctx).do(ctx, newDNSQuestion(s, name, qtype), func() (dnsAnswer, error) {
		rcode, rrs, err := s.queryServer(ctx, name, qtype)
		return dnsAnswer{rcode: rcode, rrs: rrs}, err
	})
	return a.rcode, a.rrs, err
}

func (s *stubClient) queryServer(ctx context.Context, name string, qtype uint16) (int, []wireRR, error) {
	if s.initErr != nil {
		return 0, nil, s.initErr
	}
	if s.addr == "" {
		return 0, nil, fmt.Errorf("stub resolver: empty address")
	}
	msg, err := s.exchange(ctx, name, qtype)
	if err != nil {
		return 0, nil, err
	}
	return parseDNSMessage(msg, qtype)
}

func (s *stubClient) exchange(ctx context.Context, name string, qtype uint16) ([]byte, error) {
	msg, err := s.exchangeUDP(ctx, name, qtype)
	if err != nil {
		return nil, err
	}
	if len(msg) > stubUDPSize || len(msg) >= 3 && msg[2]&0x02 != 0 {
		return s.exchangeTCP(ctx, buildDNSQuery(name, qtype))
	}
	return msg, nil
}

// dial opens a connection that ends at the returned deadline or with ctx.
func (s *stubClient) dial(ctx context.Context, network string) (net.Conn, time.Time, error) {
	deadline := time.Now().Add(stubTimeout)
	if dl, ok := ctx.Deadline(); ok && dl.Before(deadline) {
		deadline = dl
	}
	d := net.Dialer{Deadline: deadline}
	conn, err := d.DialContext(ctx, network, s.addr)
	if err != nil {
		return nil, deadline, err
	}
	if err := conn.SetDeadline(deadline); err != nil {
		_ = conn.Close()
		return nil, deadline, err
	}
	return conn, deadline, nil
}

// exchangeUDP asks again every stubRetryStep, because one lost datagram would
// otherwise fail the whole lookup. A late answer to an earlier datagram still counts.
// Datagrams with a foreign ID are skipped. No answer in time is an error, never an
// empty result.
func (s *stubClient) exchangeUDP(ctx context.Context, name string, qtype uint16) ([]byte, error) {
	conn, deadline, err := s.dial(ctx, "udp")
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	step := s.retryStep
	if step <= 0 {
		step = stubRetryStep
	}
	buf := stubBuffers.Get().(*[stubUDPSize + 1]byte)
	defer stubBuffers.Put(buf)
	var sent [][]byte
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		query := buildDNSQuery(name, qtype)
		if _, err := conn.Write(query); err != nil {
			return nil, err
		}
		sent = append(sent, query)
		until := time.Now().Add(step)
		if until.After(deadline) {
			until = deadline
		}
		if err := conn.SetReadDeadline(until); err != nil {
			return nil, err
		}
		for {
			n, err := conn.Read(buf[:])
			if errors.Is(err, os.ErrDeadlineExceeded) && time.Now().Before(deadline) {
				break
			}
			if err != nil {
				return nil, err
			}
			if slices.ContainsFunc(sent, func(q []byte) bool { return sameQueryID(q, buf[:n]) }) {
				return bytes.Clone(buf[:n]), nil
			}
		}
	}
}

func (s *stubClient) exchangeTCP(ctx context.Context, query []byte) ([]byte, error) {
	if len(query) > 0xFFFF {
		return nil, fmt.Errorf("stub resolver: query longer than 65535 bytes")
	}
	conn, _, err := s.dial(ctx, "tcp")
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	frame := make([]byte, 2+len(query))
	binary.BigEndian.PutUint16(frame[:2], uint16(len(query))) // #nosec G115 -- length checked against 0xFFFF
	copy(frame[2:], query)
	if _, err := conn.Write(frame); err != nil {
		return nil, err
	}
	var nbuf [2]byte
	if _, err := io.ReadFull(conn, nbuf[:]); err != nil {
		return nil, err
	}
	n := int(binary.BigEndian.Uint16(nbuf[:]))
	if n < 12 {
		return nil, fmt.Errorf("stub resolver: bad tcp length %d", n)
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(conn, buf); err != nil {
		return nil, err
	}
	if !sameQueryID(query, buf) {
		return nil, fmt.Errorf("stub resolver: response id mismatch")
	}
	return buf, nil
}

func sameQueryID(query, resp []byte) bool {
	return len(query) >= 2 && len(resp) >= 2 && query[0] == resp[0] && query[1] == resp[1]
}

func buildDNSQuery(name string, qtype uint16) []byte {
	var id [2]byte
	_, _ = rand.Read(id[:])
	qname := encodeDNSName(name)
	hdr := make([]byte, 12)
	copy(hdr[0:2], id[:])
	binary.BigEndian.PutUint16(hdr[2:4], 0x0100)
	binary.BigEndian.PutUint16(hdr[4:6], 1)
	binary.BigEndian.PutUint16(hdr[10:12], 1)
	var qtypeBytes [2]byte
	binary.BigEndian.PutUint16(qtypeBytes[:], qtype)
	out := append(hdr, qname...)
	out = append(out, qtypeBytes[0], qtypeBytes[1], 0x00, 0x01)
	out = append(out,
		0,
		0x00, 0x29,
		stubUDPSize>>8, stubUDPSize&0xFF,
		0, 0, 0, 0,
		0, 0,
	)
	return out
}

func labelLen(label string) byte {
	n := len(label)
	if n > 63 {
		n = 63
	}
	return byte(n) // #nosec G115 -- DNS labels are capped at 63 octets above
}

func encodeDNSName(name string) []byte {
	name = strings.TrimSuffix(strings.TrimSpace(name), ".")
	if name == "" {
		return []byte{0}
	}
	var b []byte
	for _, label := range strings.Split(name, ".") {
		if label == "" || len(label) > 63 {
			continue
		}
		b = append(b, labelLen(label))
		b = append(b, label...)
	}
	return append(b, 0)
}

func decodeDNSName(msg []byte, off int) (string, int, error) {
	var labels []string
	jumped := false
	end := off
	for hops := 0; hops < 20; hops++ {
		if off >= len(msg) {
			return "", 0, fmt.Errorf("name out of range")
		}
		n := int(msg[off])
		if n == 0 {
			if !jumped {
				end = off + 1
			}
			return strings.Join(labels, "."), end, nil
		}
		if n&0xC0 == 0xC0 {
			if off+1 >= len(msg) {
				return "", 0, fmt.Errorf("bad compression pointer")
			}
			ptr := int(n&0x3F)<<8 | int(msg[off+1])
			if ptr >= len(msg) {
				return "", 0, fmt.Errorf("compression pointer out of range")
			}
			if !jumped {
				end = off + 2
			}
			off = ptr
			jumped = true
			continue
		}
		if n&0xC0 != 0 {
			return "", 0, fmt.Errorf("unsupported name label")
		}
		off++
		if off+n > len(msg) {
			return "", 0, fmt.Errorf("label out of range")
		}
		labels = append(labels, string(msg[off:off+n]))
		off += n
	}
	return "", 0, fmt.Errorf("name compression loop")
}

func parseDNSMessage(msg []byte, qtype uint16) (int, []wireRR, error) {
	if len(msg) < 12 {
		return 0, nil, fmt.Errorf("short dns message")
	}
	rcode := int(msg[3] & 0x0F)
	qd := int(binary.BigEndian.Uint16(msg[4:6]))
	an := int(binary.BigEndian.Uint16(msg[6:8]))
	off := 12
	for i := 0; i < qd; i++ {
		_, next, err := decodeDNSName(msg, off)
		if err != nil {
			return 0, nil, err
		}
		if next+4 > len(msg) {
			return 0, nil, fmt.Errorf("short question")
		}
		off = next + 4
	}
	var answers []wireRR
	for i := 0; i < an; i++ {
		_, next, err := decodeDNSName(msg, off)
		if err != nil {
			return 0, nil, err
		}
		if next+10 > len(msg) {
			return 0, nil, fmt.Errorf("short rr")
		}
		typ := binary.BigEndian.Uint16(msg[next : next+2])
		ttl := int(binary.BigEndian.Uint32(msg[next+4 : next+8]))
		rdlen := int(binary.BigEndian.Uint16(msg[next+8 : next+10]))
		rdataOff := next + 10
		if rdataOff+rdlen > len(msg) {
			return 0, nil, fmt.Errorf("short rdata")
		}
		rdata := msg[rdataOff : rdataOff+rdlen]
		data, err := presentRData(msg, typ, rdata, rdataOff)
		if err != nil {
			return 0, nil, err
		}
		if typ == qtype || typ == 5 {
			answers = append(answers, wireRR{typ: typ, ttl: ttl, data: data})
		}
		off = rdataOff + rdlen
	}
	return rcode, answers, nil
}

func presentRData(msg []byte, typ uint16, rdata []byte, rdataOff int) (string, error) {
	switch typ {
	case 1:
		if len(rdata) != 4 {
			return "", fmt.Errorf("bad A rdata")
		}
		return net.IP(rdata).String(), nil
	case 28:
		if len(rdata) != 16 {
			return "", fmt.Errorf("bad AAAA rdata")
		}
		return net.IP(rdata).String(), nil
	case 2, 5:
		name, _, err := decodeDNSName(msg, rdataOff)
		return name, err
	case 15:
		if len(rdata) < 3 {
			return "", fmt.Errorf("bad MX rdata")
		}
		pref := binary.BigEndian.Uint16(rdata[:2])
		name, _, err := decodeDNSName(msg, rdataOff+2)
		if err != nil {
			return "", err
		}
		return fmt.Sprintf("%d %s.", pref, name), nil
	case 16:
		var b strings.Builder
		for i := 0; i < len(rdata); {
			n := int(rdata[i])
			i++
			if i+n > len(rdata) {
				return "", fmt.Errorf("bad TXT rdata")
			}
			b.Write(rdata[i : i+n])
			i += n
		}
		return b.String(), nil
	case 43:
		if len(rdata) < 4 {
			return "", fmt.Errorf("bad DS rdata")
		}
		return fmt.Sprintf("%d %d %d %s",
			binary.BigEndian.Uint16(rdata[:2]),
			rdata[2],
			rdata[3],
			strings.ToUpper(hex.EncodeToString(rdata[4:])),
		), nil
	case 48:
		if len(rdata) < 4 {
			return "", fmt.Errorf("bad DNSKEY rdata")
		}
		return fmt.Sprintf("%d %d %d %s",
			binary.BigEndian.Uint16(rdata[:2]),
			rdata[2],
			rdata[3],
			base64.StdEncoding.EncodeToString(rdata[4:]),
		), nil
	case 52:
		if len(rdata) < 3 {
			return "", fmt.Errorf("bad TLSA rdata")
		}
		return fmt.Sprintf("%d %d %d %s", rdata[0], rdata[1], rdata[2], strings.ToUpper(hex.EncodeToString(rdata[3:]))), nil
	default:
		return hex.EncodeToString(rdata), nil
	}
}
