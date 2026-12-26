package assessor

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"seclens/internal/assessor/smtptls"
	"seclens/internal/report"
)

type daneDNSStub map[string]string

func (s daneDNSStub) ResolveHostIPs(_ context.Context, host string) ([]net.IP, error) {
	return []net.IP{net.ParseIP(s[host])}, nil
}

// servePlaintextSMTP answers one session without STARTTLS.
func servePlaintextSMTP(c net.Conn) {
	defer c.Close()
	br := bufio.NewReader(c)
	fmt.Fprint(c, "220 mx.example.com ESMTP\r\n")
	_, _ = br.ReadString('\n')
	fmt.Fprint(c, "250 mx.example.com\r\n")
	_, _ = br.ReadString('\n')
}

func TestApplyDANELiveProbesInParallel(t *testing.T) {
	names := []string{"a.example.com", "cached.example.com", "b.example.com", "b.example.com.", "c.example.com", "d.example.com"}
	dns := daneDNSStub{}
	for i, name := range []string{"a.example.com", "cached.example.com", "b.example.com", "c.example.com", "d.example.com"} {
		dns[name] = fmt.Sprintf("1.2.3.%d", i+1)
	}
	var mu sync.Mutex
	var dialed []string
	var parallel bool
	together := make(chan struct{})
	sess := smtptls.NewSession(smtptls.Deps{
		DNS:     dns,
		Gate:    stdGate{},
		IPGuard: mtastsIPGuard{},
		Dial: func(_ context.Context, _, addr string) (net.Conn, error) {
			mu.Lock()
			dialed = append(dialed, addr)
			n := len(dialed)
			mu.Unlock()
			// The first dial is the cached host; the next three must overlap.
			if n == 1+maxExtraDANEProbes {
				parallel = true
				close(together)
			}
			if n > 1 {
				select {
				case <-together:
				case <-time.After(2 * time.Second):
				}
			}
			client, server := net.Pipe()
			go servePlaintextSMTP(server)
			return client, nil
		},
	})
	sess.Probe(context.Background(), "cached.example.com")

	r := &report.Report{Domain: "example.com", DANE: &report.DANEResult{AdvertisedFor: names}}
	applyDANELive(context.Background(), r, sess, nil)

	if !parallel {
		t.Fatal("extra hosts were not dialed in parallel")
	}
	slices.Sort(dialed)
	want := []string{"1.2.3.1:25", "1.2.3.2:25", "1.2.3.3:25", "1.2.3.4:25"}
	if !slices.Equal(dialed, want) {
		t.Fatalf("dialed %v, want %v", dialed, want)
	}
	if len(r.DANE.Hosts) != len(names) {
		t.Fatalf("rows=%+v", r.DANE.Hosts)
	}
	for i, row := range r.DANE.Hosts {
		starttls := report.MXTLSSTARTTLSPlain
		if names[i] == "d.example.com" { // over the cap
			starttls = ""
		}
		if row.Host != names[i] || row.STARTTLS != starttls {
			t.Errorf("row %d = %+v, want host %s starttls %q", i, row, names[i], starttls)
		}
	}
}

// refuseSTARTTLSForNow offers STARTTLS and answers the command with a 454.
func refuseSTARTTLSForNow(c net.Conn) {
	defer c.Close()
	br := bufio.NewReader(c)
	fmt.Fprint(c, "220 mx.example.com ESMTP\r\n")
	_, _ = br.ReadString('\n')
	fmt.Fprint(c, "250 STARTTLS\r\n")
	_, _ = br.ReadString('\n')
	fmt.Fprint(c, "454 4.3.0 Try again later\r\n")
	_, _ = br.ReadString('\n') // QUIT
}

func TestApplyDANELiveTemporaryRefusalKeepsStatus(t *testing.T) {
	sess := smtptls.NewSession(smtptls.Deps{
		DNS:     daneDNSStub{"mx.example.com": "1.2.3.4"},
		Gate:    stdGate{},
		IPGuard: mtastsIPGuard{},
		Dial: func(context.Context, string, string) (net.Conn, error) {
			client, server := net.Pipe()
			go refuseSTARTTLSForNow(server)
			return client, nil
		},
	})
	r := &report.Report{Domain: "example.com", DANE: &report.DANEResult{
		Status:          "pass",
		Message:         "kept",
		DNSSECValidated: true,
		AdvertisedFor:   []string{"mx.example.com"},
		ParsedRecords: map[string][]report.TLSARecord{
			"mx.example.com": {{Raw: "3 1 1 " + strings.Repeat("ab", 32)}},
		},
	}}
	applyDANELive(context.Background(), r, sess, nil)

	if r.DANE.Status != "pass" || r.DANE.Message != "kept" || len(r.DANE.Issues) != 0 {
		t.Fatalf("status=%s message=%q issues=%v", r.DANE.Status, r.DANE.Message, r.DANE.Issues)
	}
	if len(r.DANE.Hosts) != 1 || r.DANE.Hosts[0].Live != report.DANELiveNotVerified {
		t.Fatalf("hosts=%+v", r.DANE.Hosts)
	}
}
