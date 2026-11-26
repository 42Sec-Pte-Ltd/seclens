package report

import (
	"bytes"
	"strings"
	"testing"
)

func TestProvidersPrintText(t *testing.T) {
	var buf bytes.Buffer
	(*ProvidersResult)(nil).printText(&buf)
	if buf.Len() != 0 {
		t.Fatal("nil result printed")
	}
	x := &ProvidersResult{
		Status: "info", Message: "Inbound mail via Google Workspace",
		Inbound:    []ProviderMatch{{ID: "google-workspace", Name: "Google Workspace", Source: "mx", Evidence: []string{"aspmx.l.google.com"}}},
		DNSHosting: []ProviderMatch{{ID: "ns1", Name: "NS1", Source: "ns", Evidence: []string{"a.nsone.net", "b.nsone.net"}}},
	}
	x.printText(&buf)
	out := buf.String()
	for _, want := range []string{"Providers (informational, not scored)", "Inbound: Google Workspace (mx: aspmx.l.google.com)", "DNS hosting: NS1 (ns: a.nsone.net, b.nsone.net)"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in %q", want, out)
		}
	}
}
