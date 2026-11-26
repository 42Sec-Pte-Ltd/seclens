package dnsrr

import "testing"

func TestGenericRDATA(t *testing.T) {
	got, ok := GenericRDATA(`\# 5 00 05 69 7373`)
	if !ok || len(got) != 5 || got[1] != 5 || string(got[2:]) != "iss" {
		t.Fatalf("got=%v ok=%v", got, ok)
	}
	for _, bad := range []string{``, `0 issue "ca.example"`, `\# 4 0005`, `\# x 00`, `\# 1 zz`} {
		if _, ok := GenericRDATA(bad); ok {
			t.Errorf("GenericRDATA(%q) ok", bad)
		}
	}
}

func TestTrimDot(t *testing.T) {
	if got := TrimDot(" Mail.Example.COM. "); got != "mail.example.com" {
		t.Fatalf("got %q", got)
	}
	if got := TrimDot("."); got != "" {
		t.Fatalf("root got %q", got)
	}
}
