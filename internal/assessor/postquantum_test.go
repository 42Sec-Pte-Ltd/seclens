package assessor

import (
	"encoding/json"
	"reflect"
	"testing"

	"seclens/internal/report"
)

func pqMXReport(kx ...string) report.Report {
	hosts := make([]report.MXTLSHost, len(kx))
	names := []string{"mx1.example.com", "mx2.example.com", "mx3.example.com"}
	for i, k := range kx {
		hosts[i] = report.MXTLSHost{Host: names[i], Reachable: k != "", KeyExchange: k}
	}
	return report.Report{
		Domain: "example.com", Profile: ProfileMail,
		MTASTS: &report.MTASTSResult{MXTLS: &report.MXTLSResult{Hosts: hosts}},
	}
}

func TestBuildPostQuantumStatuses(t *testing.T) {
	const h, c = "X25519MLKEM768", "X25519"
	cases := []struct {
		name   string
		kx     []string
		status string
		msg    string
	}{
		{"all hybrid", []string{h, h}, report.PQStatusHybrid, pqMsgHybrid},
		{"mixed", []string{h, c}, report.PQStatusPartial, pqMsgPartial},
		{"classical", []string{c, "P-256"}, report.PQStatusClassical, pqMsgClassical},
		{"unreached host ignored", []string{h, ""}, report.PQStatusHybrid, pqMsgHybrid},
		{"nothing reached", []string{"", ""}, report.PQStatusNotChecked, pqMsgNotChecked},
	}
	for _, tc := range cases {
		r := pqMXReport(tc.kx...)
		got := BuildPostQuantum(&r)
		if got == nil || got.Status != tc.status || got.Message != tc.msg {
			t.Errorf("%s: %+v", tc.name, got)
		}
	}
	r := pqMXReport(h, "")
	got := BuildPostQuantum(&r)
	if len(got.Hosts) != 2 || !got.Hosts[0].Checked || !got.Hosts[0].Hybrid || got.Hosts[1].Checked || got.Hosts[1].Hybrid {
		t.Errorf("hosts: %+v", got.Hosts)
	}
}

func TestBuildPostQuantumNoProbes(t *testing.T) {
	r := report.Report{Domain: "example.com", Profile: ProfileMail}
	got := BuildPostQuantum(&r)
	if got == nil || got.Status != report.PQStatusNotChecked || len(got.Hosts) != 0 {
		t.Fatalf("%+v", got)
	}
}

func TestBuildPostQuantumIncludesPolicyHostAndDANE(t *testing.T) {
	r := pqMXReport("X25519")
	r.MTASTS.PolicyFetch = report.PolicyFetchFetched
	r.MTASTS.PolicyKeyExchange = "X25519MLKEM768"
	r.DANE = &report.DANEResult{Hosts: []report.DANEHost{
		{Host: "MX1.example.com.", KeyExchange: "X25519"}, // duplicate of the MTA-STS row
		{Host: "mx9.example.com", KeyExchange: "X25519MLKEM768"},
	}}
	got := BuildPostQuantum(&r)
	want := []report.PostQuantumHost{
		{Host: "mx1.example.com", Role: report.PQRoleMX, KeyExchange: "X25519", Checked: true},
		{Host: "mx9.example.com", Role: report.PQRoleMX, KeyExchange: "X25519MLKEM768", Hybrid: true, Checked: true},
		{Host: "mta-sts.example.com", Role: report.PQRoleMTASTS, KeyExchange: "X25519MLKEM768", Hybrid: true, Checked: true},
	}
	if !reflect.DeepEqual(got.Hosts, want) || got.Status != report.PQStatusPartial {
		t.Fatalf("%+v", got)
	}
	// A checked policy host alone does not make a statement about mail transport.
	only := pqMXReport("", "")
	only.MTASTS.PolicyFetch, only.MTASTS.PolicyKeyExchange = report.PolicyFetchFetched, "X25519MLKEM768"
	if g := BuildPostQuantum(&only); g.Status != report.PQStatusNotChecked || !g.Hosts[2].Checked || !g.Hosts[2].Hybrid {
		t.Fatalf("%+v", g)
	}
	// A failed policy fetch leaves the policy host in the list, unchecked.
	r.MTASTS.PolicyFetch, r.MTASTS.PolicyKeyExchange = report.PolicyFetchFailed, ""
	got = BuildPostQuantum(&r)
	if last := got.Hosts[len(got.Hosts)-1]; last.Role != report.PQRoleMTASTS || last.Checked {
		t.Fatalf("%+v", last)
	}
	// MTA-STS not advertised: no policy host row.
	r.MTASTS.PolicyFetch = ""
	if got = BuildPostQuantum(&r); len(got.Hosts) != 2 {
		t.Fatalf("%+v", got.Hosts)
	}
}

func TestBuildPostQuantumNoMailProfiles(t *testing.T) {
	for _, p := range []string{ProfileNoMX, ProfileNullMX} {
		r := pqMXReport("X25519MLKEM768")
		r.Profile = p
		if got := BuildPostQuantum(&r); got != nil {
			t.Errorf("%s: %+v", p, got)
		}
	}
}

func TestPostQuantumDoesNotChangeScore(t *testing.T) {
	r := pqMXReport("X25519")
	r.SPF = &report.SPFResult{Status: "pass"}
	with := r
	with.PostQuantum = BuildPostQuantum(&with)
	FinalizeScores(&r)
	FinalizeScores(&with)
	if r.Score != with.Score || r.ApplicableMax != with.ApplicableMax || r.Band != with.Band || r.Status != with.Status {
		t.Fatalf("score %d/%d band %q/%q", r.Score, with.Score, r.Band, with.Band)
	}
	if !reflect.DeepEqual(UnmeasuredChecks(r), UnmeasuredChecks(with)) {
		t.Fatal("unmeasured checks differ")
	}
	if with.PostQuantum.MessageRef == nil || with.PostQuantum.MessageRef.Code != "pq.message.classical" {
		t.Fatalf("ref %+v", with.PostQuantum.MessageRef)
	}
}

func TestPostQuantumJSONRoundTrip(t *testing.T) {
	r := pqMXReport("X25519MLKEM768")
	r.PostQuantum = BuildPostQuantum(&r)
	b, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	var back report.Report
	if err := json.Unmarshal(b, &back); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(back.PostQuantum, r.PostQuantum) {
		t.Fatalf("%+v vs %+v", back.PostQuantum, r.PostQuantum)
	}
	// A stored report without the field stays without it.
	r.PostQuantum = nil
	b, _ = json.Marshal(r)
	back = report.Report{}
	_ = json.Unmarshal(b, &back)
	FinalizeScores(&back)
	if back.PostQuantum != nil {
		t.Fatal("field appeared on a report that never had it")
	}
}
