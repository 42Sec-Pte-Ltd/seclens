package assessor

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"seclens/internal/report"
)

func TestParseCollectors(t *testing.T) {
	t.Parallel()
	all := AllCollectors()
	cases := []struct {
		spec    string
		want    []Collector
		wantErr string
	}{
		{spec: "", want: nil},
		{spec: "  ", want: nil},
		{spec: "none", want: nil},
		{spec: "NONE", want: nil},
		{spec: "all", want: all},
		{spec: "caa,all", want: all},
		{spec: "caa", want: []Collector{CollectCAA}},
		{spec: " CAA , providers ,", want: []Collector{CollectCAA, CollectProviders}},
		{spec: "caa,caa,mx-hygiene", want: []Collector{CollectCAA, CollectMXHygiene}},
		{spec: "caa,none", wantErr: "mixes"},
		{spec: "caa,bogus", wantErr: `unknown collector "bogus"`},
		{spec: "all,bogus", wantErr: `unknown collector "bogus"`},
		{spec: "all,none", wantErr: "mixes"},
	}
	for _, tc := range cases {
		got, err := ParseCollectors(tc.spec)
		if tc.wantErr != "" {
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Errorf("ParseCollectors(%q) err=%v want %q", tc.spec, err, tc.wantErr)
			}
			continue
		}
		if err != nil {
			t.Errorf("ParseCollectors(%q) err=%v", tc.spec, err)
			continue
		}
		if !reflect.DeepEqual(got, tc.want) {
			t.Errorf("ParseCollectors(%q)=%v want %v", tc.spec, got, tc.want)
		}
	}
}

func TestAllCollectorsAreDistinctAndParseable(t *testing.T) {
	t.Parallel()
	seen := map[Collector]bool{}
	for _, c := range AllCollectors() {
		if seen[c] {
			t.Errorf("duplicate collector %q", c)
		}
		seen[c] = true
		got, err := ParseCollectors(string(c))
		if err != nil || len(got) != 1 || got[0] != c {
			t.Errorf("ParseCollectors(%q)=%v err=%v", c, got, err)
		}
	}
}

// collectorQTypes are the query types only collectors ask for.
var collectorQTypes = map[string]bool{"257": true, "33": true, "51": true, "59": true, "60": true}

// collectFixture serves a small signed mail domain and records every query.
type collectFixture struct {
	mu      sync.Mutex
	queries []string
}

func (f *collectFixture) seen() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.queries...)
}

const (
	collectDomain = "collect.example.com"
	collectMX     = "mx1.collect.example.com"
)

func (f *collectFixture) handler(w http.ResponseWriter, r *http.Request) {
	name := strings.TrimSuffix(r.URL.Query().Get("name"), ".")
	qtype := r.URL.Query().Get("type")
	f.mu.Lock()
	f.queries = append(f.queries, name+"/"+qtype)
	f.mu.Unlock()

	switch {
	case name == collectDomain && qtype == "15":
		writeDoH(w, 0, false, []map[string]any{rrJSON(name, 15, "10 "+collectMX+".")})
	case name == collectMX && qtype == "1":
		writeDoH(w, 0, false, []map[string]any{rrJSON(name, 1, "1.2.3.4")})
	case name == collectDomain && qtype == "2":
		writeDoH(w, 0, false, []map[string]any{rrJSON(name, 2, "ns1.collect.example.com.")})
	case name == collectDomain && qtype == "16":
		writeDoH(w, 0, false, []map[string]any{rrJSON(name, 16, `"v=spf1 mx -all"`)})
	case name == "_dmarc."+collectDomain && qtype == "16":
		writeDoH(w, 0, false, []map[string]any{rrJSON(name, 16, `"v=DMARC1; p=reject; rua=mailto:dmarc@collect.example.com"`)})
	case name == collectDomain && qtype == "257":
		writeDoH(w, 0, false, []map[string]any{rrJSON(name, 257, `0 issue "letsencrypt.org"`)})
	default:
		writeDoH(w, 0, false, nil)
	}
}

func assessCollect(t *testing.T, domain string, collect []Collector) (report.Report, []string) {
	t.Helper()
	f := &collectFixture{}
	srv := httptest.NewServer(http.HandlerFunc(f.handler))
	defer srv.Close()
	installTestDoH(t, srv)

	r, err := Assess(context.Background(), domain, AssessmentOpts{Timeout: 20 * time.Second, Collect: collect})
	if err != nil {
		t.Fatal(err)
	}
	if r.SPF == nil {
		t.Fatalf("fan-in did not finish, errors=%v", r.Errors)
	}
	return r, f.seen()
}

func TestAssess_CollectorsOffByDefault(t *testing.T) {
	r, queries := assessCollect(t, collectDomain, nil)
	if r.CAA != nil || r.ClientAccess != nil || r.MXHygiene != nil || r.DNSSECDetail != nil ||
		r.ReportDestinations != nil || r.Providers != nil || r.References != nil {
		t.Fatalf("collector output without opt-in: %s", r.ToJSON())
	}
	for _, q := range queries {
		if collectorQTypes[q[strings.LastIndex(q, "/")+1:]] {
			t.Errorf("collector query %s without opt-in", q)
		}
	}
	raw := string(r.ToJSON())
	for _, key := range []string{`"CAA"`, `"ClientAccess"`, `"MXHygiene"`, `"DNSSECDetail"`, `"ReportDestinations"`, `"Providers"`, `"references"`} {
		if strings.Contains(raw, key) {
			t.Errorf("default JSON carries %s", key)
		}
	}
}

func TestAssess_CollectorsOptIn(t *testing.T) {
	base, _ := assessCollect(t, collectDomain, nil)
	r, queries := assessCollect(t, collectDomain, AllCollectors())

	if r.CAA == nil || r.ClientAccess == nil || r.MXHygiene == nil || r.DNSSECDetail == nil ||
		r.ReportDestinations == nil || r.Providers == nil {
		t.Fatalf("collector result missing: %s", r.ToJSON())
	}
	asked := map[string]bool{}
	for _, q := range queries {
		asked[q] = true
	}
	if !asked[collectDomain+"/257"] {
		t.Errorf("CAA not queried (%d queries seen)", len(queries))
	}

	// Collectors are unscored: the scored part of the report must not move.
	if r.Score != base.Score || r.Band != base.Band || r.ApplicableMax != base.ApplicableMax || r.Profile != base.Profile {
		t.Fatalf("score moved: %d/%s vs %d/%s", r.Score, r.Band, base.Score, base.Band)
	}
	if got, want := scoredJSON(t, r), scoredJSON(t, base); got != want {
		t.Fatalf("scored results differ with collectors on\n got: %s\nwant: %s", got, want)
	}
}

// scoredJSON marshals the report without collector output and timestamps.
func scoredJSON(t *testing.T, r report.Report) string {
	t.Helper()
	r.Generated = time.Time{}
	r.CAA, r.ClientAccess, r.MXHygiene, r.DNSSECDetail = nil, nil, nil, nil
	r.ReportDestinations, r.Providers, r.References = nil, nil, nil
	b, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestAssess_CollectorsSubsetRunsOnlyThose(t *testing.T) {
	r, queries := assessCollect(t, collectDomain, []Collector{CollectCAA})
	if r.CAA == nil {
		t.Fatal("CAA missing")
	}
	if r.ClientAccess != nil || r.MXHygiene != nil || r.DNSSECDetail != nil || r.ReportDestinations != nil || r.Providers != nil || r.References != nil {
		t.Fatalf("collector ran without being selected: %s", r.ToJSON())
	}
	for _, q := range queries {
		if strings.HasSuffix(q, "/33") {
			t.Errorf("SRV queried for caa-only run: %s", q)
		}
	}
}

func TestAssess_CollectorsNoMailProfile(t *testing.T) {
	const domain = "parked.example.com"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		name := strings.TrimSuffix(r.URL.Query().Get("name"), ".")
		qtype := r.URL.Query().Get("type")
		if qtype == "33" {
			t.Errorf("SRV queried for a no-mail domain: %s", name)
		}
		switch {
		case name == domain && qtype == "15":
			writeDoH(w, 0, false, []map[string]any{rrJSON(name, 15, "0 .")})
		case name == domain && qtype == "16":
			writeDoH(w, 0, false, []map[string]any{rrJSON(name, 16, `"v=spf1 -all"`)})
		default:
			writeDoH(w, 0, false, nil)
		}
	}))
	defer srv.Close()
	installTestDoH(t, srv)

	r, err := Assess(context.Background(), domain, AssessmentOpts{Timeout: 20 * time.Second, Collect: AllCollectors()})
	if err != nil {
		t.Fatal(err)
	}
	if r.Profile != ProfileNullMX {
		t.Fatalf("profile=%s", r.Profile)
	}
	if r.ClientAccess != nil || r.MXHygiene != nil {
		t.Fatalf("mail-only collectors ran on a null MX domain: %s", r.ToJSON())
	}
	if r.CAA == nil || r.Providers == nil {
		t.Fatalf("profile-independent collectors missing: %s", r.ToJSON())
	}
}

func TestAssess_NXDOMAINSkipsCollectors(t *testing.T) {
	const domain = "gone.example.com"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		name := r.URL.Query().Get("name")
		qtype := r.URL.Query().Get("type")
		if name == domain && qtype == "15" {
			writeDoH(w, 3, false, nil)
			return
		}
		t.Errorf("query after NXDOMAIN name=%s type=%s", name, qtype)
		writeDoH(w, 2, false, nil)
	}))
	defer srv.Close()
	installTestDoH(t, srv)

	r, err := Assess(context.Background(), domain, AssessmentOpts{Timeout: 5 * time.Second, Collect: AllCollectors()})
	if err != nil {
		t.Fatal(err)
	}
	if r.Status != report.StatusNXDOMAIN {
		t.Fatalf("status=%q", r.Status)
	}
	if r.CAA != nil || r.Providers != nil || r.References != nil {
		t.Fatalf("collectors ran for a name that does not exist: %s", r.ToJSON())
	}
}

func TestScoreIgnoresCollectorResults(t *testing.T) {
	t.Parallel()
	r := report.Report{
		Profile:       ProfileMail,
		IsMailEnabled: true,
		MXs:           []report.MXRecord{{Pref: 10, Host: "mx.example.com"}},
		SPF:           &report.SPFResult{Present: true, AllQualifier: "-", LookupCount: 1, Status: "pass"},
		DMARC:         &report.DMARCResult{Present: true, SyntaxOK: true, Policy: "reject", Status: "pass"},
	}
	want := ComputeScore(r)
	wantMax := ComputeApplicableMax(r)

	r.CAA = &report.CAAResult{Status: "fail"}
	r.ClientAccess = &report.ClientAccessResult{Status: "fail"}
	r.MXHygiene = &report.MXHygieneResult{Status: "fail"}
	r.DNSSECDetail = &report.DNSSECDetailResult{Status: "fail"}
	r.ReportDestinations = &report.ReportDestResult{Status: "fail"}
	r.Providers = &report.ProvidersResult{Status: "fail"}
	PopulateCheckScores(&r)

	if got := ComputeScore(r); got != want {
		t.Fatalf("score with collector results=%d want %d", got, want)
	}
	if got := ComputeApplicableMax(r); got != wantMax {
		t.Fatalf("applicable max with collector results=%d want %d", got, wantMax)
	}
}

func TestDoHKeepsCAAQuoting(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		name := r.URL.Query().Get("name")
		switch r.URL.Query().Get("type") {
		case "257":
			writeDoH(w, 0, false, []map[string]any{rrJSON(name, 257, `0 issue "letsencrypt.org"`)})
		case "43":
			writeDoH(w, 0, false, []map[string]any{rrJSON(name, 43, `"1 8 2 AABB"`)})
		default:
			writeDoH(w, 0, false, nil)
		}
	}))
	defer srv.Close()
	installTestDoH(t, srv)

	res, err := collectorDNS{}.LookupRR(context.Background(), "example.com", 257)
	if err != nil || len(res.RRs) != 1 {
		t.Fatalf("caa res=%+v err=%v", res, err)
	}
	if got := res.RRs[0].Data; got != `0 issue "letsencrypt.org"` {
		t.Fatalf("CAA data=%q", got)
	}
	// Other types keep the long-standing quote trim.
	res, err = collectorDNS{}.LookupRR(context.Background(), "example.com", 43)
	if err != nil || len(res.RRs) != 1 || res.RRs[0].Data != "1 8 2 AABB" {
		t.Fatalf("ds res=%+v err=%v", res, err)
	}
}

func TestStubPresentsCollectorTypes(t *testing.T) {
	t.Parallel()
	name := encodeDNSName("smtp.example.com")

	srv := make([]byte, 6)
	binary.BigEndian.PutUint16(srv[0:], 5)
	binary.BigEndian.PutUint16(srv[2:], 10)
	binary.BigEndian.PutUint16(srv[4:], 587)
	srv = append(srv, name...)

	srvRoot := append(make([]byte, 6), 0)

	caa := append([]byte{128, 5}, []byte("issueletsencrypt.org")...)

	cases := []struct {
		label string
		typ   uint16
		rdata []byte
		want  string
	}{
		{"srv", 33, srv, "5 10 587 smtp.example.com."},
		{"srv not offered", 33, srvRoot, "0 0 0 ."},
		{"caa", 257, caa, `128 issue "letsencrypt.org"`},
		{"caa escapes", 257, []byte{0, 5, 'i', 's', 's', 'u', 'e', 'a', '"', '\\', 0x01, 0xff}, `0 issue "a\"\\\001\255"`},
		{"nsec3param no salt", 51, []byte{1, 0, 0, 0, 0}, "1 0 0 -"},
		{"nsec3param salt", 51, []byte{1, 0, 0, 10, 2, 0xAB, 0xCD}, "1 0 10 ABCD"},
		{"cds", 59, []byte{0x30, 0x39, 13, 2, 0xAA, 0xBB}, "12345 13 2 AABB"},
		{"cdnskey", 60, []byte{1, 1, 3, 13, 0xFF}, "257 3 13 /w=="},
	}
	for _, tc := range cases {
		// rdata starts at offset 0 of msg, so names inside it decode in place.
		got, err := presentRData(tc.rdata, tc.typ, tc.rdata, 0)
		if err != nil {
			t.Errorf("%s: err=%v", tc.label, err)
			continue
		}
		if got != tc.want {
			t.Errorf("%s: got %q want %q", tc.label, got, tc.want)
		}
	}

	bad := []struct {
		label string
		typ   uint16
		rdata []byte
	}{
		{"short srv", 33, []byte{0, 0, 0}},
		{"short nsec3param", 51, []byte{1, 0, 0}},
		{"nsec3param salt length", 51, []byte{1, 0, 0, 0, 4, 0xAB}},
		{"short caa", 257, []byte{0}},
		{"caa tag overrun", 257, []byte{0, 9, 'i'}},
	}
	for _, tc := range bad {
		if got, err := presentRData(tc.rdata, tc.typ, tc.rdata, 0); err == nil {
			t.Errorf("%s: accepted as %q", tc.label, got)
		}
	}
}
