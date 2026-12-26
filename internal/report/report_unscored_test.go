package report

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestUnscored(t *testing.T) {
	t.Parallel()
	cases := map[string]struct {
		r    Report
		want bool
	}{
		"scored":     {Report{Profile: "mail"}, false},
		"nxdomain":   {Report{Status: StatusNXDOMAIN}, true},
		"profile nx": {Report{Profile: StatusNXDOMAIN}, true},
		"incomplete": {Report{Profile: "mail", Status: StatusIncomplete}, true},
	}
	for name, tc := range cases {
		if got := tc.r.Unscored(); got != tc.want {
			t.Errorf("%s: Unscored()=%v want %v", name, got, tc.want)
		}
	}
}

// A zero score in JSON would be read as a failed assessment.
func TestMarshalJSON_IncompleteOmitsScoreAndBand(t *testing.T) {
	t.Parallel()
	r := Report{
		Domain: "example.com", Profile: "mail", Status: StatusIncomplete, Message: MessageIncomplete,
		Score: 0, ApplicableMax: 100,
		SPF:    &SPFResult{Present: true, Status: "pass", EarnedPoints: 20, MaxPoints: 20},
		DMARC:  &DMARCResult{Unmeasured: true, Status: CheckStatusUnmeasured},
		Errors: []string{"DMARC not measured: DNS lookup failed"},
	}
	b, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]json.RawMessage
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"Score", "ApplicableMax", "band"} {
		if _, ok := m[k]; ok {
			t.Errorf("incomplete report JSON carries %q", k)
		}
	}
	if string(m["status"]) != `"incomplete"` {
		t.Errorf("status=%s", m["status"])
	}
	if !strings.Contains(string(m["DMARC"]), `"unmeasured":true`) {
		t.Errorf("DMARC=%s", m["DMARC"])
	}
	if strings.Contains(string(m["SPF"]), "unmeasured") || strings.Contains(string(m["SPF"]), "permError") {
		t.Errorf("flags that are false must stay out of the JSON: %s", m["SPF"])
	}
}

func TestPrintText_Incomplete(t *testing.T) {
	t.Parallel()
	r := Report{
		Domain: "example.com", Profile: "mail", Status: StatusIncomplete, IsMailEnabled: true,
		Generated: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC),
		SPF:       &SPFResult{Present: true, Status: "pass", Message: "SPF present and reasonably strict"},
		DMARC:     &DMARCResult{Unmeasured: true, Status: CheckStatusUnmeasured, Message: "DMARC could not be measured (DNS lookup failed)"},
		Errors:    []string{"DMARC not measured: DNS lookup failed"},
	}
	var buf bytes.Buffer
	r.PrintText(&buf)
	out := buf.String()
	for _, want := range []string{
		"Not scored: assessment incomplete",
		"[PASS]", "SPF present and reasonably strict",
		"[N/A ]", "DMARC could not be measured",
		"! DMARC not measured: DNS lookup failed",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("text report lacks %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "Score:") || strings.Contains(out, "Band:") {
		t.Errorf("an incomplete report must not print a score:\n%s", out)
	}
}
