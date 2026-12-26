package assessor

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

// A selector that only the second provider knows is found, also when both providers
// give the same answer for the bare _domainkey name: some servers answer NXDOMAIN
// there although keys exist below, and caches differ after a key was published.
func TestDKIMKeyKnownToOneProvider(t *testing.T) {
	const domain = "example.org"
	const key = `"v=DKIM1; k=rsa; p=MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQC7"`
	for name, bareStatus := range map[string]int{"bare name NXDOMAIN": 3, "bare name NOERROR": 0} {
		t.Run(name, func(t *testing.T) {
			provider := func(hasKey bool) *httptest.Server {
				srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					switch qname := r.URL.Query().Get("name"); {
					case qname == "_domainkey."+domain:
						writeDoH(w, bareStatus, false, nil)
					case hasKey && qname == "google._domainkey."+domain:
						writeDoH(w, 0, false, []map[string]any{rrJSON(qname, 16, key)})
					default:
						writeDoH(w, 3, false, nil)
					}
				}))
				t.Cleanup(srv.Close)
				return srv
			}
			first, second := provider(false), provider(true)
			installTestDoH(t, first)
			DefaultClient.(*DoHClient).baseURLs = []string{first.URL, second.URL}
			res := CheckDKIM(context.Background(), domain, []string{"aspmx.l.google.com"})
			if len(res.SelectorsFound) != 1 || res.SelectorsFound[0] != "google" {
				t.Fatalf("SelectorsFound=%v, want google", res.SelectorsFound)
			}
		})
	}
}
