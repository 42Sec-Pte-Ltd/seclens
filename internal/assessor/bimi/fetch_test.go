package bimi

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// Each fetch has its own transport, so a connection kept alive afterwards is never
// used again and stays open until the other side closes it.
func TestFetchLeavesNoConnectionOpen(t *testing.T) {
	closed := make(chan struct{}, 1)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "image/svg+xml")
		_, _ = w.Write([]byte("<svg/>"))
	}))
	srv.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateClosed {
			closed <- struct{}{}
		}
	}
	srv.StartTLS()
	defer srv.Close()

	transport := srv.Client().Transport.(*http.Transport).Clone()
	body, ct, err := fetchWith(context.Background(), transport, srv.URL, maxLogoBytes)
	if err != nil || string(body) != "<svg/>" || ct != "image/svg+xml" {
		t.Fatalf("body=%q ct=%q err=%v", body, ct, err)
	}
	select {
	case <-closed:
	case <-time.After(3 * time.Second):
		t.Fatal("the connection is still open")
	}
}
