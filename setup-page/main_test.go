package main

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestHappPingHeaders(t *testing.T) {
	const checkURL = "https://cp.cloudflare.com/generate_204"
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("ping-type", "proxy")
		w.Header().Set("check-url-via-proxy", checkURL)
		w.Header().Set("Set-Cookie", "unused")
		w.Write([]byte("[]"))
	}))
	defer origin.Close()
	s := service{happOrigin: origin.URL, client: origin.Client()}
	for _, method := range []string{"GET", "HEAD"} {
		w := httptest.NewRecorder()
		s.ServeHTTP(w, httptest.NewRequest(method, "/happ/sample-token", nil))
		if w.Code != http.StatusOK || w.Header().Get("Ping-Type") != "proxy" ||
			w.Header().Get("Check-Url-Via-Proxy") != checkURL || w.Header().Get("Set-Cookie") != "" {
			t.Errorf("%s returned %d with headers %v", method, w.Code, w.Header())
		}
	}
}
