package watch

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// test-alert must never say "sent" for a channel that refused the message or never answered.
func TestProbeReportsEachChannelHonestly(t *testing.T) {
	ok := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200) }))
	defer ok.Close()
	gone := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(404) }))
	defer gone.Close()
	dead := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	deadURL := dead.URL + "/secret-token-123"
	dead.Close() // nothing listens there any more

	res := Probe(Config{Channels: []Channel{{"ntfy", ok.URL}, {"slack", gone.URL}, {"discord", deadURL}}},
		Event{Kind: "digest", Host: "h", At: time.Now()})
	if len(res) != 3 {
		t.Fatalf("got %d results", len(res))
	}
	if !res[0].OK() || res[0].Status != 200 {
		t.Errorf("ntfy: %+v", res[0])
	}
	if res[1].OK() || res[1].Status != 404 {
		t.Errorf("slack 404 counted as ok: %+v", res[1])
	}
	if res[2].OK() || res[2].Err == nil {
		t.Errorf("unreachable discord counted as ok: %+v", res[2])
	}
	if res[2].Err != nil && strings.Contains(res[2].Err.Error(), "secret-token") {
		t.Errorf("error leaks the channel URL: %v", res[2].Err)
	}
}
