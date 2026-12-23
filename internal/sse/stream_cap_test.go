package sse

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// TestStreamCapIsPerSurface: the web app's tabs and the v1 API draw on
// separate per-account budgets, so open tabs cannot lock a phone app out.
func TestStreamCapIsPerSurface(t *testing.T) {
	b := newTestBroker()
	for i := range 3 {
		if _, ok := b.TrySubscribe(1, SurfaceWeb, 3); !ok {
			t.Fatalf("web stream %d refused under the cap", i+1)
		}
	}
	if _, ok := b.TrySubscribe(1, SurfaceWeb, 3); ok {
		t.Fatal("a fourth web stream was accepted with a cap of 3")
	}
	if _, ok := b.TrySubscribe(1, SurfaceV1, 3); !ok {
		t.Fatal("a full web budget refused a v1 stream")
	}
	if _, ok := b.TrySubscribe(2, SurfaceWeb, 3); !ok {
		t.Fatal("one account's full budget refused another account")
	}
}

// TestStreamSlotsFreedWhenListenerGapEndsStreams: endLocalStreams swaps the
// client map out and closes every channel, so the streams' own Unsubscribe
// later is a no-op. Their slots must be free all the same, or every listener
// reconnect would strand an account's slots until restart.
func TestStreamSlotsFreedWhenListenerGapEndsStreams(t *testing.T) {
	b := newTestBroker()
	var chans []chan []byte
	for range 2 {
		ch, ok := b.TrySubscribe(1, SurfaceV1, 2)
		if !ok {
			t.Fatal("refused under the cap")
		}
		chans = append(chans, ch)
	}
	b.endLocalStreams()
	b.mu.RLock()
	tags := len(b.surfaces)
	b.mu.RUnlock()
	if tags != 0 {
		t.Errorf("%d surface tags outlived the streams endLocalStreams ended", tags)
	}
	for _, ch := range chans {
		b.Unsubscribe(1, ch)
	}
	if n := b.StreamCount(1, SurfaceV1); n != 0 {
		t.Fatalf("%d slots still held after the streams ended", n)
	}
	if _, ok := b.TrySubscribe(1, SurfaceV1, 2); !ok {
		t.Fatal("a new stream was refused after a listener gap ended the old ones")
	}
}

// TestSessionEventStreamsAreCapped drives ServeHTTP (/events/entries) over
// real connections: MaxWebStreamsPerAccount streams open, one more gets a 429
// with Retry-After before any stream header, and a stream whose client goes
// away frees its slot.
func TestSessionEventStreamsAreCapped(t *testing.T) {
	b := newTestBroker()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b.ServeHTTP(w, r.WithContext(WithUserID(r.Context(), 5)))
	}))
	t.Cleanup(srv.Close)

	open := func() (*http.Response, context.CancelFunc) {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL, nil)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			cancel()
			t.Fatal(err)
		}
		t.Cleanup(func() { resp.Body.Close(); cancel() })
		return resp, cancel
	}

	var first context.CancelFunc
	for i := range MaxWebStreamsPerAccount {
		resp, cancel := open()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("stream %d: status %d, want 200", i+1, resp.StatusCode)
		}
		if i == 0 {
			first = cancel
		}
	}
	resp, _ := open()
	if resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("stream %d: status %d, want 429", MaxWebStreamsPerAccount+1, resp.StatusCode)
	}
	if resp.Header.Get("Retry-After") == "" {
		t.Error("the 429 carries no Retry-After")
	}

	first()
	deadline := time.Now().Add(5 * time.Second)
	for b.StreamCount(5, SurfaceWeb) != MaxWebStreamsPerAccount-1 {
		if time.Now().After(deadline) {
			t.Fatalf("slot not released: %d web streams held", b.StreamCount(5, SurfaceWeb))
		}
		time.Sleep(10 * time.Millisecond)
	}
	if resp, _ := open(); resp.StatusCode != http.StatusOK {
		t.Errorf("after one stream closed: status %d, want 200", resp.StatusCode)
	}
}
