package handler

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"schautrack/internal/apierr"
	"schautrack/internal/sse"
)

// TestV1EventStreamsAreCappedPerAccount: GET /api/v1/events holds a
// connection and a goroutine for hours, and was uncapped. An account may hold
// MaxV1EventStreams of them per instance, counted across all its tokens; one
// more is refused with a 429 problem before any stream header is written, and
// a stream that disconnects frees its slot.
func TestV1EventStreamsAreCappedPerAccount(t *testing.T) {
	b := sse.NewBroker(nil)
	// Two tokens of the same account: the cap is per account, since minting
	// another token is free.
	srvA := httptest.NewServer((&V1Handler{Auth: stubAuth(1, eventsUser), Broker: b}).MountAPIV1(nil))
	t.Cleanup(srvA.Close)
	srvB := httptest.NewServer((&V1Handler{Auth: stubAuth(2, eventsUser), Broker: b}).MountAPIV1(nil))
	t.Cleanup(srvB.Close)

	open := func(base string) (*http.Response, context.CancelFunc) {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, base+"/events", nil)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			cancel()
			t.Fatal(err)
		}
		t.Cleanup(func() { resp.Body.Close(); cancel() })
		return resp, cancel
	}

	cancels := make([]context.CancelFunc, 0, MaxV1EventStreams)
	for i := range MaxV1EventStreams {
		resp, cancel := open(srvA.URL)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("stream %d: status %d, want 200", i+1, resp.StatusCode)
		}
		cancels = append(cancels, cancel)
	}
	if n := b.StreamCount(eventsUser, sse.SurfaceV1); n != MaxV1EventStreams {
		t.Fatalf("broker holds %d v1 streams, want %d", n, MaxV1EventStreams)
	}

	resp, _ := open(srvB.URL)
	if resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("stream %d (another token, same account): status %d, want 429", MaxV1EventStreams+1, resp.StatusCode)
	}
	if ct := resp.Header.Get("Content-Type"); !strings.HasPrefix(ct, apierr.ContentType) {
		t.Errorf("Content-Type %q, want %s", ct, apierr.ContentType)
	}
	if resp.Header.Get("Retry-After") == "" {
		t.Error("the 429 carries no Retry-After")
	}
	var p apierr.Problem
	if err := json.NewDecoder(resp.Body).Decode(&p); err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(p.Type, "/too-many-streams") || p.Status != http.StatusTooManyRequests {
		t.Errorf("problem = %+v, want type …/too-many-streams, status 429", p)
	}

	// Another account is unaffected.
	srvOther := httptest.NewServer((&V1Handler{Auth: stubAuth(3, eventsUser+1), Broker: b}).MountAPIV1(nil))
	t.Cleanup(srvOther.Close)
	if resp, _ := open(srvOther.URL); resp.StatusCode != http.StatusOK {
		t.Errorf("another account's stream: status %d, want 200", resp.StatusCode)
	}

	// A client that goes away frees its slot.
	cancels[0]()
	deadline := time.Now().Add(5 * time.Second)
	for b.StreamCount(eventsUser, sse.SurfaceV1) != MaxV1EventStreams-1 {
		if time.Now().After(deadline) {
			t.Fatalf("slot not released: broker still holds %d v1 streams", b.StreamCount(eventsUser, sse.SurfaceV1))
		}
		time.Sleep(10 * time.Millisecond)
	}
	if resp, _ := open(srvB.URL); resp.StatusCode != http.StatusOK {
		t.Errorf("after one stream closed: status %d, want 200", resp.StatusCode)
	}
}
