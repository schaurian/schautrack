package sse

import (
	"bufio"
	"bytes"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// streamServer serves user 1's stream on a real TCP listener (write
// deadlines need a real connection) and hands each subscribed channel to the
// test, so it can publish into that stream directly.
func streamServer(t *testing.T, b *Broker) (*httptest.Server, chan chan []byte) {
	t.Helper()
	chans := make(chan chan []byte, 4)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ch, ok := b.TrySubscribe(1, SurfaceV1, 10)
		if !ok {
			http.Error(w, "full", http.StatusTooManyRequests)
			return
		}
		chans <- ch
		b.Stream(w, r, 1, ch, nil)
	}))
	t.Cleanup(srv.Close)
	return srv, chans
}

func withStreamTimings(t *testing.T, keepalive, write time.Duration) {
	t.Helper()
	k, wt := streamKeepalive, streamWriteTimeout
	streamKeepalive, streamWriteTimeout = keepalive, write
	t.Cleanup(func() { streamKeepalive, streamWriteTimeout = k, wt })
}

func dialStream(t *testing.T, srv *httptest.Server) net.Conn {
	t.Helper()
	conn, err := net.Dial("tcp", srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	if tc, ok := conn.(*net.TCPConn); ok {
		_ = tc.SetReadBuffer(4096)
	}
	if _, err := fmt.Fprintf(conn, "GET / HTTP/1.1\r\nHost: x\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	return conn
}

// A client that stops reading must not hold its stream, and its cap slot,
// until TCP gives up on it: once the socket buffers are full, the next write
// times out and the stream ends. The server's WriteTimeout used to be cleared
// for streams, so such a write blocked indefinitely.
func TestStreamEndsWhenTheClientStopsReading(t *testing.T) {
	withStreamTimings(t, 20*time.Millisecond, 200*time.Millisecond)
	b := newTestBroker()
	srv, chans := streamServer(t, b)
	dialStream(t, srv) // never read
	<-chans

	big := []byte(`"` + strings.Repeat("x", 64<<10) + `"`)
	deadline := time.Now().Add(10 * time.Second)
	for b.StreamCount(1, SurfaceV1) > 0 {
		if time.Now().After(deadline) {
			t.Fatal("a stream whose client stopped reading still holds its slot after 10s")
		}
		b.deliverLocal(1, "entry-change", big) // drops when the stream's buffer is full
		time.Sleep(5 * time.Millisecond)
	}
}

// A client that keeps reading keeps its stream through many write-timeout
// windows: the deadline is per write, not one for the whole response.
func TestStreamOutlivesManyWriteDeadlines(t *testing.T) {
	withStreamTimings(t, 20*time.Millisecond, 100*time.Millisecond)
	b := newTestBroker()
	srv, chans := streamServer(t, b)
	conn := dialStream(t, srv)
	<-chans

	rd := bufio.NewReader(conn)
	end := time.Now().Add(1 * time.Second) // ten write-timeout windows
	pings := 0
	for time.Now().Before(end) {
		_ = conn.SetReadDeadline(time.Now().Add(time.Second))
		line, err := rd.ReadBytes('\n')
		if err != nil {
			t.Fatalf("stream ended after %d pings: %v", pings, err)
		}
		if bytes.Contains(line, []byte("event: ping")) {
			pings++
		}
	}
	if pings < 10 {
		t.Fatalf("only %d pings in 1s with a 20ms keepalive", pings)
	}
	if n := b.StreamCount(1, SurfaceV1); n != 1 {
		t.Fatalf("StreamCount = %d, want the live stream still counted", n)
	}
}
