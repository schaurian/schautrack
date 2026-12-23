package handler

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"mime/multipart"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"schautrack/internal/middleware"
)

// The production server (cmd/server newHTTPServer) reads a whole request
// under a 15 s ReadTimeout and arms a 60 s WriteTimeout when the headers are
// in. These tests scale both down to testServerTimeout so a ~3x slower upload
// outlasts them in under a second.
const testServerTimeout = 300 * time.Millisecond

// slowUploadDuration is how long a test upload takes: past the server's read
// AND write timeouts, so a route survives it only with both extended.
const slowUploadDuration = 3 * testServerTimeout

// uploadChain wraps h the way main.go wraps an upload route: AccessLog and
// Recovery outermost (their writers must still let the deadline through to
// the connection), then UploadDeadline with the given windows.
func uploadChain(h http.Handler, read, write time.Duration) http.Handler {
	return middleware.AccessLog(false)(middleware.Recovery(middleware.UploadDeadline(read, write)(h)))
}

// generousUpload is an upload window the slow test client fits in easily.
func generousUpload(h http.Handler) http.Handler {
	return uploadChain(h, 10*time.Second, 10*time.Second)
}

// newSlowServer starts h behind an http.Server with production's timeouts
// scaled down to testServerTimeout.
func newSlowServer(t *testing.T, h http.Handler) *httptest.Server {
	t.Helper()
	srv := httptest.NewUnstartedServer(h)
	srv.Config.ReadHeaderTimeout = testServerTimeout
	srv.Config.ReadTimeout = testServerTimeout
	srv.Config.WriteTimeout = testServerTimeout
	srv.Start()
	t.Cleanup(srv.Close)
	return srv
}

// slowPost sends body to path in ten chunks spread over `over`, the way a
// phone on a poor uplink sends a photo, and returns the status and body of the
// answer. A server that closes the connection without answering fails the
// test, which is what a dropped response after the write deadline looks like.
func slowPost(t *testing.T, srv *httptest.Server, path string, header http.Header, body []byte, over time.Duration) (int, string) {
	t.Helper()
	status, resp, err := slowPostRaw(t, srv, path, header, body, over)
	if err != nil {
		t.Fatalf("no response from the server: %v", err)
	}
	return status, resp
}

// slowPostRaw is slowPost that reports a connection closed without an answer
// as an error instead of failing the test.
func slowPostRaw(t *testing.T, srv *httptest.Server, path string, header http.Header, body []byte, over time.Duration) (int, string, error) {
	t.Helper()
	conn, err := net.Dial("tcp", srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(over + 10*time.Second))

	var head strings.Builder
	fmt.Fprintf(&head, "POST %s HTTP/1.1\r\nHost: test\r\nContent-Length: %d\r\n", path, len(body))
	for k, vs := range header {
		for _, v := range vs {
			fmt.Fprintf(&head, "%s: %s\r\n", k, v)
		}
	}
	head.WriteString("\r\n")
	if _, err := io.WriteString(conn, head.String()); err != nil {
		t.Fatal(err)
	}
	const chunks = 10
	step := (len(body) + chunks - 1) / chunks
	for off := 0; off < len(body); off += step {
		end := min(off+step, len(body))
		if _, err := conn.Write(body[off:end]); err != nil {
			// The server stopped reading and closed; its answer, if it sent
			// one, is still in the receive buffer.
			break
		}
		time.Sleep(over / chunks)
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		return 0, "", err
	}
	defer func() { _ = resp.Body.Close() }()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b), nil
}

func jsonHeader() http.Header {
	return http.Header{"Content-Type": {"application/json"}}
}

// invalidImageBody is an estimate request the handler rejects on its content
// ("Invalid image data"): reaching that answer proves the whole body was read,
// with no AI call and no database.
func invalidImageBody(size int) []byte {
	return []byte(`{"image":"` + strings.Repeat("A", size) + `"}`)
}

// problemOf decodes an RFC 9457 body, failing the test if it is not one.
func problemOf(t *testing.T, body string) map[string]any {
	t.Helper()
	var p map[string]any
	if err := json.Unmarshal([]byte(body), &p); err != nil {
		t.Fatalf("not a problem document: %v: %s", err, body)
	}
	return p
}

// The staging finding: a photo uploaded slower than the server's 15 s
// ReadTimeout had its body cut by the deadline, and the estimate answered 400
// "Invalid request." to a request that was neither invalid nor too large.
// With the route's upload window it reaches the handler and gets its real
// answer, and the answer survives the server's write timeout as well.
func TestAIEstimateSlowUploadReachesTheHandler(t *testing.T) {
	srv := newSlowServer(t, generousUpload(http.HandlerFunc((&AIHandler{}).Estimate)))

	status, body := slowPost(t, srv, "/api/ai/estimate", jsonHeader(), invalidImageBody(64<<10), slowUploadDuration)
	if status != http.StatusBadRequest || !strings.Contains(body, "Invalid image data") {
		t.Fatalf("slow upload: got %d %s, want 400 Invalid image data (the handler saw the whole body)", status, body)
	}
}

// An upload that runs out even the long window is the connection's fault,
// not the request's: 408 with a message that says so, not a 400.
func TestAIEstimateUploadPastItsDeadlineIs408(t *testing.T) {
	h := uploadChain(http.HandlerFunc((&AIHandler{}).Estimate), testServerTimeout, 10*time.Second)
	srv := newSlowServer(t, h)

	status, body := slowPost(t, srv, "/api/ai/estimate", jsonHeader(), invalidImageBody(64<<10), slowUploadDuration)
	if status != http.StatusRequestTimeout || !strings.Contains(body, UploadTimeoutMessage) {
		t.Fatalf("timed-out upload: got %d %s, want 408 %q", status, body, UploadTimeoutMessage)
	}
}

func v1EstimateHandler() http.Handler {
	h := &V1Handler{AIEstimate: (&AIHandler{}).Estimate}
	return http.HandlerFunc(h.withIdempotencyLimit(maxAIRequestBytes, h.EstimateV1))
}

func TestV1EstimateSlowUploadReachesTheHandler(t *testing.T) {
	srv := newSlowServer(t, generousUpload(v1EstimateHandler()))

	status, body := slowPost(t, srv, "/api/v1/ai/estimate", jsonHeader(), invalidImageBody(64<<10), slowUploadDuration)
	p := problemOf(t, body)
	if status != http.StatusBadRequest || p["detail"] != "Invalid image data" {
		t.Fatalf("slow upload: got %d %s, want 400 bad-request \"Invalid image data\"", status, body)
	}
}

// Both v1 read sites map a timeout to the request-timeout problem: the legacy
// handler's (no key) through EstimateV1's translation, and the idempotency
// wrapper's own buffering read (with a key).
func TestV1EstimateUploadPastItsDeadlineIs408Problem(t *testing.T) {
	for _, tc := range []struct {
		name   string
		header http.Header
	}{
		{"without Idempotency-Key", jsonHeader()},
		{"with Idempotency-Key", http.Header{"Content-Type": {"application/json"}, "Idempotency-Key": {"k-slow-1"}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := newSlowServer(t, uploadChain(v1EstimateHandler(), testServerTimeout, 10*time.Second))

			status, body := slowPost(t, srv, "/api/v1/ai/estimate", tc.header, invalidImageBody(64<<10), slowUploadDuration)
			p := problemOf(t, body)
			if status != http.StatusRequestTimeout || p["type"] != "https://schautrack.com/problems/request-timeout" ||
				p["status"] != float64(http.StatusRequestTimeout) {
				t.Fatalf("timed-out upload: got %d %s, want 408 request-timeout problem", status, body)
			}
		})
	}
}

// importBody is a multipart import upload whose file is not JSON: the handler
// answers "Invalid JSON file." once it has the whole file, before it needs a
// user or the database.
func importBody(t *testing.T, size int) ([]byte, http.Header) {
	t.Helper()
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	fw, err := mw.CreateFormFile("import_file", "backup.json")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = fw.Write(bytes.Repeat([]byte("x"), size))
	_ = mw.Close()
	return buf.Bytes(), http.Header{"Content-Type": {mw.FormDataContentType()}}
}

// The account import (#859) used to extend its own deadlines inside the
// handler; it now gets them from the same middleware as the estimate.
func TestImportSlowUploadReachesTheHandler(t *testing.T) {
	srv := newSlowServer(t, generousUpload(http.HandlerFunc((&EntriesHandler{}).Import)))

	body, hdr := importBody(t, 64<<10)
	status, resp := slowPost(t, srv, "/settings/import", hdr, body, slowUploadDuration)
	if status != http.StatusBadRequest || !strings.Contains(resp, "Invalid JSON file.") {
		t.Fatalf("slow import: got %d %s, want 400 Invalid JSON file. (the handler saw the whole file)", status, resp)
	}
}

// paddedImportBody stalls BEFORE the file: a large part the handler skips
// comes first, so the deadline passes while the reader looks for the next
// part (NextPart), not while it reads the file.
func paddedImportBody(t *testing.T, size int) ([]byte, http.Header) {
	t.Helper()
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	pw, err := mw.CreateFormField("padding")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = pw.Write(bytes.Repeat([]byte("p"), size))
	fw, err := mw.CreateFormFile("import_file", "backup.json")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = fw.Write([]byte("x"))
	_ = mw.Close()
	return buf.Bytes(), http.Header{"Content-Type": {mw.FormDataContentType()}}
}

func TestImportUploadPastItsDeadlineIs408(t *testing.T) {
	for _, tc := range []struct {
		name string
		body func(*testing.T, int) ([]byte, http.Header)
	}{
		{"stalls in the file", importBody},
		{"stalls before the file", paddedImportBody},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := newSlowServer(t, uploadChain(http.HandlerFunc((&EntriesHandler{}).Import), testServerTimeout, 10*time.Second))

			body, hdr := tc.body(t, 64<<10)
			status, resp := slowPost(t, srv, "/settings/import", hdr, body, slowUploadDuration)
			if status != http.StatusRequestTimeout || !strings.Contains(resp, UploadTimeoutMessage) {
				t.Fatalf("timed-out import: got %d %s, want 408 %q", status, resp, UploadTimeoutMessage)
			}
		})
	}
}

// Every other route keeps the server's deadlines: a body trickled in slower
// than the ReadTimeout is still cut off, which is the point of having one, and
// whatever the handler answers then is past the WriteTimeout and dropped. That
// is also exactly how the estimate failed before it had UploadDeadline.
func TestRouteWithoutUploadDeadlineKeepsServerReadTimeout(t *testing.T) {
	h := middleware.AccessLog(false)(middleware.Recovery(http.HandlerFunc((&AIHandler{}).Estimate)))
	srv := newSlowServer(t, h)

	status, body, err := slowPostRaw(t, srv, "/api/ai/estimate", jsonHeader(), invalidImageBody(64<<10), slowUploadDuration)
	if err == nil && strings.Contains(body, "Invalid image data") {
		t.Fatalf("a route without UploadDeadline read a body slower than the server's ReadTimeout: %d %s", status, body)
	}
}

func TestIsReadTimeout(t *testing.T) {
	if isReadTimeout(io.ErrUnexpectedEOF) || isReadTimeout(&http.MaxBytesError{Limit: 1}) {
		t.Error("a truncated or oversized body is not a timeout")
	}
	if !isReadTimeout(&net.OpError{Op: "read", Err: timeoutErr{}}) {
		t.Error("a net.Error with Timeout() is a timeout")
	}
}

type timeoutErr struct{}

func (timeoutErr) Error() string   { return "i/o timeout" }
func (timeoutErr) Timeout() bool   { return true }
func (timeoutErr) Temporary() bool { return true }

// TestV1EstimateRouteExtendsItsDeadlines reads v1_router.go and fails when
// POST /ai/estimate loses UploadDeadline, or when it moves inside the handler
// chain: withIdempotencyLimit is the first thing to read the body, so the
// deadline has to be set in the route's middleware, ahead of it.
func TestV1EstimateRouteExtendsItsDeadlines(t *testing.T) {
	src, err := os.ReadFile("v1_router.go")
	if err != nil {
		t.Fatal(err)
	}
	want := "r.With(middleware.RequireScope(service.ScopeAIEstimate), h.requireAIEstimate,\n" +
		"\t\t\tmiddleware.UploadDeadline(UploadReadTimeout, UploadWriteTimeout)).\n" +
		"\t\t\tPost(\"/ai/estimate\", h.withIdempotencyLimit("
	if !strings.Contains(string(src), want) {
		t.Errorf("v1_router.go: POST /ai/estimate must be mounted as\n%s...", want)
	}
}
