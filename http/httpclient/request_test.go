package httpclient

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"strings"
	"testing"

	"github.com/soypat/lneto"
	"github.com/soypat/lneto/internal"
)

func TestRequestWriterValidationAndFormat(t *testing.T) {
	tests := []struct {
		name    string
		headers [][2]string
		req     Request
		bufSize int
		want    string
		wantErr error
	}{
		{
			name: "simple GET",
			req:  Request{Method: "GET", Host: "example.com", Target: "/index.html?a=1"},
			want: "GET /index.html?a=1 HTTP/1.1\r\nHost: example.com\r\n\r\n",
		},
		{
			name: "OPTIONS asterisk",
			req:  Request{Method: "OPTIONS", Host: "example.com:8080", Target: "*"},
			want: "OPTIONS * HTTP/1.1\r\nHost: example.com:8080\r\n\r\n",
		},
		{
			name: "IPv6 host with port",
			req:  Request{Method: "GET", Host: "[::1]:8443", Target: "/"},
			want: "GET / HTTP/1.1\r\nHost: [::1]:8443\r\n\r\n",
		},
		{
			name: "empty POST sends Content-Length 0",
			req:  Request{Method: "POST", Host: "h", Target: "/submit", Close: true},
			want: "POST /submit HTTP/1.1\r\nHost: h\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
		},
		{
			name: "empty PATCH sends Content-Length 0",
			req:  Request{Method: "PATCH", Host: "h", Target: "/item"},
			want: "PATCH /item HTTP/1.1\r\nHost: h\r\nContent-Length: 0\r\n\r\n",
		},
		{
			name: "empty DELETE sends no Content-Length",
			req:  Request{Method: "DELETE", Host: "h", Target: "/item"},
			want: "DELETE /item HTTP/1.1\r\nHost: h\r\n\r\n",
		},
		{
			name:    "POST with known body and staged headers",
			headers: [][2]string{{"Content-Type", "text/plain"}, {"X-Custom", "ok"}},
			req:     Request{Method: "POST", Host: "h", Target: "/p", Body: strings.NewReader("hello"), ContentLength: 5},
			want:    "POST /p HTTP/1.1\r\nHost: h\r\nContent-Length: 5\r\nContent-Type: text/plain\r\nX-Custom: ok\r\n\r\nhello",
		},
		{
			name: "POST with chunked body",
			req:  Request{Method: "POST", Host: "h", Target: "/c", Body: strings.NewReader("hello"), ContentLength: -1},
			want: "POST /c HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n",
		},
		{
			name: "Upgrade header",
			req:  Request{Method: "GET", Host: "h", Target: "/ws", Upgrade: "websocket"},
			want: "GET /ws HTTP/1.1\r\nHost: h\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n",
		},
		{
			name:    "CONNECT rejected in v1",
			req:     Request{Method: "CONNECT", Host: "h:443", Target: "/"},
			wantErr: ErrBadRequest,
		},
		{
			name:    "method with space rejected",
			req:     Request{Method: "GET / HTTP/1.1\r\n", Host: "h", Target: "/"},
			wantErr: ErrBadRequest,
		},
		{
			name:    "absolute-form target rejected in v1",
			req:     Request{Method: "GET", Host: "h", Target: "http://other/path"},
			wantErr: ErrBadRequest,
		},
		{
			name:    "target with CRLF rejected",
			req:     Request{Method: "GET", Host: "h", Target: "/a\r\nX: 1"},
			wantErr: ErrBadRequest,
		},
		{
			name:    "target with fragment rejected",
			req:     Request{Method: "GET", Host: "h", Target: "/a#frag"},
			wantErr: ErrBadRequest,
		},
		{
			name:    "target with bad percent escape rejected",
			req:     Request{Method: "GET", Host: "h", Target: "/a%2g"},
			wantErr: ErrBadRequest,
		},
		{
			name:    "query with bad percent escape rejected",
			req:     Request{Method: "GET", Host: "h", Target: "/a?q=%ZZ"},
			wantErr: ErrBadRequest,
		},
		{
			name: "query with valid percent escape accepted",
			req:  Request{Method: "GET", Host: "example.com.", Target: "/a?q=%20%2f"},
			want: "GET /a?q=%20%2f HTTP/1.1\r\nHost: example.com.\r\n\r\n",
		},
		{
			name:    "host with leading dot rejected",
			req:     Request{Method: "GET", Host: ".example.com", Target: "/"},
			wantErr: ErrBadRequest,
		},
		{
			name:    "host with empty label rejected",
			req:     Request{Method: "GET", Host: "a..b", Target: "/"},
			wantErr: ErrBadRequest,
		},
		{
			name:    "host with port 0 rejected",
			req:     Request{Method: "GET", Host: "example.com:0", Target: "/"},
			wantErr: ErrBadRequest,
		},
		{
			name:    "host with leading zero port rejected",
			req:     Request{Method: "GET", Host: "example.com:080", Target: "/"},
			wantErr: ErrBadRequest,
		},
		{
			name:    "host with 6-digit port rejected",
			req:     Request{Method: "GET", Host: "example.com:123456", Target: "/"},
			wantErr: ErrBadRequest,
		},
		{
			name:    "host with userinfo rejected",
			req:     Request{Method: "GET", Host: "user:pass@example.com", Target: "/"},
			wantErr: ErrBadRequest,
		},
		{
			name:    "IPv6 host with zone ID rejected",
			req:     Request{Method: "GET", Host: "[fe80::1%eth0]", Target: "/"},
			wantErr: ErrBadRequest,
		},
		{
			name:    "malformed IPv6 host dots rejected",
			req:     Request{Method: "GET", Host: "[::...]", Target: "/"},
			wantErr: ErrBadRequest,
		},
		{
			name:    "malformed IPv6 host too many groups rejected",
			req:     Request{Method: "GET", Host: "[1:2:3:4:5:6:7:8:9]", Target: "/"},
			wantErr: ErrBadRequest,
		},
		{
			name:    "host with invalid port rejected",
			req:     Request{Method: "GET", Host: "example.com:70000", Target: "/"},
			wantErr: ErrBadRequest,
		},
		{
			name:    "owned Host header rejected",
			headers: [][2]string{{"host", "evil.com"}},
			req:     Request{Method: "GET", Host: "good.com", Target: "/"},
			wantErr: ErrBadRequest,
		},
		{
			name:    "owned Content-Length header rejected",
			headers: [][2]string{{"Content-Length", "5"}},
			req:     Request{Method: "GET", Host: "h", Target: "/"},
			wantErr: ErrBadRequest,
		},
		{
			name:    "owned Transfer-Encoding header rejected",
			headers: [][2]string{{"Transfer-Encoding", "chunked"}},
			req:     Request{Method: "GET", Host: "h", Target: "/"},
			wantErr: ErrBadRequest,
		},
		{
			name:    "owned Connection header rejected",
			headers: [][2]string{{"Connection", "close"}},
			req:     Request{Method: "GET", Host: "h", Target: "/"},
			wantErr: ErrBadRequest,
		},
		{
			name:    "Close and Upgrade together rejected",
			req:     Request{Method: "GET", Host: "h", Target: "/", Close: true, Upgrade: "websocket"},
			wantErr: ErrBadRequest,
		},
		{
			name:    "non-nil Body with ContentLength 0 rejected",
			req:     Request{Method: "POST", Host: "h", Target: "/", Body: strings.NewReader("x"), ContentLength: 0},
			wantErr: ErrBadRequest,
		},
		{
			name:    "nil Body with positive ContentLength rejected",
			req:     Request{Method: "POST", Host: "h", Target: "/", ContentLength: 5},
			wantErr: ErrBadRequest,
		},
		{
			name:    "buffer too small writes nothing",
			req:     Request{Method: "GET", Host: "example.com", Target: "/long/path/here"},
			bufSize: 20,
			wantErr: ErrBufferTooSmall,
		},
		{
			name:    "body shorter than ContentLength errors",
			req:     Request{Method: "POST", Host: "h", Target: "/", Body: strings.NewReader("hi"), ContentLength: 5},
			wantErr: ErrBodyTooShort,
		},
		{
			name:    "body longer than ContentLength errors",
			req:     Request{Method: "POST", Host: "h", Target: "/", Body: strings.NewReader("hello!"), ContentLength: 5},
			wantErr: ErrBodyTooLong,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			bufSize := tc.bufSize
			if bufSize == 0 {
				bufSize = 512
			}
			var rw requestWriter
			rw.configure(make([]byte, bufSize), nil, internal.Logger{})
			for _, h := range tc.headers {
				_ = rw.stageHeader(h[0], h[1], 0)
			}
			var wire bytes.Buffer
			err := rw.writeRequest(&wire, &tc.req)
			if tc.wantErr != nil {
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("writeRequest err = %v, want %v", err, tc.wantErr)
				}
				// Validation and buffer-size failures must write zero bytes.
				if (errors.Is(tc.wantErr, ErrBadRequest) || errors.Is(tc.wantErr, ErrBufferTooSmall)) && wire.Len() != 0 {
					t.Fatalf("wrote %d bytes on pre-write error: %q", wire.Len(), wire.String())
				}
				return
			}
			if err != nil {
				t.Fatalf("writeRequest: %v", err)
			}
			if wire.String() != tc.want {
				t.Fatalf("wire = %q, want %q", wire.String(), tc.want)
			}
		})
	}
}

type captureHandler struct {
	buf bytes.Buffer
}

func (h *captureHandler) Enabled(_ context.Context, _ slog.Level) bool { return true }
func (h *captureHandler) Handle(_ context.Context, r slog.Record) error {
	h.buf.WriteString(r.Message)
	r.Attrs(func(a slog.Attr) bool {
		h.buf.WriteByte(' ')
		h.buf.WriteString(a.Key)
		h.buf.WriteByte('=')
		h.buf.WriteString(a.Value.String())
		return true
	})
	h.buf.WriteByte('\n')
	return nil
}
func (h *captureHandler) WithAttrs(_ []slog.Attr) slog.Handler { return h }
func (h *captureHandler) WithGroup(_ string) slog.Handler      { return h }

// Debug logging must never expose header values, query parameters, cookies,
// Authorization tokens, or body payloads.
func TestRequestWriterLogRedaction(t *testing.T) {
	ch := &captureHandler{}
	logger := slog.New(ch)
	var rw requestWriter
	rw.configure(make([]byte, 512), nil, internal.MakeLogger(logger))
	if err := rw.stageHeader("Authorization", "Bearer SECRET_TOKEN_123", 0); err != nil {
		t.Fatal(err)
	}
	if err := rw.stageHeader("Cookie", "sid=SECRET_COOKIE_456", 0); err != nil {
		t.Fatal(err)
	}
	var wire bytes.Buffer
	err := rw.writeRequest(&wire, &Request{
		Method:        "POST",
		Host:          "api.example.com",
		Target:        "/v1/items?api_key=SECRET_QUERY_789",
		Body:          strings.NewReader("SECRET_BODY_000"),
		ContentLength: 15,
	})
	if err != nil {
		t.Fatal(err)
	}
	logged := ch.buf.String()
	for _, secret := range []string{"SECRET_TOKEN_123", "SECRET_COOKIE_456", "SECRET_QUERY_789", "SECRET_BODY_000"} {
		if strings.Contains(logged, secret) {
			t.Fatalf("log leaked %q: %q", secret, logged)
		}
	}
}

type emptyProbeReader struct {
	payload []byte
	extra   []byte
	step    int
}

func (r *emptyProbeReader) Read(p []byte) (int, error) {
	switch r.step {
	case 0:
		r.step++
		return copy(p, r.payload), nil
	case 1:
		r.step++
		return 0, nil
	default:
		if len(r.extra) == 0 {
			return 0, io.EOF
		}
		n := copy(p, r.extra)
		r.extra = r.extra[n:]
		return n, nil
	}
}

// Fixed-length body probe must require io.EOF rather than treating (0, nil) as EOF.
func TestRequestWriterFixedBodyEmptyProbeReturnsNoProgress(t *testing.T) {
	var rw requestWriter
	rw.configure(make([]byte, 256), nil, internal.Logger{})
	var wire bytes.Buffer
	err := rw.writeRequest(&wire, &Request{
		Method:        "POST",
		Host:          "h",
		Target:        "/upload",
		Body:          &emptyProbeReader{payload: []byte("hello"), extra: []byte("!")},
		ContentLength: 5,
	})
	if !errors.Is(err, io.ErrNoProgress) {
		t.Fatalf("writeRequest err = %v, want io.ErrNoProgress", err)
	}
}

type countingWriter struct {
	bytes.Buffer
	writes int
}

func (w *countingWriter) Write(p []byte) (int, error) {
	w.writes++
	return w.Buffer.Write(p)
}

// eofWithDataReader returns io.EOF with its last bytes and detects further reads.
type eofWithDataReader struct {
	data []byte
	done bool
}

func (r *eofWithDataReader) Read(p []byte) (int, error) {
	if r.done {
		return 0, errors.New("read after EOF")
	}
	n := copy(p, r.data)
	r.data = r.data[n:]
	if len(r.data) == 0 {
		r.done = true
		return n, io.EOF
	}
	return n, nil
}

// A chunked body must cost one write per chunk, with the final chunk sharing
// the last write when the reader reports io.EOF alongside data.
func TestRequestWriterChunkedBodyWrites(t *testing.T) {
	const bufSize = 64
	const header = "POST / HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\n\r\n"
	const room = bufSize - chunkHead - chunkTail // 51 payload bytes per chunk
	payload := strings.Repeat("0123456789", 12)  // 120 bytes: chunks of 51, 51 and 18
	const chunks = "33\r\n" + "012345678901234567890123456789012345678901234567890" + "\r\n" +
		"33\r\n" + "123456789012345678901234567890123456789012345678901" + "\r\n" +
		"12\r\n" + "234567890123456789" + "\r\n"
	tests := []struct {
		name       string
		body       io.Reader
		wantWire   string
		wantWrites int
	}{
		{"EOF after data", strings.NewReader(payload), header + chunks + "0\r\n\r\n", 1 + 3 + 1},
		{"EOF with data", &eofWithDataReader{data: []byte(payload)}, header + chunks + "0\r\n\r\n", 1 + 3},
		{"empty body", strings.NewReader(""), header + "0\r\n\r\n", 1 + 1},
	}
	if room != 51 {
		t.Fatalf("room = %d, test payload assumes 51", room)
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var rw requestWriter
			rw.configure(make([]byte, bufSize), nil, internal.Logger{})
			var wire countingWriter
			err := rw.writeRequest(&wire, &Request{Method: "POST", Host: "h", Target: "/", Body: tc.body, ContentLength: -1})
			if err != nil {
				t.Fatal(err)
			}
			if wire.String() != tc.wantWire {
				t.Fatalf("wire = %q, want %q", wire.String(), tc.wantWire)
			}
			if wire.writes != tc.wantWrites {
				t.Fatalf("writes = %d, want %d", wire.writes, tc.wantWrites)
			}
		})
	}
}

type badCountWriter struct {
	delta int
}

func (b badCountWriter) Write(p []byte) (int, error) {
	if b.delta < 0 {
		return b.delta, nil
	}
	return len(p) + b.delta, nil
}

type probeBadCountReader struct {
	data  []byte
	delta int
}

func (r *probeBadCountReader) Read(p []byte) (int, error) {
	if len(r.data) > 0 {
		n := copy(p, r.data)
		r.data = r.data[n:]
		return n, nil
	}
	if r.delta < 0 {
		return r.delta, nil
	}
	return len(p) + r.delta, nil
}

func TestRequestWriterBadIOCounts(t *testing.T) {
	for _, delta := range []int{-1, 1} {
		var rw requestWriter
		rw.configure(make([]byte, 128), nil, internal.Logger{})
		err := rw.writeRequest(badCountWriter{delta: delta}, &Request{Method: "GET", Host: "h", Target: "/"})
		if !errors.Is(err, lneto.ErrMismatchLen) {
			t.Fatalf("writer delta=%d: err = %v, want %v", delta, err, lneto.ErrMismatchLen)
		}

		var out bytes.Buffer
		err = rw.writeRequest(&out, &Request{
			Method: "POST", Host: "h", Target: "/",
			Body: badCountReader{delta: delta}, ContentLength: 4,
		})
		if !errors.Is(err, lneto.ErrMismatchLen) {
			t.Fatalf("fixed body delta=%d: err = %v, want %v", delta, err, lneto.ErrMismatchLen)
		}

		out.Reset()
		err = rw.writeRequest(&out, &Request{
			Method: "POST", Host: "h", Target: "/",
			Body: &probeBadCountReader{data: []byte("abcd"), delta: delta}, ContentLength: 4,
		})
		if !errors.Is(err, lneto.ErrMismatchLen) {
			t.Fatalf("fixed probe delta=%d: err = %v, want %v", delta, err, lneto.ErrMismatchLen)
		}

		out.Reset()
		err = rw.writeRequest(&out, &Request{
			Method: "POST", Host: "h", Target: "/",
			Body: badCountReader{delta: delta}, ContentLength: -1,
		})
		if !errors.Is(err, lneto.ErrMismatchLen) {
			t.Fatalf("chunked body delta=%d: err = %v, want %v", delta, err, lneto.ErrMismatchLen)
		}
	}
}

type flakyZeroWriter struct {
	zeros int
	buf   bytes.Buffer
}

func (w *flakyZeroWriter) Write(p []byte) (int, error) {
	if w.zeros > 0 {
		w.zeros--
		return 0, nil
	}
	return w.buf.Write(p)
}

func TestRequestWriterEdgeBranches(t *testing.T) {
	var unconf requestWriter
	if err := unconf.stageHeader("X-A", "1", 0); !errors.Is(err, lneto.ErrInvalidConfig) {
		t.Fatalf("unconfigured stageHeader: %v", err)
	}
	if _, err := unconf.prepare(&bytes.Buffer{}, &Request{Method: "GET", Host: "h", Target: "/"}); !errors.Is(err, lneto.ErrInvalidConfig) {
		t.Fatalf("unconfigured prepare: %v", err)
	}

	var bo countingBackoff
	var rw requestWriter
	rw.configure(make([]byte, 128), bo.fn, internal.Logger{})
	if _, err := rw.prepare(nil, &Request{Method: "GET", Host: "h", Target: "/"}); !errors.Is(err, ErrBadRequest) {
		t.Fatalf("nil writer: %v", err)
	}
	if _, err := rw.prepare(&bytes.Buffer{}, &Request{Method: "GET", Host: "", Target: "/"}); !errors.Is(err, ErrBadRequest) {
		t.Fatalf("empty host: %v", err)
	}
	if _, err := rw.prepare(&bytes.Buffer{}, &Request{Method: "GET", Host: "[::1", Target: "/"}); !errors.Is(err, ErrBadRequest) {
		t.Fatalf("unclosed IPv6: %v", err)
	}
	if _, err := rw.prepare(&bytes.Buffer{}, &Request{Method: "GET", Host: "h:abc", Target: "/"}); !errors.Is(err, ErrBadRequest) {
		t.Fatalf("non-digit port: %v", err)
	}
	if _, err := rw.prepare(&bytes.Buffer{}, &Request{Method: "GET", Host: "h", Target: ""}); !errors.Is(err, ErrBadRequest) {
		t.Fatalf("empty target: %v", err)
	}
	if _, err := rw.prepare(&bytes.Buffer{}, &Request{Method: "POST", Host: "h", Target: "/", ContentLength: -2}); !errors.Is(err, ErrBadRequest) {
		t.Fatalf("negative CL: %v", err)
	}

	// writeFull backoff on (0, nil) writes.
	fw := &flakyZeroWriter{zeros: 2}
	if err := rw.writeRequest(fw, &Request{Method: "GET", Host: "h", Target: "/"}); err != nil {
		t.Fatalf("flaky writeRequest: %v", err)
	}
	if bo.calls != 2 {
		t.Fatalf("backoff calls = %d, want 2", bo.calls)
	}

	// Mid-body and probe errors on fixed and chunked uploads.
	errRead := errors.New("read failed")
	if err := rw.writeRequest(&bytes.Buffer{}, &Request{
		Method: "POST", Host: "h", Target: "/",
		Body: &scriptedStepsReader{steps: []stepRead{{"ab", errRead}}}, ContentLength: 4,
	}); !errors.Is(err, errRead) {
		t.Fatalf("fixed mid-body err = %v, want %v", err, errRead)
	}
	if err := rw.writeRequest(&bytes.Buffer{}, &Request{
		Method: "POST", Host: "h", Target: "/",
		Body: &scriptedStepsReader{steps: []stepRead{{"abcd", nil}, {"", errRead}}}, ContentLength: 4,
	}); !errors.Is(err, errRead) {
		t.Fatalf("fixed probe err = %v, want %v", err, errRead)
	}
	if err := rw.writeRequest(&bytes.Buffer{}, &Request{
		Method: "POST", Host: "h", Target: "/",
		Body: &scriptedStepsReader{steps: []stepRead{{"ab", errRead}}}, ContentLength: -1,
	}); !errors.Is(err, errRead) {
		t.Fatalf("chunked body err = %v, want %v", err, errRead)
	}
	if hasOuterOWS("") || !hasOuterOWS("\ta") || !hasOuterOWS("a ") {
		t.Fatal("hasOuterOWS unexpected result")
	}
}

func TestRequestWriterCoalescesSmallFixedBody(t *testing.T) {
	var rw requestWriter
	rw.configure(make([]byte, 128), nil, internal.Logger{})
	var wire countingWriter
	err := rw.writeRequest(&wire, &Request{
		Method:        "POST",
		Host:          "h",
		Target:        "/api",
		Body:          strings.NewReader("hello"),
		ContentLength: 5,
	})
	if err != nil {
		t.Fatal(err)
	}
	want := "POST /api HTTP/1.1\r\nHost: h\r\nContent-Length: 5\r\n\r\nhello"
	if wire.String() != want {
		t.Fatalf("wire = %q, want %q", wire.String(), want)
	}
	if wire.writes != 1 {
		t.Fatalf("writes = %d, want 1", wire.writes)
	}
}
