package httpclient

import (
	"bytes"
	"errors"
	"io"
	"os"
	"runtime"
	"strings"
	"testing"

	"github.com/soypat/lneto"
	"github.com/soypat/lneto/http/httpraw"
)

type scriptConn struct {
	in  []byte
	seg int
	out bytes.Buffer
}

func (s *scriptConn) Read(p []byte) (int, error) {
	if len(s.in) == 0 {
		return 0, io.EOF
	}
	n := len(s.in)
	if s.seg > 0 && n > s.seg {
		n = s.seg
	}
	if n > len(p) {
		n = len(p)
	}
	copy(p[:n], s.in[:n])
	s.in = s.in[n:]
	return n, nil
}

func (s *scriptConn) Write(p []byte) (int, error) {
	return s.out.Write(p)
}

func TestClientConfigureValidation(t *testing.T) {
	var c Client
	if _, err := c.Do(&scriptConn{}, &Request{Method: "GET", Host: "h", Target: "/"}); !errors.Is(err, lneto.ErrInvalidConfig) {
		t.Fatalf("unconfigured Do err = %v, want ErrInvalidConfig", err)
	}
	bad := []ClientConfig{
		{HeaderBuf: make([]byte, 8), MaxFields: 8, MaxBodyLine: 64},
		{HeaderBuf: make([]byte, 256), MaxFields: 0, MaxBodyLine: 64},
		{HeaderBuf: make([]byte, 256), MaxFields: 8, MaxBodyLine: 0},
		{HeaderBuf: make([]byte, 256), MaxFields: 8, MaxBodyLine: 64, MaxTrailers: -1},
		{HeaderBuf: make([]byte, 256), MaxFields: 8, MaxBodyLine: 64, Max1xx: -1},
	}
	for i, cfg := range bad {
		if err := c.Configure(cfg); !errors.Is(err, lneto.ErrInvalidConfig) {
			t.Errorf("case %d: Configure err = %v, want ErrInvalidConfig", i, err)
		}
	}
}

func TestClientScriptedPeer(t *testing.T) {
	tests := []struct {
		name       string
		method     string
		reqClose   bool
		upgrade    string
		wire       string
		bufSize    int
		maxFields  int
		max1xx     int
		wantStatus int
		wantBody   string
		wantReuse  bool
		wantErr    error
		bodyErr    error
	}{
		{
			name:       "simple 200 Content-Length",
			method:     "GET",
			wire:       "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello",
			wantStatus: 200,
			wantBody:   "hello",
			wantReuse:  true,
		},
		{
			name:       "100 Continue coalesced with 200 OK",
			method:     "POST",
			wire:       "HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
			wantStatus: 200,
			wantBody:   "ok",
			wantReuse:  true,
		},
		{
			name:       "103 Early Hints then 200 chunked",
			method:     "GET",
			wire:       "HTTP/1.1 103 Early Hints\r\nLink: </a.css>; rel=preload\r\n\r\nHTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\ndata\r\n0\r\n\r\n",
			wantStatus: 200,
			wantBody:   "data",
			wantReuse:  true,
		},
		{
			name:    "too many 1xx rejected",
			method:  "GET",
			max1xx:  2,
			wire:    strings.Repeat("HTTP/1.1 100 Continue\r\n\r\n", 3) + "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n",
			wantErr: ErrTooMany1xx,
		},
		{
			name:    "HTTP/1.0 100 Continue rejected",
			method:  "GET",
			wire:    "HTTP/1.0 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n",
			wantErr: ErrBadStatusLine,
		},
		{
			name:    "1xx with Content-Length rejected",
			method:  "GET",
			wire:    "HTTP/1.1 100 Continue\r\nContent-Length: 5\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n",
			wantErr: ErrBadFraming,
		},
		{
			name:    "1xx with Transfer-Encoding rejected",
			method:  "GET",
			wire:    "HTTP/1.1 100 Continue\r\nTransfer-Encoding: chunked\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n",
			wantErr: ErrBadFraming,
		},
		{
			name:       "1xx Connection close preserved across 200",
			method:     "GET",
			wire:       "HTTP/1.1 100 Continue\r\nConnection: close\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
			wantStatus: 200,
			wantBody:   "ok",
			wantReuse:  false,
		},
		{
			name:       "101 Switching Protocols returns buffered upgraded data",
			method:     "GET",
			upgrade:    "websocket",
			wire:       "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\nUPGRADED",
			wantStatus: 101,
			wantBody:   "UPGRADED",
			wantReuse:  false,
		},
		{
			name:    "HTTP/1.0 101 rejected",
			method:  "GET",
			upgrade: "websocket",
			wire:    "HTTP/1.0 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\nUPGRADED",
			wantErr: ErrBadStatusLine,
		},
		{
			name:    "HTTP/1.1 101 with Content-Length rejected",
			method:  "GET",
			upgrade: "websocket",
			wire:    "HTTP/1.1 101 Switching Protocols\r\nContent-Length: 5\r\n\r\nhello",
			wantErr: ErrBadFraming,
		},
		{
			name:    "HTTP/1.1 101 with Transfer-Encoding rejected",
			method:  "GET",
			upgrade: "websocket",
			wire:    "HTTP/1.1 101 Switching Protocols\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
			wantErr: ErrBadFraming,
		},
		{
			name:    "unsolicited 101 without Upgrade request rejected",
			method:  "GET",
			wire:    "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\nUPGRADED",
			wantErr: ErrBadFraming,
		},
		{
			name:    "100 then unsolicited 101 rejected",
			method:  "GET",
			wire:    "HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n",
			wantErr: ErrBadFraming,
		},
		{
			name:    "101 missing Upgrade response header rejected",
			method:  "GET",
			upgrade: "websocket",
			wire:    "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\n\r\nUPGRADED",
			wantErr: ErrBadFraming,
		},
		{
			name:    "101 empty Upgrade response header rejected",
			method:  "GET",
			upgrade: "websocket",
			wire:    "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade:   \r\n\r\nUPGRADED",
			wantErr: ErrBadFraming,
		},
		{
			name:    "leading CRLF before response rejected",
			method:  "GET",
			wire:    "\r\nHTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n",
			wantErr: ErrBadStatusLine,
		},
		{
			name:    "HTTP/2 status line rejected",
			method:  "GET",
			wire:    "HTTP/2.0 200 OK\r\n\r\n",
			wantErr: ErrBadStatusLine,
		},
		{
			name:    "non-numeric status code rejected",
			method:  "GET",
			wire:    "HTTP/1.1 20a OK\r\n\r\n",
			wantErr: ErrBadStatusLine,
		},
		{
			name:    "space in field name returns ErrBadHeader",
			method:  "GET",
			wire:    "HTTP/1.1 200 OK\r\nBad Name: x\r\nContent-Length: 0\r\n\r\n",
			wantErr: ErrBadHeader,
		},
		{
			name:    "control byte in field value returns ErrBadHeader",
			method:  "GET",
			wire:    "HTTP/1.1 200 OK\r\nX-A: a\x00b\r\nContent-Length: 0\r\n\r\n",
			wantErr: ErrBadHeader,
		},
		{
			name:    "truncated response header returns ErrUnexpectedEOF",
			method:  "GET",
			wire:    "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n",
			wantErr: io.ErrUnexpectedEOF,
		},
		{
			name:    "header exceeds buffer returns ErrBufferTooSmall",
			method:  "GET",
			bufSize: 64,
			wire:    "HTTP/1.1 200 OK\r\nX-Big: " + strings.Repeat("a", 80) + "\r\n\r\n",
			wantErr: ErrBufferTooSmall,
		},
		{
			name:      "too many header fields returns ErrTooManyFields",
			method:    "GET",
			maxFields: 2,
			wire:      "HTTP/1.1 200 OK\r\nA: 1\r\nB: 2\r\nC: 3\r\n\r\n",
			wantErr:   ErrTooManyFields,
		},
		{
			name:    "conflicting TE and CL rejected",
			method:  "GET",
			wire:    "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 4\r\n\r\n",
			wantErr: ErrBadFraming,
		},
		{
			name:       "truncated chunked body returns ErrUnexpectedEOF",
			method:     "GET",
			wire:       "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhel",
			wantStatus: 200,
			wantBody:   "hel",
			wantReuse:  false,
			bodyErr:    io.ErrUnexpectedEOF,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			bufSize := tc.bufSize
			if bufSize == 0 {
				bufSize = 512
			}
			maxFields := tc.maxFields
			if maxFields == 0 {
				maxFields = 16
			}
			for _, seg := range []int{0, 1, 7} {
				var c Client
				err := c.Configure(ClientConfig{
					HeaderBuf:   make([]byte, bufSize),
					MaxFields:   maxFields,
					MaxBodyLine: 128,
					Max1xx:      tc.max1xx,
				})
				if err != nil {
					t.Fatalf("Configure: %v", err)
				}
				conn := &scriptConn{in: []byte(tc.wire), seg: seg}
				resp, err := c.Do(conn, &Request{
					Method:  tc.method,
					Host:    "example.com",
					Target:  "/",
					Close:   tc.reqClose,
					Upgrade: tc.upgrade,
				})
				if tc.wantErr != nil {
					if !errors.Is(err, tc.wantErr) {
						t.Fatalf("seg=%d: Do err = %v, want %v", seg, err, tc.wantErr)
					}
					continue
				}
				if err != nil {
					t.Fatalf("seg=%d: Do: %v", seg, err)
				}
				if resp.StatusCode != tc.wantStatus {
					t.Fatalf("seg=%d: status = %d, want %d", seg, resp.StatusCode, tc.wantStatus)
				}
				body, berr := io.ReadAll(resp.Body)
				if tc.bodyErr != nil {
					if !errors.Is(berr, tc.bodyErr) {
						t.Fatalf("seg=%d: body err = %v, want %v", seg, berr, tc.bodyErr)
					}
				} else if berr != nil {
					t.Fatalf("seg=%d: body err = %v", seg, berr)
				}
				if string(body) != tc.wantBody {
					t.Fatalf("seg=%d: body = %q, want %q", seg, body, tc.wantBody)
				}
				if resp.Body.Reusable() != tc.wantReuse {
					t.Fatalf("seg=%d: Reusable() = %v, want %v", seg, resp.Body.Reusable(), tc.wantReuse)
				}
			}
		})
	}
}

func TestClientKeepAliveReuse(t *testing.T) {
	var c Client
	if err := c.Configure(ClientConfig{
		HeaderBuf:   make([]byte, 512),
		MaxFields:   16,
		MaxBodyLine: 128,
	}); err != nil {
		t.Fatal(err)
	}
	// Two responses delivered sequentially on one connection (no pipelining).
	conn := &scriptConn{}
	for i, respWire := range []string{
		"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nfirst",
		"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n6\r\nsecond\r\n0\r\n\r\n",
	} {
		conn.in = []byte(respWire)
		resp, err := c.Do(conn, &Request{Method: "GET", Host: "example.com", Target: "/"})
		if err != nil {
			t.Fatalf("req %d Do: %v", i, err)
		}
		if resp.Body.Reusable() {
			t.Fatalf("req %d: Reusable() = true before reading body", i)
		}
		body, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatalf("req %d body: %v", i, err)
		}
		want := "first"
		if i == 1 {
			want = "second"
		}
		if string(body) != want {
			t.Fatalf("req %d body = %q, want %q", i, body, want)
		}
		if !resp.Body.Reusable() {
			t.Fatalf("req %d: Reusable() = false after clean body", i)
		}
	}
}

// A request write unbinds the previous body until the next response arrives.
func TestClientStaleBodyFails(t *testing.T) {
	var c Client
	if err := c.Configure(ClientConfig{HeaderBuf: make([]byte, 256), MaxFields: 16, MaxBodyLine: 128}); err != nil {
		t.Fatal(err)
	}
	conn := &scriptConn{in: []byte("HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\n0123456789")}
	resp, err := c.Do(conn, &Request{Method: "GET", Host: "example.com", Target: "/"})
	if err != nil {
		t.Fatal(err)
	}
	var dst [4]byte
	if n, err := resp.Body.Read(dst[:]); n != 4 || err != nil {
		t.Fatalf("partial Read = %d, %v", n, err)
	}
	if err := c.WriteRequest(conn, &Request{Method: "GET", Host: "example.com", Target: "/next"}); err != nil {
		t.Fatal(err)
	}
	if n, err := resp.Body.Read(dst[:]); n != 0 || !errors.Is(err, lneto.ErrBadState) {
		t.Fatalf("stale Read = %d, %v, want 0, %v", n, err, lneto.ErrBadState)
	}
	if resp.Body.Reusable() {
		t.Fatal("Reusable() = true on a stale body")
	}
	conn.in = []byte("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
	next, err := c.ReadResponseHeader(conn, "GET", false)
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(next.Body)
	if err != nil || string(body) != "ok" {
		t.Fatalf("next body = %q, err = %v", body, err)
	}
}

// A request rejected before any byte is written must leave the previous
// response header and its unread body intact.
func TestClientRejectedRequestKeepsResponse(t *testing.T) {
	var c Client
	if err := c.Configure(ClientConfig{HeaderBuf: make([]byte, 256), MaxFields: 16, MaxBodyLine: 128}); err != nil {
		t.Fatal(err)
	}
	conn := &scriptConn{in: []byte("HTTP/1.1 200 OK\r\nX-Token: keep-me\r\nContent-Length: 10\r\n\r\n0123456789")}
	resp, err := c.Do(conn, &Request{Method: "GET", Host: "example.com", Target: "/"})
	if err != nil {
		t.Fatal(err)
	}
	tok := resp.Header.GetFold("X-Token")
	var dst [4]byte
	if n, err := resp.Body.Read(dst[:]); n != 4 || err != nil {
		t.Fatalf("partial Read = %d, %v", n, err)
	}
	rejected := []struct {
		name    string
		stage   string
		req     Request
		wantErr error
	}{
		{"invalid host", "", Request{Method: "GET", Host: "bad host", Target: "/"}, ErrBadRequest},
		{"invalid staged field", "Bad Name", Request{Method: "GET", Host: "example.com", Target: "/"}, ErrBadRequest},
		{"header too large", "", Request{Method: "GET", Host: "example.com", Target: "/" + strings.Repeat("a", 256)}, ErrBufferTooSmall},
	}
	sent := conn.out.Len()
	for _, tc := range rejected {
		if tc.stage != "" {
			_ = c.StageHeader(tc.stage, "x")
		}
		if err := c.WriteRequest(conn, &tc.req); !errors.Is(err, tc.wantErr) {
			t.Fatalf("%s: WriteRequest err = %v, want %v", tc.name, err, tc.wantErr)
		}
		if conn.out.Len() != sent {
			t.Fatalf("%s: wrote %d bytes", tc.name, conn.out.Len()-sent)
		}
	}
	if string(tok) != "keep-me" {
		t.Fatalf("header view corrupted: %q", tok)
	}
	rest, err := io.ReadAll(resp.Body)
	if err != nil || string(rest) != "456789" {
		t.Fatalf("rest of body = %q, %v, want %q", rest, err, "456789")
	}
	if !resp.Body.Reusable() {
		t.Fatal("Reusable() = false after a clean body")
	}
}

// gapConn reads one part at a time. A nil part yields (0, nil).
type gapConn struct {
	parts [][]byte
	out   bytes.Buffer
}

func (g *gapConn) Read(p []byte) (int, error) {
	if len(g.parts) == 0 {
		return 0, io.EOF
	}
	part := g.parts[0]
	if len(part) > len(p) {
		g.parts[0] = part[len(p):]
		return copy(p, part), nil
	}
	g.parts = g.parts[1:]
	return copy(p, part), nil
}

func (g *gapConn) Write(p []byte) (int, error) { return g.out.Write(p) }

// With no Backoff, io.ErrNoProgress must leave the header read resumable, so a
// single-goroutine stack can deliver more bytes and call again.
func TestClientReadResponseHeaderResumes(t *testing.T) {
	tests := []struct {
		name      string
		parts     []string // "" is a read of (0, nil)
		wantGaps  int
		wantReuse bool
	}{
		{"gap before status line", []string{"", "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"}, 1, true},
		{"gap inside field", []string{"HTTP/1.1 200 OK\r\nConte", "", "nt-Length: 2\r\n\r\nok"}, 1, true},
		{"gap after skipped 1xx", []string{"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 2", "", "", "00 OK\r\nContent-Length: 2\r\n\r\nok"}, 2, true},
		{"1xx close kept across gap", []string{"HTTP/1.1 100 Continue\r\nConnection: close\r\n\r\n", "", "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"}, 1, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var c Client
			if err := c.Configure(ClientConfig{HeaderBuf: make([]byte, 256), MaxFields: 16, MaxBodyLine: 128}); err != nil {
				t.Fatal(err)
			}
			conn := &gapConn{}
			for _, part := range tc.parts {
				conn.parts = append(conn.parts, []byte(part))
			}
			if err := c.WriteRequest(conn, &Request{Method: "GET", Host: "example.com", Target: "/"}); err != nil {
				t.Fatal(err)
			}
			var resp *Response
			var err error
			gaps := 0
			for {
				resp, err = c.ReadResponseHeader(conn, "GET", false)
				if !errors.Is(err, io.ErrNoProgress) {
					break
				}
				gaps++
			}
			if err != nil {
				t.Fatalf("ReadResponseHeader after %d gaps: %v", gaps, err)
			}
			if gaps != tc.wantGaps {
				t.Fatalf("gaps = %d, want %d", gaps, tc.wantGaps)
			}
			body, err := io.ReadAll(resp.Body)
			if err != nil || resp.StatusCode != 200 || string(body) != "ok" {
				t.Fatalf("status=%d body=%q err=%v", resp.StatusCode, body, err)
			}
			if resp.Body.Reusable() != tc.wantReuse {
				t.Fatalf("Reusable() = %v, want %v", resp.Body.Reusable(), tc.wantReuse)
			}
		})
	}
}

func TestClientStageWhileReadingHeader(t *testing.T) {
	const header = "HTTP/1.1 200 OK\r\nContent-Length: 8\r\n\r\n"
	const field = "X-Test: abc\r\n"
	const size = len(header) + len(field)
	req := &Request{Method: "GET", Host: "h", Target: "/"}
	for _, tc := range []struct {
		name  string
		pause bool
	}{
		{"before read", false},
		{"during read", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var c Client
			if err := c.Configure(ClientConfig{HeaderBuf: make([]byte, size), MaxFields: 4, MaxBodyLine: 64}); err != nil {
				t.Fatal(err)
			}
			conn := &gapConn{parts: [][]byte{[]byte(header + "12345678")}}
			if err := c.WriteRequest(conn, req); err != nil {
				t.Fatal(err)
			}
			if tc.pause {
				wire := conn.parts[0]
				conn.parts = [][]byte{wire[:len(header)-1], nil, wire[len(header)-1:]}
				if _, err := c.ReadResponseHeader(conn, "GET", false); err != io.ErrNoProgress {
					t.Fatalf("partial header: %v", err)
				}
				if err := c.StageHeader("X-Test", "abcde"); err != ErrBufferTooSmall {
					t.Errorf("overlap: got %v, want ErrBufferTooSmall", err)
				}
				c.ResetRequest()
			}
			if err := c.StageHeader("X-Test", "abc"); err != nil {
				t.Fatal(err)
			}
			resp, err := c.ReadResponseHeader(conn, "GET", false)
			if err != nil {
				t.Fatal(err)
			}
			body, err := io.ReadAll(resp.Body)
			if err != nil || string(body) != "12345678" {
				t.Fatalf("body = %q, err = %v", body, err)
			}
			conn.out.Reset()
			if err := c.WriteRequest(conn, req); err != nil {
				t.Fatal(err)
			}
			if got := conn.out.String(); got != "GET / HTTP/1.1\r\nHost: h\r\n"+field+"\r\n" {
				t.Fatalf("next request = %q", got)
			}
		})
	}
}

type stalledWriter struct {
	scriptConn
}

func (w *stalledWriter) Write(p []byte) (int, error) {
	if w.out.Len() > 0 {
		return 0, nil
	}
	return w.out.Write(p[:1])
}

func TestClientDoNoProgress(t *testing.T) {
	var c Client
	if err := c.Configure(ClientConfig{HeaderBuf: make([]byte, 128), MaxFields: 4, MaxBodyLine: 64}); err != nil {
		t.Fatal(err)
	}
	req := &Request{Method: "POST", Host: "h", Target: "/"}
	if _, err := c.Do(&stalledWriter{}, req); err != ErrRequestNoProgress {
		t.Errorf("partial write: got %v, want ErrRequestNoProgress", err)
	}
	for _, length := range []int64{4, -1} {
		req.Body = &gapConn{parts: [][]byte{[]byte("ab"), nil, []byte("cd")}}
		req.ContentLength = length
		if _, err := c.Do(&scriptConn{}, req); err != ErrRequestNoProgress {
			t.Errorf("upload length %d: got %v, want ErrRequestNoProgress", length, err)
		}
	}
	req.Body = strings.NewReader("abcd")
	req.ContentLength = 4
	conn := &gapConn{parts: [][]byte{nil, []byte("HTTP/1.1 204 No Content\r\n\r\n")}}
	if _, err := c.Do(conn, req); err != io.ErrNoProgress {
		t.Fatalf("response gap: got %v, want io.ErrNoProgress", err)
	}
	resp, err := c.ReadResponseHeader(conn, req.Method, req.Close)
	if err != nil || resp.StatusCode != 204 {
		t.Fatalf("resumed response = %v, err = %v", resp, err)
	}
}

// A new request must discard a header read left pending by io.ErrNoProgress.
func TestClientWriteRequestDropsPendingHeader(t *testing.T) {
	var c Client
	if err := c.Configure(ClientConfig{HeaderBuf: make([]byte, 256), MaxFields: 16, MaxBodyLine: 128}); err != nil {
		t.Fatal(err)
	}
	conn := &gapConn{parts: [][]byte{[]byte("HTTP/1.1 500 Old"), nil}}
	req := &Request{Method: "GET", Host: "example.com", Target: "/"}
	if _, err := c.Do(conn, req); !errors.Is(err, io.ErrNoProgress) {
		t.Fatalf("Do err = %v, want io.ErrNoProgress", err)
	}
	conn.parts = [][]byte{[]byte("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")}
	resp, err := c.Do(conn, req)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("Do after pending header: resp=%v err=%v", resp, err)
	}
}

// A 2xx answer to CONNECT is a tunnel with no HTTP framing, which v1 does not handle.
func TestClientReadResponseHeaderRejectsConnect(t *testing.T) {
	var c Client
	if err := c.Configure(ClientConfig{HeaderBuf: make([]byte, 256), MaxFields: 16, MaxBodyLine: 128}); err != nil {
		t.Fatal(err)
	}
	conn := &scriptConn{in: []byte("HTTP/1.1 200 OK\r\n\r\ntunnel")}
	if _, err := c.ReadResponseHeader(conn, "CONNECT", false); !errors.Is(err, ErrBadRequest) {
		t.Fatalf("ReadResponseHeader err = %v, want ErrBadRequest", err)
	}
	if len(conn.in) != len("HTTP/1.1 200 OK\r\n\r\ntunnel") {
		t.Fatal("read from the connection before rejecting CONNECT")
	}
}

// Staging headers for a follow-up request must not clobber views from the
// previous Response.Header while both fit in HeaderBuf.
func TestClientStageHeaderPreservesPrevResponseHeader(t *testing.T) {
	var c Client
	if err := c.Configure(ClientConfig{
		HeaderBuf:   make([]byte, 512),
		MaxFields:   16,
		MaxBodyLine: 128,
	}); err != nil {
		t.Fatal(err)
	}
	conn := &scriptConn{in: []byte("HTTP/1.1 200 OK\r\nX-Token: secret-val\r\nX-Second: second-val\r\nContent-Length: 0\r\n\r\n")}
	resp, err := c.Do(conn, &Request{Method: "GET", Host: "example.com", Target: "/"})
	if err != nil {
		t.Fatal(err)
	}
	tok := resp.Header.GetFold("X-Token")
	sec := resp.Header.GetFold("X-Second")
	if err := c.StageHeader("X-Echo-1", string(tok)); err != nil {
		t.Fatal(err)
	}
	if err := c.StageHeader("X-Echo-2", string(sec)); err != nil {
		t.Fatal(err)
	}
	if string(tok) != "secret-val" || string(sec) != "second-val" {
		t.Fatalf("Response.Header views corrupted: %q %q", tok, sec)
	}
	conn.out.Reset()
	conn.in = []byte("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
	if _, err := c.Do(conn, &Request{Method: "GET", Host: "example.com", Target: "/next"}); err != nil {
		t.Fatal(err)
	}
	want := "GET /next HTTP/1.1\r\nHost: example.com\r\nX-Echo-1: secret-val\r\nX-Echo-2: second-val\r\n\r\n"
	if conn.out.String() != want {
		t.Fatalf("wire = %q, want %q", conn.out.String(), want)
	}
}

// StageHeader must protect live response header and unread buffered body bytes
// on exact fit, first-field overlap, and second-field overlap.
func TestClientStageHeaderProtectsLiveResponseRegion(t *testing.T) {
	rawResp := "HTTP/1.1 200 OK\r\nX-Token: secret-val\r\nContent-Length: 10\r\n\r\n0123456789"
	field1 := "X-A: 12345\r\n" // 12 bytes

	t.Run("exact fit preserves header and unread body", func(t *testing.T) {
		var c Client
		if err := c.Configure(ClientConfig{
			HeaderBuf:   make([]byte, len(rawResp)+len(field1)),
			MaxFields:   16,
			MaxBodyLine: 128,
		}); err != nil {
			t.Fatal(err)
		}
		conn := &scriptConn{in: []byte(rawResp)}
		resp, err := c.Do(conn, &Request{Method: "GET", Host: "example.com", Target: "/"})
		if err != nil {
			t.Fatal(err)
		}
		tok := resp.Header.GetFold("X-Token")
		if err := c.StageHeader("X-A", "12345"); err != nil {
			t.Fatalf("exact fit StageHeader: %v", err)
		}
		if string(tok) != "secret-val" {
			t.Fatalf("header corrupted: %q", tok)
		}
		body, err := io.ReadAll(resp.Body)
		if err != nil || string(body) != "0123456789" {
			t.Fatalf("unread body corrupted: %q err=%v", body, err)
		}
	})

	t.Run("first field overlap returns ErrBufferTooSmall without corrupting", func(t *testing.T) {
		var c Client
		if err := c.Configure(ClientConfig{
			HeaderBuf:   make([]byte, len(rawResp)+len(field1)-1),
			MaxFields:   16,
			MaxBodyLine: 128,
		}); err != nil {
			t.Fatal(err)
		}
		conn := &scriptConn{in: []byte(rawResp)}
		resp, err := c.Do(conn, &Request{Method: "GET", Host: "example.com", Target: "/"})
		if err != nil {
			t.Fatal(err)
		}
		tok := resp.Header.GetFold("X-Token")
		if err := c.StageHeader("X-A", "12345"); !errors.Is(err, ErrBufferTooSmall) {
			t.Fatalf("StageHeader err = %v, want ErrBufferTooSmall", err)
		}
		if string(tok) != "secret-val" {
			t.Fatalf("header corrupted: %q", tok)
		}
		body, err := io.ReadAll(resp.Body)
		if err != nil || string(body) != "0123456789" {
			t.Fatalf("unread body corrupted: %q err=%v", body, err)
		}
	})

	t.Run("second field overlap preserves header, body, and first field", func(t *testing.T) {
		chunkedResp := "HTTP/1.1 200 OK\r\nX-Token: keep-me\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n"
		var c Client
		// Room for chunkedResp + field1, but not field1 + field2.
		if err := c.Configure(ClientConfig{
			HeaderBuf:   make([]byte, len(chunkedResp)+len(field1)+4),
			MaxFields:   16,
			MaxBodyLine: 128,
		}); err != nil {
			t.Fatal(err)
		}
		conn := &scriptConn{in: []byte(chunkedResp)}
		resp, err := c.Do(conn, &Request{Method: "GET", Host: "example.com", Target: "/"})
		if err != nil {
			t.Fatal(err)
		}
		tok := resp.Header.GetFold("X-Token")
		if err := c.StageHeader("X-A", "12345"); err != nil {
			t.Fatalf("first StageHeader: %v", err)
		}
		if err := c.StageHeader("X-B", "67890"); !errors.Is(err, ErrBufferTooSmall) {
			t.Fatalf("second StageHeader err = %v, want ErrBufferTooSmall", err)
		}
		if string(tok) != "keep-me" {
			t.Fatalf("header corrupted on second overlap: %q", tok)
		}
		body, err := io.ReadAll(resp.Body)
		if err != nil || string(body) != "hello" {
			t.Fatalf("chunked unread body corrupted: %q err=%v", body, err)
		}
		// Once buffered body is drained, surplus bytes are free while header stays reserved.
		c.ResetRequest()
		if err := c.StageHeader("X-A", "12345"); err != nil {
			t.Fatalf("StageHeader after body drain: %v", err)
		}
		if err := c.StageHeader("X-B", "67890"); err != nil {
			t.Fatalf("second StageHeader after body drain: %v", err)
		}
		if string(tok) != "keep-me" {
			t.Fatalf("header corrupted after body drain: %q", tok)
		}
	})
}

// Configure must clamp HeaderBuf capacity to len(HeaderBuf) so response reads
// never touch arena bytes past the subslice or fail when arena cap > MaxKVBufferLen.
func TestClientHeaderBufCapacityClamped(t *testing.T) {
	t.Run("oversized header preserves arena sentinel bytes", func(t *testing.T) {
		arena := bytes.Repeat([]byte{0xAA}, 512)
		sub := arena[64:192] // len 128, cap 448
		var c Client
		if err := c.Configure(ClientConfig{
			HeaderBuf:   sub,
			MaxFields:   16,
			MaxBodyLine: 128,
		}); err != nil {
			t.Fatal(err)
		}
		oversized := "HTTP/1.1 200 OK\r\nX-Big: " + strings.Repeat("b", 200) + "\r\n\r\n"
		conn := &scriptConn{in: []byte(oversized)}
		if _, err := c.Do(conn, &Request{Method: "GET", Host: "example.com", Target: "/"}); !errors.Is(err, ErrBufferTooSmall) {
			t.Fatalf("Do err = %v, want ErrBufferTooSmall", err)
		}
		for i, b := range arena[:64] {
			if b != 0xAA {
				t.Fatalf("arena[%d] = %#x, want 0xaa", i, b)
			}
		}
		for i, b := range arena[192:] {
			if b != 0xAA {
				t.Fatalf("arena[%d] = %#x, want 0xaa", 192+i, b)
			}
		}
	})

	t.Run("short header succeeds when arena cap exceeds MaxKVBufferLen", func(t *testing.T) {
		arena := make([]byte, httpraw.MaxKVBufferLen+1024)
		sub := arena[:256]
		var c Client
		if err := c.Configure(ClientConfig{
			HeaderBuf:   sub,
			MaxFields:   16,
			MaxBodyLine: 128,
		}); err != nil {
			t.Fatal(err)
		}
		conn := &scriptConn{in: []byte("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")}
		resp, err := c.Do(conn, &Request{Method: "GET", Host: "example.com", Target: "/"})
		if err != nil {
			t.Fatalf("Do: %v", err)
		}
		body, err := io.ReadAll(resp.Body)
		if err != nil || string(body) != "ok" {
			t.Fatalf("body = %q err=%v", body, err)
		}
	})
}

func TestClientEOFWithHeader(t *testing.T) {
	const ok = "HTTP/1.1 200 OK\r\n"
	const interim = "HTTP/1.1 100 Continue\r\n\r\n"
	const chunked = ok + "Transfer-Encoding: chunked\r\n\r\n"
	for _, tc := range []struct {
		name, wire, body string
		wantErr          error
	}{
		{"close", ok + "\r\nok", "ok", nil},
		{"fixed", ok + "Content-Length: 2\r\n\r\nok", "ok", nil},
		{"short fixed", ok + "Content-Length: 3\r\n\r\nok", "ok", io.ErrUnexpectedEOF},
		{"chunked", chunked + "2\r\nok\r\n0\r\n\r\n", "ok", nil},
		{"short chunked", chunked + "2\r\nok", "ok", io.ErrUnexpectedEOF},
		{"upgrade", "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: ws\r\n\r\nok", "ok", nil},
		{"interim only", interim, "", io.ErrUnexpectedEOF},
		{"interim and final", interim + ok + "\r\nok", "ok", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var c Client
			if err := c.Configure(ClientConfig{HeaderBuf: make([]byte, 128), MaxFields: 4, MaxBodyLine: 64}); err != nil {
				t.Fatal(err)
			}
			r := &eofWithDataReader{data: []byte(tc.wire)}
			resp, err := c.ReadResponseHeader(r, "GET", false)
			var body []byte
			if err == nil {
				body, err = io.ReadAll(resp.Body)
				if resp.Body.Reusable() {
					t.Fatal("connection reusable after EOF")
				}
			}
			if err != tc.wantErr || string(body) != tc.body {
				t.Fatalf("got %q, %v, want %q, %v", body, err, tc.body, tc.wantErr)
			}
		})
	}
}

type errConn struct {
	prefix []byte
	err    error
	sent   bool
}

func (e *errConn) Read(p []byte) (int, error) {
	if !e.sent && len(e.prefix) > 0 {
		e.sent = true
		return copy(p, e.prefix), nil
	}
	return 0, e.err
}

func (e *errConn) Write(p []byte) (int, error) { return len(p), nil }

// Transport read errors during response header parsing must stay identifiable with errors.Is.
func TestClientPreservesTransportReadErrors(t *testing.T) {
	errConnReset := errors.New("connection reset by peer")
	tests := []struct {
		name   string
		prefix string
		err    error
	}{
		{"deadline before status line", "", os.ErrDeadlineExceeded},
		{"connection error mid-header", "HTTP/1.1 200 OK\r\nX-Part: ", errConnReset},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var c Client
			if err := c.Configure(ClientConfig{
				HeaderBuf:   make([]byte, 256),
				MaxFields:   16,
				MaxBodyLine: 128,
			}); err != nil {
				t.Fatal(err)
			}
			conn := &errConn{prefix: []byte(tc.prefix), err: tc.err}
			_, err := c.Do(conn, &Request{Method: "GET", Host: "example.com", Target: "/"})
			if !errors.Is(err, tc.err) {
				t.Fatalf("Do err = %v, want %v", err, tc.err)
			}
		})
	}
}

// Reconfiguring a Client to a smaller MaxFields must enforce the new limit.
func TestClientReconfigureEnforcesLowerMaxFields(t *testing.T) {
	var c Client
	buf := make([]byte, 512)
	if err := c.Configure(ClientConfig{
		HeaderBuf:   buf,
		MaxFields:   32,
		MaxBodyLine: 128,
	}); err != nil {
		t.Fatal(err)
	}
	if err := c.Configure(ClientConfig{
		HeaderBuf:   buf,
		MaxFields:   4,
		MaxBodyLine: 128,
	}); err != nil {
		t.Fatal(err)
	}

	fourFields := "HTTP/1.1 200 OK\r\nA: 1\r\nB: 2\r\nC: 3\r\nContent-Length: 0\r\n\r\n"
	resp, err := c.Do(&scriptConn{in: []byte(fourFields)}, &Request{Method: "GET", Host: "example.com", Target: "/"})
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("4 fields: resp=%v err=%v", resp, err)
	}

	fiveFields := "HTTP/1.1 200 OK\r\nA: 1\r\nB: 2\r\nC: 3\r\nD: 4\r\nContent-Length: 0\r\n\r\n"
	if _, err := c.Do(&scriptConn{in: []byte(fiveFields)}, &Request{Method: "GET", Host: "example.com", Target: "/"}); !errors.Is(err, ErrTooManyFields) {
		t.Fatalf("5 fields err = %v, want ErrTooManyFields", err)
	}
}

type staticConn struct {
	resp []byte
	pos  int
}

func (s *staticConn) Read(p []byte) (int, error) {
	if s.pos >= len(s.resp) {
		return 0, io.EOF
	}
	n := copy(p, s.resp[s.pos:])
	s.pos += n
	return n, nil
}

func (s *staticConn) Write(p []byte) (int, error) { return len(p), nil }

// A configured Client must perform zero heap allocations per request, checked
// on a fresh client per docs/TESTING.md.
func TestClientNoAlloc(t *testing.T) {
	if runtime.Compiler == "tinygo" {
		t.Skip("TinyGo does not report accurate counts in testing.AllocsPerRun")
	}
	headerBuf := make([]byte, 512)
	var c Client
	if err := c.Configure(ClientConfig{
		HeaderBuf:   headerBuf,
		MaxFields:   16,
		MaxBodyLine: 128,
	}); err != nil {
		t.Fatal(err)
	}
	rawResp := []byte("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 5\r\n\r\nhello")
	conn := &staticConn{resp: rawResp}
	req := Request{Method: "GET", Host: "example.com", Target: "/ping"}
	var dst [16]byte

	allocs := testing.AllocsPerRun(100, func() {
		conn.pos = 0
		if err := c.StageHeader("Accept", "text/plain"); err != nil {
			t.Fatal(err)
		}
		resp, err := c.Do(conn, &req)
		if err != nil {
			t.Fatal(err)
		}
		for {
			_, rerr := resp.Body.Read(dst[:])
			if rerr == io.EOF {
				break
			}
			if rerr != nil {
				t.Fatal(rerr)
			}
		}
		if !resp.Body.Reusable() {
			t.Fatal("expected reusable")
		}
	})
	if allocs != 0 {
		t.Fatalf("Client.Do GET allocated %v times per run, want 0", allocs)
	}

	var sr strings.Reader
	postReq := Request{Method: "POST", Host: "example.com", Target: "/upload", Body: &sr, ContentLength: 5}
	allocs = testing.AllocsPerRun(100, func() {
		conn.pos = 0
		sr.Reset("hello")
		resp, err := c.Do(conn, &postReq)
		if err != nil {
			t.Fatal(err)
		}
		for {
			_, rerr := resp.Body.Read(dst[:])
			if rerr == io.EOF {
				break
			}
			if rerr != nil {
				t.Fatal(rerr)
			}
		}
		if !resp.Body.Reusable() {
			t.Fatal("expected reusable")
		}
	})
	if allocs != 0 {
		t.Fatalf("Client.Do fixed-length POST allocated %v times per run, want 0", allocs)
	}

	chunkedReq := Request{Method: "POST", Host: "example.com", Target: "/upload", Body: &sr, ContentLength: -1}
	chunkedResp := &staticConn{resp: []byte("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n")}
	allocs = testing.AllocsPerRun(100, func() {
		chunkedResp.pos = 0
		sr.Reset("hello")
		resp, err := c.Do(chunkedResp, &chunkedReq)
		if err != nil {
			t.Fatal(err)
		}
		for {
			_, rerr := resp.Body.Read(dst[:])
			if rerr == io.EOF {
				break
			}
			if rerr != nil {
				t.Fatal(rerr)
			}
		}
		if !resp.Body.Reusable() {
			t.Fatal("expected reusable")
		}
	})
	if allocs != 0 {
		t.Fatalf("Client.Do chunked POST and response allocated %v times per run, want 0", allocs)
	}
}

const (
	// FuzzClientResponse ctrl bit fields.
	respMethodShift, respMethodMask = 0, 0x3
	respSegShift, respSegMask       = 2, 0x7
	respBufShift, respBufMask       = 5, 0x1f
	respFieldsShift, respFieldsMask = 10, 0xf
	respLineShift, respLineMask     = 14, 0x1f
	respCloseShift, respCloseMask   = 19, 0x1
	// Next knob starts at bit 20.
)

// FuzzClientResponse feeds arbitrary response bytes to Client.Do and checks
// safety invariants.
func FuzzClientResponse(f *testing.F) {
	for _, s := range []string{
		"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello",
		"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n",
		"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n",
		"HTTP/1.1 204 No Content\r\n\r\n",
		"HTTP/1.1 101 Switching Protocols\r\nUpgrade: ws\r\n\r\nabc",
		"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nbodyEXTRA",
		"HTTP/1.0 200 OK\r\n\r\nclose body",
		"\r\nHTTP/1.1 200 OK\r\n\r\n",
		"",
	} {
		f.Add(uint64(0), []byte(s))
	}
	methods := [4]string{"GET", "HEAD", "POST", "DELETE"}
	segSizes := [8]int{0, 1, 2, 3, 7, 16, 64, 256}
	f.Fuzz(func(t *testing.T, ctrl uint64, data []byte) {
		if len(data) > 8<<10 {
			return
		}
		method := methods[(ctrl>>respMethodShift)&respMethodMask]
		seg := segSizes[(ctrl>>respSegShift)&respSegMask]
		bufSize := 64 + int((ctrl>>respBufShift)&respBufMask)*32
		maxFields := 1 + int((ctrl>>respFieldsShift)&respFieldsMask)
		maxLine := 8 + int((ctrl>>respLineShift)&respLineMask)*4
		reqClose := (ctrl>>respCloseShift)&respCloseMask != 0

		var c Client
		if err := c.Configure(ClientConfig{
			HeaderBuf:   make([]byte, bufSize),
			MaxFields:   maxFields,
			MaxBodyLine: maxLine,
		}); err != nil {
			t.Fatal(err)
		}
		conn := &scriptConn{in: data, seg: seg}
		resp, err := c.Do(conn, &Request{
			Method: method,
			Host:   "example.com",
			Target: "/",
			Close:  reqClose,
		})
		if err != nil {
			if resp != nil {
				t.Fatalf("non-nil resp on error %v", err)
			}
			if c.body.Reusable() {
				t.Fatalf("Reusable() = true after Do error %v", err)
			}
			return
		}
		var dst [32]byte
		var total int
		var berr error
		for {
			n, rerr := resp.Body.Read(dst[:])
			if n < 0 || n > len(dst) {
				t.Fatalf("invalid n=%d", n)
			}
			total += n
			if rerr != nil {
				berr = rerr
				break
			}
		}
		if total > len(data) {
			t.Fatalf("body %d exceeds wire %d", total, len(data))
		}
		if berr != io.EOF && resp.Body.Reusable() {
			t.Fatalf("Reusable() = true after body error %v", berr)
		}
		if reqClose && resp.Body.Reusable() {
			t.Fatal("Reusable() = true when req.Close was set")
		}
	})
}

func TestClientBadReadCount(t *testing.T) {
	for _, delta := range []int{-1, 1} {
		var c Client
		if err := c.Configure(ClientConfig{
			HeaderBuf:   make([]byte, 256),
			MaxFields:   16,
			MaxBodyLine: 128,
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := c.ReadResponseHeader(badCountReader{delta: delta}, "GET", false); !errors.Is(err, lneto.ErrMismatchLen) {
			t.Fatalf("delta=%d: err = %v, want %v", delta, err, lneto.ErrMismatchLen)
		}
	}
}

func TestClientUnconfiguredAndEdgeBranches(t *testing.T) {
	var unconf Client
	if err := unconf.StageHeader("X-A", "1"); !errors.Is(err, lneto.ErrInvalidConfig) {
		t.Fatalf("unconfigured StageHeader: %v", err)
	}
	if err := unconf.WriteRequest(&bytes.Buffer{}, &Request{Method: "GET", Host: "h", Target: "/"}); !errors.Is(err, lneto.ErrInvalidConfig) {
		t.Fatalf("unconfigured WriteRequest: %v", err)
	}
	if _, err := unconf.ReadResponseHeader(strings.NewReader(""), "GET", false); !errors.Is(err, lneto.ErrInvalidConfig) {
		t.Fatalf("unconfigured ReadResponseHeader: %v", err)
	}
	if _, err := unconf.Do(&scriptConn{}, &Request{Method: "GET", Host: "h", Target: "/"}); !errors.Is(err, lneto.ErrInvalidConfig) {
		t.Fatalf("unconfigured Do: %v", err)
	}

	var bo countingBackoff
	var c Client
	if err := c.Configure(ClientConfig{
		HeaderBuf:   make([]byte, 256),
		MaxFields:   16,
		MaxBodyLine: 128,
		Backoff:     bo.fn,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Do(nil, &Request{Method: "GET", Host: "h", Target: "/"}); !errors.Is(err, ErrBadRequest) {
		t.Fatalf("Do nil conn: %v", err)
	}
	if _, err := c.Do(&scriptConn{}, nil); !errors.Is(err, ErrBadRequest) {
		t.Fatalf("Do nil req: %v", err)
	}
	// Sticky stageErr on subsequent StageHeader call.
	if err := c.StageHeader("Bad Key", "1"); !errors.Is(err, ErrBadRequest) {
		t.Fatalf("first bad StageHeader: %v", err)
	}
	if err := c.StageHeader("X-Good", "1"); !errors.Is(err, ErrBadRequest) {
		t.Fatalf("sticky StageHeader: %v", err)
	}
	c.ResetRequest()

	// Backoff retries (0, nil) header reads until complete.
	r := &scriptedStepsReader{steps: []stepRead{
		{"", nil},
		{"HTTP/1.1 200 OK\r\n", nil},
		{"", nil},
		{"Content-Length: 2\r\n\r\nok", io.EOF},
	}}
	resp, err := c.ReadResponseHeader(r, "GET", false)
	if err != nil || resp.StatusCode != 200 || bo.calls != 2 {
		t.Fatalf("backoff header: err=%v calls=%d", err, bo.calls)
	}
	got, err := io.ReadAll(resp.Body)
	if err != nil || string(got) != "ok" {
		t.Fatalf("body = %q err=%v", got, err)
	}

	// StageHeader during 1xx skip + io.ErrNoProgress resume preserves staged fields.
	if err := c.Configure(ClientConfig{
		HeaderBuf:   make([]byte, 256),
		MaxFields:   16,
		MaxBodyLine: 128,
	}); err != nil {
		t.Fatal(err)
	}
	r = &scriptedStepsReader{steps: []stepRead{
		{"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200", nil},
		{"", nil},
		{" OK\r\nContent-Length: 2\r\n\r\nhi", nil},
	}}
	if _, err := c.ReadResponseHeader(r, "GET", false); err != io.ErrNoProgress {
		t.Fatalf("first ReadResponseHeader: %v, want io.ErrNoProgress", err)
	}
	if err := c.StageHeader("X-Next", "kept"); err != nil {
		t.Fatalf("StageHeader during 1xx gap: %v", err)
	}
	resp, err = c.ReadResponseHeader(r, "GET", false)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("resumed ReadResponseHeader: err=%v", err)
	}
	got, err = io.ReadAll(resp.Body)
	if err != nil || string(got) != "hi" {
		t.Fatalf("resumed body = %q err=%v", got, err)
	}
	var nextWire bytes.Buffer
	if err := c.WriteRequest(&nextWire, &Request{Method: "GET", Host: "h", Target: "/"}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(nextWire.String(), "X-Next: kept\r\n") {
		t.Fatalf("staged header lost across 1xx gap: %q", nextWire.String())
	}

	// Failed WriteRequest clears wroteReq so standalone ReadResponseHeader is unaffected.
	if err := c.WriteRequest(badCountWriter{delta: -1}, &Request{Method: "GET", Host: "h", Target: "/"}); !errors.Is(err, lneto.ErrMismatchLen) {
		t.Fatalf("failed WriteRequest: %v", err)
	}
	resp, err = c.ReadResponseHeader(strings.NewReader("HTTP/1.1 101 Switching Protocols\r\nUpgrade: ws\r\nConnection: Upgrade\r\n\r\nOK"), "GET", false)
	if err != nil || resp.StatusCode != 101 {
		t.Fatalf("standalone 101 after failed WriteRequest: err=%v", err)
	}
}
