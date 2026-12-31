package httpclient

import (
	"bytes"
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/soypat/lneto"
	"github.com/soypat/lneto/http/httpraw"
)

func parseTestResponseHeader(t *testing.T, raw string) (*httpraw.HeaderV1, int, []byte) {
	t.Helper()
	var h httpraw.HeaderV1
	h.Reset(make([]byte, 0, len(raw)+64), 32)
	h.ConfigBufferGrowth(false)
	if err := h.ParseBytes(true, []byte(raw)); err != nil {
		t.Fatalf("ParseBytes(%q): %v", raw, err)
	}
	codeBytes, _ := h.Status()
	code := int(codeBytes[0]-'0')*100 + int(codeBytes[1]-'0')*10 + int(codeBytes[2]-'0')
	surplus, err := h.Body()
	if err != nil {
		t.Fatalf("Body(): %v", err)
	}
	return &h, code, surplus
}

func TestDetermineFramingAndBodyReader(t *testing.T) {
	tests := []struct {
		name      string
		method    string
		reqClose  bool
		raw       string
		stream    string
		wantBody  string
		wantReuse bool
		wantErr   error
		readErr   error
	}{
		{
			name:      "HEAD with non-zero Content-Length has no body",
			method:    "HEAD",
			raw:       "HTTP/1.1 200 OK\r\nContent-Length: 500\r\n\r\n",
			wantBody:  "",
			wantReuse: true,
		},
		{
			name:      "HEAD with unexpected surplus poisons reuse",
			method:    "HEAD",
			raw:       "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello",
			wantBody:  "",
			wantReuse: false,
		},
		{
			name:    "HEAD with invalid Content-Length rejected",
			method:  "HEAD",
			raw:     "HTTP/1.0 000 \r\nContent-length:A\r\n\r\n",
			wantErr: ErrBadFraming,
		},
		{
			name:      "204 no content reusable",
			method:    "GET",
			raw:       "HTTP/1.1 204 No Content\r\n\r\n",
			wantBody:  "",
			wantReuse: true,
		},
		{
			name:      "304 not modified with Content-Length reusable",
			method:    "GET",
			raw:       "HTTP/1.1 304 Not Modified\r\nContent-Length: 123\r\n\r\n",
			wantBody:  "",
			wantReuse: true,
		},
		{
			name:      "101 switching protocols exposes surplus not reusable",
			method:    "GET",
			raw:       "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\nFRAME1",
			stream:    "FRAME2",
			wantBody:  "FRAME1FRAME2",
			wantReuse: false,
		},
		{
			name:      "Content-Length exact in surplus",
			method:    "GET",
			raw:       "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello",
			wantBody:  "hello",
			wantReuse: true,
		},
		{
			name:      "Content-Length split across surplus and stream",
			method:    "GET",
			raw:       "HTTP/1.1 200 OK\r\nContent-Length: 11\r\n\r\nhello",
			stream:    " world",
			wantBody:  "hello world",
			wantReuse: true,
		},
		{
			name:      "Content-Length zero reusable",
			method:    "GET",
			raw:       "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n",
			wantBody:  "",
			wantReuse: true,
		},
		{
			name:      "Content-Length trailing bytes poisons reuse",
			method:    "GET",
			raw:       "HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nbodyEXTRA",
			wantBody:  "body",
			wantReuse: false,
		},
		{
			name:      "Content-Length truncated returns ErrUnexpectedEOF",
			method:    "GET",
			raw:       "HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nshort",
			stream:    "",
			wantBody:  "short",
			wantReuse: false,
			readErr:   io.ErrUnexpectedEOF,
		},
		{
			name:      "duplicate equal Content-Length accepted",
			method:    "GET",
			raw:       "HTTP/1.1 200 OK\r\nContent-Length: 4\r\nContent-Length: 4\r\n\r\nbody",
			wantBody:  "body",
			wantReuse: true,
		},
		{
			name:      "duplicate lengths with different leading zeros",
			method:    "GET",
			raw:       "HTTP/1.1 200 OK\r\nContent-Length: 1\r\nContent-Length: 01\r\n\r\nx",
			wantBody:  "x",
			wantReuse: true,
		},
		{
			name:      "comma list equal Content-Length accepted",
			method:    "GET",
			raw:       "HTTP/1.1 200 OK\r\nContent-Length: 4, 4\r\n\r\nbody",
			wantBody:  "body",
			wantReuse: true,
		},
		{
			name:    "conflicting duplicate Content-Length rejected",
			method:  "GET",
			raw:     "HTTP/1.1 200 OK\r\nContent-Length: 4\r\nContent-Length: 5\r\n\r\nbody",
			wantErr: ErrBadFraming,
		},
		{
			name:    "signed Content-Length rejected",
			method:  "GET",
			raw:     "HTTP/1.1 200 OK\r\nContent-Length: +4\r\n\r\nbody",
			wantErr: ErrBadFraming,
		},
		{
			name:    "overflow Content-Length rejected",
			method:  "GET",
			raw:     "HTTP/1.1 200 OK\r\nContent-Length: 9223372036854775808\r\n\r\n",
			wantErr: ErrBadFraming,
		},
		{
			name:      "chunked response reusable",
			method:    "GET",
			raw:       "HTTP/1.1 200 OK\r\nTransfer-Encoding: CHUNKED\r\n\r\n5\r\nhello",
			stream:    "\r\n0\r\n\r\n",
			wantBody:  "hello",
			wantReuse: true,
		},
		{
			name:    "Transfer-Encoding plus Content-Length rejected",
			method:  "GET",
			raw:     "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\n",
			wantErr: ErrBadFraming,
		},
		{
			name:    "duplicate chunked Transfer-Encoding rejected",
			method:  "GET",
			raw:     "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked, chunked\r\n\r\n",
			wantErr: ErrBadFraming,
		},
		{
			name:    "unknown Transfer-Encoding rejected",
			method:  "GET",
			raw:     "HTTP/1.1 200 OK\r\nTransfer-Encoding: xchunkedx\r\n\r\n",
			wantErr: ErrBadFraming,
		},
		{
			name:    "gzip chunked Transfer-Encoding rejected",
			method:  "GET",
			raw:     "HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip, chunked\r\n\r\n",
			wantErr: ErrBadFraming,
		},
		{
			name:    "HTTP/1.0 Transfer-Encoding rejected",
			method:  "GET",
			raw:     "HTTP/1.0 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n",
			wantErr: ErrBadFraming,
		},
		{
			name:      "close-delimited body not reusable",
			method:    "GET",
			raw:       "HTTP/1.1 200 OK\r\n\r\nhello ",
			stream:    "world",
			wantBody:  "hello world",
			wantReuse: false,
		},
		{
			name:      "Connection close header disables reuse",
			method:    "GET",
			raw:       "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nhi",
			wantBody:  "hi",
			wantReuse: false,
		},
		{
			name:      "request Close flag disables reuse",
			method:    "GET",
			reqClose:  true,
			raw:       "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi",
			wantBody:  "hi",
			wantReuse: false,
		},
		{
			name:      "HTTP/1.0 without keep-alive disables reuse",
			method:    "GET",
			raw:       "HTTP/1.0 200 OK\r\nContent-Length: 2\r\n\r\nhi",
			wantBody:  "hi",
			wantReuse: false,
		},
		{
			name:      "HTTP/1.0 with Connection keep-alive allows reuse",
			method:    "GET",
			raw:       "HTTP/1.0 200 OK\r\nContent-Length: 2\r\nConnection: keep-alive\r\n\r\nhi",
			wantBody:  "hi",
			wantReuse: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			hdr, code, surplus := parseTestResponseHeader(t, tc.raw)
			mode, cl, keepAlive, err := determineFraming(hdr, tc.method, code, tc.reqClose)
			if tc.wantErr != nil {
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("determineFraming err = %v, want %v", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("determineFraming: %v", err)
			}
			var br BodyReader
			if err := br.Configure(httpraw.DefaultChunkedConfig(), nil); err != nil {
				t.Fatal(err)
			}
			br.init(mode, strings.NewReader(tc.stream), surplus, cl, keepAlive)

			got, rerr := io.ReadAll(&br)
			if tc.readErr != nil {
				if !errors.Is(rerr, tc.readErr) {
					t.Fatalf("ReadAll err = %v, want %v", rerr, tc.readErr)
				}
			} else if rerr != nil {
				t.Fatalf("ReadAll: %v", rerr)
			}
			if string(got) != tc.wantBody {
				t.Fatalf("body = %q, want %q", got, tc.wantBody)
			}
			if br.Reusable() != tc.wantReuse {
				t.Fatalf("Reusable() = %v, want %v", br.Reusable(), tc.wantReuse)
			}
		})
	}
}

type oneGapReader struct {
	gapped bool
	rest   string
}

func (g *oneGapReader) Read(p []byte) (int, error) {
	if !g.gapped {
		g.gapped = true
		return 0, nil
	}
	if len(g.rest) == 0 {
		return 0, io.EOF
	}
	n := copy(p, g.rest)
	g.rest = g.rest[n:]
	return n, nil
}

func TestBodyReaderChunkedResumes(t *testing.T) {
	const wire = "2\r\nok\r\n0\r\nX-A: yes\r\n\r\n"
	for split := range len(wire) {
		var br BodyReader
		if err := br.Configure(httpraw.DefaultChunkedConfig(), nil); err != nil {
			t.Fatal(err)
		}
		conn := &oneGapReader{rest: wire[split:]}
		br.init(bodyModeChunked, conn, []byte(wire[:split]), 0, true)
		first, err := io.ReadAll(&br)
		if err != io.ErrNoProgress || br.Reusable() {
			t.Fatalf("split %d: gap err = %v, reusable = %v", split, err, br.Reusable())
		}
		rest, err := io.ReadAll(&br)
		if err != nil || string(first)+string(rest) != "ok" || !br.Reusable() {
			t.Fatalf("split %d: body = %q + %q, err = %v, reusable = %v", split, first, rest, err, br.Reusable())
		}
	}
}

const (
	// FuzzBodyReader ctrl bit fields.
	bodyModeShift, bodyModeMask   = 0, 0x3
	bodyKeepShift, bodyKeepMask   = 2, 0x1
	bodyDstShift, bodyDstMask     = 3, 0x3f
	bodySplitShift, bodySplitMask = 9, 0xff
	bodyCLShift, bodyCLMask       = 17, 0xfff
	// Next knob starts at bit 29.
)

// FuzzBodyReader exercises all response body modes over arbitrary wire bytes and
// read buffer sizes, verifying no panics, bounded output, and Reusable()==false on error.
func FuzzBodyReader(f *testing.F) {
	f.Add(uint64(0), []byte("hello world"))
	f.Add(uint64(1), []byte("5\r\nhello\r\n0\r\n\r\n"))
	f.Add(uint64(2), []byte("4\r\nbody\r\n0\r\nX-A: 1\r\n\r\nEXTRA"))
	f.Add(uint64(3), []byte(""))
	f.Fuzz(func(t *testing.T, ctrl uint64, data []byte) {
		if len(data) > 8<<10 {
			return
		}
		mode := bodyMode((ctrl >> bodyModeShift) & bodyModeMask)
		keepAlive := (ctrl>>bodyKeepShift)&bodyKeepMask != 0
		dstLen := 1 + int((ctrl>>bodyDstShift)&bodyDstMask)
		split := min(int((ctrl>>bodySplitShift)&bodySplitMask), len(data))
		cl := (ctrl >> bodyCLShift) & bodyCLMask

		var br BodyReader
		if err := br.Configure(httpraw.ChunkedConfig{MaxLine: 64, MaxTrailers: 128}, nil); err != nil {
			t.Fatal(err)
		}
		br.init(mode, bytes.NewReader(data[split:]), data[:split], cl, keepAlive)

		buf := make([]byte, dstLen)
		var total uint64
		var gotErr error
		for {
			n, err := br.Read(buf)
			if n < 0 || n > len(buf) {
				t.Fatalf("invalid n=%d for len(buf)=%d", n, len(buf))
			}
			total += uint64(n)
			if err != nil {
				gotErr = err
				break
			}
		}
		if mode == bodyModeContentLength && total > cl {
			t.Fatalf("read %d bytes exceeding Content-Length %d", total, cl)
		}
		if total > uint64(len(data)) {
			t.Fatalf("read %d bytes exceeding input %d", total, len(data))
		}
		if gotErr != io.EOF && br.Reusable() {
			t.Fatalf("Reusable() = true after error %v", gotErr)
		}
		if mode == bodyModeClose && br.Reusable() {
			t.Fatal("Reusable() = true on close-delimited body")
		}
	})
}

// A reader bound to no response must fail, not report a clean end of body.
func TestBodyReaderUnboundFails(t *testing.T) {
	var b BodyReader
	if err := b.Configure(httpraw.DefaultChunkedConfig(), nil); err != nil {
		t.Fatal(err)
	}
	b.init(bodyModeContentLength, strings.NewReader("hello"), nil, 5, true)
	b.resetInvalid()
	var dst [8]byte
	for _, name := range []string{"unbound", "repeat"} {
		if n, err := b.Read(dst[:]); n != 0 || !errors.Is(err, lneto.ErrBadState) {
			t.Fatalf("%s: Read = %d, %v, want 0, %v", name, n, err, lneto.ErrBadState)
		}
		if b.Reusable() {
			t.Fatalf("%s: Reusable() = true", name)
		}
	}
}

type badCountReader struct {
	delta int // <0 returns delta; >0 returns len(p)+delta
}

func (b badCountReader) Read(p []byte) (int, error) {
	if b.delta < 0 {
		return b.delta, nil
	}
	return len(p) + b.delta, nil
}

func TestBodyReaderBadReadCount(t *testing.T) {
	for _, mode := range []bodyMode{bodyModeContentLength, bodyModeClose, bodyModeUpgrade} {
		for _, delta := range []int{-1, 1} {
			var b BodyReader
			if err := b.Configure(httpraw.DefaultChunkedConfig(), nil); err != nil {
				t.Fatal(err)
			}
			b.init(mode, badCountReader{delta: delta}, nil, 4, true)
			var dst [8]byte
			if n, err := b.Read(dst[:]); n != 0 || !errors.Is(err, lneto.ErrMismatchLen) {
				t.Fatalf("mode=%d delta=%d: Read = %d, %v, want 0, %v", mode, delta, n, err, lneto.ErrMismatchLen)
			}
			if b.Reusable() {
				t.Fatalf("mode=%d delta=%d: Reusable() = true", mode, delta)
			}
		}
	}
}

type stepRead struct {
	data string
	err  error
}

type scriptedStepsReader struct {
	steps []stepRead
	idx   int
}

func (s *scriptedStepsReader) Read(p []byte) (int, error) {
	if s.idx >= len(s.steps) {
		return 0, io.EOF
	}
	st := s.steps[s.idx]
	s.idx++
	n := copy(p, st.data)
	return n, st.err
}

type countingBackoff struct{ calls int }

func (b *countingBackoff) fn(uint) time.Duration {
	b.calls++
	return 0
}

func TestBodyReaderEdgeBranches(t *testing.T) {
	var b BodyReader
	if err := b.Configure(httpraw.ChunkedConfig{}, nil); !errors.Is(err, lneto.ErrInvalidConfig) {
		t.Fatalf("invalid Configure: %v", err)
	}
	if err := b.Configure(httpraw.DefaultChunkedConfig(), nil); err != nil {
		t.Fatal(err)
	}

	// Zero-length dst returns (0, nil) without reading.
	b.init(bodyModeContentLength, strings.NewReader("abc"), nil, 3, true)
	if n, err := b.Read(nil); n != 0 || err != nil {
		t.Fatalf("zero-len Read = %d, %v", n, err)
	}

	// Nil underlying reader on Content-Length and close-delimited modes.
	b.init(bodyModeContentLength, nil, nil, 3, true)
	var dst [8]byte
	if _, err := b.Read(dst[:]); !errors.Is(err, io.ErrUnexpectedEOF) || b.Reusable() {
		t.Fatalf("CL nil reader: err=%v reuse=%v", err, b.Reusable())
	}
	b.init(bodyModeClose, nil, nil, 0, false)
	if n, err := b.Read(dst[:]); n != 0 || err != io.EOF {
		t.Fatalf("close nil reader: n=%d err=%v", n, err)
	}

	// Content-Length read outcomes including EOF disabling reuse and mid-body errors.
	errBoom := errors.New("boom")
	clCases := []struct {
		name      string
		steps     []stepRead
		wantData  string
		wantErr   error
		wantReuse bool
	}{
		{"exact with EOF disables reuse", []stepRead{{"abc", io.EOF}}, "abc", io.EOF, false},
		{"exact with error", []stepRead{{"abc", errBoom}}, "abc", errBoom, false},
		{"short with EOF", []stepRead{{"ab", io.EOF}}, "ab", io.ErrUnexpectedEOF, false},
		{"short with error", []stepRead{{"ab", errBoom}}, "ab", errBoom, false},
		{"zero with error", []stepRead{{"", errBoom}}, "", errBoom, false},
	}
	for _, tc := range clCases {
		t.Run("CL "+tc.name, func(t *testing.T) {
			b.init(bodyModeContentLength, &scriptedStepsReader{steps: tc.steps}, nil, 3, true)
			n, err := b.Read(dst[:])
			if string(dst[:n]) != tc.wantData || !errors.Is(err, tc.wantErr) || b.Reusable() != tc.wantReuse {
				t.Fatalf("got %q err=%v reuse=%v, want %q err=%v reuse=%v", dst[:n], err, b.Reusable(), tc.wantData, tc.wantErr, tc.wantReuse)
			}
		})
	}

	// Close-delimited read outcomes for EOF and read errors.
	closeCases := []struct {
		name     string
		steps    []stepRead
		wantData string
		wantErr  error
	}{
		{"data with EOF", []stepRead{{"hi", io.EOF}}, "hi", io.EOF},
		{"data with error", []stepRead{{"hi", errBoom}}, "hi", errBoom},
		{"zero with error", []stepRead{{"", errBoom}}, "", errBoom},
	}
	for _, tc := range closeCases {
		t.Run("close "+tc.name, func(t *testing.T) {
			b.init(bodyModeClose, &scriptedStepsReader{steps: tc.steps}, nil, 0, false)
			n, err := b.Read(dst[:])
			if string(dst[:n]) != tc.wantData || !errors.Is(err, tc.wantErr) {
				t.Fatalf("got %q err=%v, want %q err=%v", dst[:n], err, tc.wantData, tc.wantErr)
			}
		})
	}

	// (0, nil) read with nil backoff vs non-nil backoff for CL and close modes.
	for _, mode := range []bodyMode{bodyModeContentLength, bodyModeClose} {
		if err := b.Configure(httpraw.DefaultChunkedConfig(), nil); err != nil {
			t.Fatal(err)
		}
		r := &scriptedStepsReader{steps: []stepRead{{"", nil}, {"ok", io.EOF}}}
		b.init(mode, r, nil, 2, true)
		if n, err := b.Read(dst[:]); n != 0 || err != io.ErrNoProgress {
			t.Fatalf("mode=%d nil backoff: n=%d err=%v", mode, n, err)
		}
		if n, err := b.Read(dst[:]); string(dst[:n]) != "ok" || err != io.EOF {
			t.Fatalf("mode=%d resume: %q err=%v", mode, dst[:n], err)
		}

		var bo countingBackoff
		if err := b.Configure(httpraw.DefaultChunkedConfig(), bo.fn); err != nil {
			t.Fatal(err)
		}
		r = &scriptedStepsReader{steps: []stepRead{{"", nil}, {"", nil}, {"ok", io.EOF}}}
		b.init(mode, r, nil, 2, true)
		if n, err := b.Read(dst[:]); string(dst[:n]) != "ok" || err != io.EOF || bo.calls != 2 {
			t.Fatalf("mode=%d backoff: %q err=%v calls=%d", mode, dst[:n], err, bo.calls)
		}
	}
}
