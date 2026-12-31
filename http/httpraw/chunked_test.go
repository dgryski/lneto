package httpraw

import (
	"bytes"
	"errors"
	"io"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/soypat/lneto"
)

func TestChunkedDecoder(t *testing.T) {
	tests := []struct {
		name     string
		input    string
		cfg      ChunkedConfig
		want     string
		wantRest string
		wantErr  error
	}{
		{
			name:  "empty body",
			input: "0\r\n\r\n",
			want:  "",
		},
		{
			name:  "single chunk",
			input: "5\r\nhello\r\n0\r\n\r\n",
			want:  "hello",
		},
		{
			name:  "multi chunk upper and lower hex",
			input: "a\r\n0123456789\r\nA\r\nabcdefghij\r\n0\r\n\r\n",
			want:  "0123456789abcdefghij",
		},
		{
			name:  "leading zeros up to 16 digits",
			input: "0000000000000004\r\nbody\r\n0000000000000000\r\n\r\n",
			want:  "body",
		},
		{
			name:    "17 hex digits overflow",
			input:   "00000000000000001\r\na\r\n0\r\n\r\n",
			wantErr: ErrBadChunk,
		},
		{
			name:    "non-hex chunk size",
			input:   "1g\r\na\r\n0\r\n\r\n",
			wantErr: ErrBadChunk,
		},
		{
			name:    "signed chunk size",
			input:   "+1\r\na\r\n0\r\n\r\n",
			wantErr: ErrBadChunk,
		},
		{
			name:    "empty chunk size",
			input:   "\r\n",
			wantErr: ErrBadChunk,
		},
		{
			name:  "extensions token and quoted",
			input: "4;foo=bar;baz=\"a\\\"b\\\\c\";flag\r\nbody\r\n0 ;end=1\r\n\r\n",
			want:  "body",
		},
		{
			name:    "trailing space without semicolon",
			input:   "4 \r\nbody\r\n0\r\n\r\n",
			wantErr: ErrBadChunk,
		},
		{
			name:    "extension missing name",
			input:   "4;=val\r\nbody\r\n0\r\n\r\n",
			wantErr: ErrBadChunk,
		},
		{
			name:    "extension ctl in quoted string",
			input:   "4;a=\"\x00\"\r\nbody\r\n0\r\n\r\n",
			wantErr: ErrBadChunk,
		},
		{
			name:    "bare LF on chunk size line",
			input:   "4\nbody\r\n0\r\n\r\n",
			wantErr: ErrBadChunk,
		},
		{
			name:    "bare LF after chunk data",
			input:   "4\r\nbody\n0\r\n\r\n",
			wantErr: ErrBadChunk,
		},
		{
			name:    "junk after chunk data",
			input:   "4\r\nbodyXX0\r\n\r\n",
			wantErr: ErrBadChunk,
		},
		{
			name:    "bare LF ending trailers",
			input:   "0\r\n\n",
			wantErr: ErrBadChunk,
		},
		{
			name:  "valid trailers dropped",
			input: "2\r\nhi\r\n0\r\nX-Checksum: abc\r\nX-Tab: a\tb\r\n\r\n",
			want:  "hi",
		},
		{
			name:    "invalid trailer name",
			input:   "0\r\nBad Name: 1\r\n\r\n",
			wantErr: ErrBadChunk,
		},
		{
			name:    "invalid trailer ctl",
			input:   "0\r\nX-Bad: a\x00b\r\n\r\n",
			wantErr: ErrBadChunk,
		},
		{
			name:     "trailing bytes left unconsumed",
			input:    "3\r\nabc\r\n0\r\n\r\nEXTRA",
			want:     "abc",
			wantRest: "EXTRA",
		},
		{
			name:    "chunk line limit enforced",
			input:   "1;ext=0123456789\r\na\r\n0\r\n\r\n",
			cfg:     ChunkedConfig{MaxLine: 8, MaxTrailers: 64},
			wantErr: ErrChunkLineTooLong,
		},
		{
			name:    "trailer line limit enforced",
			input:   "0\r\nX-Long: 0123456789\r\n\r\n",
			cfg:     ChunkedConfig{MaxLine: 10, MaxTrailers: 64},
			wantErr: ErrChunkLineTooLong,
		},
		{
			name:    "total trailer limit enforced",
			input:   "0\r\nA: 1\r\nB: 2\r\nC: 3\r\n\r\n",
			cfg:     ChunkedConfig{MaxLine: 32, MaxTrailers: 12},
			wantErr: ErrTrailerTooLarge,
		},
		{
			name:    "excessive extension overhead rejected",
			input:   strings.Repeat("1;a=0123456789012345678901234567890123456789\r\nx\r\n", 10) + "0\r\n\r\n",
			cfg:     ChunkedConfig{MaxLine: 128, MaxTrailers: 128, MaxExcess: 128},
			wantErr: ErrChunkOverhead,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg := tc.cfg
			if cfg.MaxLine == 0 {
				cfg = DefaultChunkedConfig()
			}
			for _, step := range []int{len(tc.input), 1, 2, 3, 7} {
				if step == 0 {
					step = 1
				}
				var dec ChunkedDecoder
				if err := dec.Configure(cfg); err != nil {
					t.Fatalf("Configure: %v", err)
				}
				var out bytes.Buffer
				var dst [5]byte
				src := []byte(tc.input)
				pos := 0
				var gotErr error
				for pos < len(src) {
					end := min(pos+step, len(src))
					chunk := src[pos:end]
					for len(chunk) > 0 {
						w, c, err := dec.Decode(dst[:], chunk)
						out.Write(dst[:w])
						chunk = chunk[c:]
						pos += c
						if err != nil {
							gotErr = err
							break
						}
						if w == 0 && c == 0 {
							t.Fatalf("step=%d: Decode made no progress", step)
						}
					}
					if gotErr != nil {
						break
					}
				}
				if tc.wantErr != nil {
					if !errors.Is(gotErr, tc.wantErr) {
						t.Fatalf("step=%d: err = %v, want %v", step, gotErr, tc.wantErr)
					}
					continue
				}
				if gotErr != io.EOF {
					t.Fatalf("step=%d: err = %v, want io.EOF", step, gotErr)
				}
				if out.String() != tc.want {
					t.Fatalf("step=%d: out = %q, want %q", step, out.String(), tc.want)
				}
				if rest := string(src[pos:]); rest != tc.wantRest {
					t.Fatalf("step=%d: rest = %q, want %q", step, rest, tc.wantRest)
				}
			}
		})
	}
}

func TestChunkedDecoderInvalidConfig(t *testing.T) {
	var dec ChunkedDecoder
	if _, _, err := dec.Decode(make([]byte, 4), []byte("0\r\n\r\n")); !errors.Is(err, lneto.ErrInvalidConfig) {
		t.Fatalf("unconfigured Decode err = %v, want ErrInvalidConfig", err)
	}
	for _, cfg := range []ChunkedConfig{
		{MaxLine: 0, MaxTrailers: 10},
		{MaxLine: 10, MaxTrailers: 0},
		{MaxLine: 10, MaxTrailers: 10, MaxExcess: -1},
	} {
		if err := dec.Configure(cfg); !errors.Is(err, lneto.ErrInvalidConfig) {
			t.Errorf("Configure(%+v) = %v, want ErrInvalidConfig", cfg, err)
		}
	}
}

type splitReader struct {
	data []byte
	step int
	eof  bool // return io.EOF on the read that delivers the last bytes
}

func (s *splitReader) Read(p []byte) (int, error) {
	if len(s.data) == 0 {
		return 0, io.EOF
	}
	n := len(s.data)
	if s.step > 0 && n > s.step {
		n = s.step
	}
	if n > len(p) {
		n = len(p)
	}
	copy(p[:n], s.data[:n])
	s.data = s.data[n:]
	if s.eof && len(s.data) == 0 {
		return n, io.EOF
	}
	return n, nil
}

func TestChunkedReader(t *testing.T) {
	t.Run("surplus and stream with trailing bytes", func(t *testing.T) {
		wire := "5\r\nhello\r\n6\r\n world\r\n0\r\n\r\nEXTRA"
		for split := 0; split <= len(wire); split++ {
			for _, step := range []int{0, 1, 3} {
				for _, dstLen := range []int{1, 4, 64} {
					for _, combineEOF := range []bool{false, true} {
						var cr ChunkedReader
						if err := cr.Configure(DefaultChunkedConfig(), nil); err != nil {
							t.Fatal(err)
						}
						sr := &splitReader{data: []byte(wire[split:]), step: step, eof: combineEOF}
						cr.Reset(sr, []byte(wire[:split]))
						var out bytes.Buffer
						buf := make([]byte, dstLen)
						for {
							n, err := cr.Read(buf)
							out.Write(buf[:n])
							if err == io.EOF {
								break
							}
							if err != nil {
								t.Fatalf("split=%d step=%d dst=%d eof=%v: err=%v", split, step, dstLen, combineEOF, err)
							}
						}
						if out.String() != "hello world" {
							t.Fatalf("split=%d: got %q", split, out.String())
						}
						if !cr.Done() {
							t.Fatalf("split=%d: Done() = false", split)
						}
						if wantTrailing := split > 26 || (step == 0 && split < 26); wantTrailing && !cr.HasTrailing() {
							t.Fatalf("split=%d step=%d: HasTrailing() = false, want true", split, step)
						}
					}
				}
			}
		}
	})

	t.Run("truncated inputs return ErrUnexpectedEOF", func(t *testing.T) {
		for _, trunc := range []string{
			"",
			"5\r\nhel",
			"5\r\nhello",
			"5\r\nhello\r",
			"5\r\nhello\r\n",
			"0\r\n",
			"0\r\n\r",
			"0\r\nX-A: 1\r\n",
		} {
			var cr ChunkedReader
			_ = cr.Configure(DefaultChunkedConfig(), nil)
			cr.Reset(strings.NewReader(trunc), nil)
			_, err := io.ReadAll(&cr)
			if !errors.Is(err, io.ErrUnexpectedEOF) {
				t.Errorf("%q: err = %v, want io.ErrUnexpectedEOF", trunc, err)
			}
			if cr.Done() {
				t.Errorf("%q: Done() = true on truncated stream", trunc)
			}
		}
	})

	t.Run("buffered bytes drain before non-EOF read error", func(t *testing.T) {
		errConn := errors.New("conn reset")
		for _, tc := range []struct {
			name    string
			wire    string
			want    string
			wantErr error
		}{
			{"complete body with reset", "5\r\nhello\r\n0\r\n\r\n", "hello", io.EOF},
			{"partial body with reset", "5\r\nhello\r\n", "hello", errConn},
		} {
			var cr ChunkedReader
			_ = cr.Configure(DefaultChunkedConfig(), nil)
			cr.Reset(&errAfterDataReader{data: []byte(tc.wire), err: errConn}, nil)
			var out bytes.Buffer
			var buf [2]byte
			var gotErr error
			for {
				n, err := cr.Read(buf[:])
				out.Write(buf[:n])
				if err != nil {
					gotErr = err
					break
				}
			}
			if out.String() != tc.want {
				t.Errorf("%s: got %q, want %q", tc.name, out.String(), tc.want)
			}
			if !errors.Is(gotErr, tc.wantErr) {
				t.Errorf("%s: err = %v, want %v", tc.name, gotErr, tc.wantErr)
			}
		}
	})
}

type errAfterDataReader struct {
	data []byte
	err  error
	done bool
}

func (e *errAfterDataReader) Read(p []byte) (int, error) {
	if e.done {
		return 0, e.err
	}
	e.done = true
	n := copy(p, e.data)
	return n, e.err
}

func TestChunkedWriterAndNoAlloc(t *testing.T) {
	var wire bytes.Buffer
	var cw ChunkedWriter
	cw.Reset(&wire, nil)
	if n, err := cw.Write(nil); n != 0 || err != nil {
		t.Fatalf("empty Write = (%d, %v)", n, err)
	}
	if n, err := cw.Write([]byte("hello ")); n != 6 || err != nil {
		t.Fatalf("Write 1 = (%d, %v)", n, err)
	}
	if n, err := cw.Write([]byte("world")); n != 5 || err != nil {
		t.Fatalf("Write 2 = (%d, %v)", n, err)
	}
	if err := cw.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if err := cw.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
	if got := wire.String(); got != "6\r\nhello \r\n5\r\nworld\r\n0\r\n\r\n" {
		t.Fatalf("wire = %q", got)
	}

	var cr ChunkedReader
	_ = cr.Configure(DefaultChunkedConfig(), nil)
	cr.Reset(bytes.NewReader(wire.Bytes()), nil)
	got, err := io.ReadAll(&cr)
	if err != nil || string(got) != "hello world" {
		t.Fatalf("decoded = %q err=%v", got, err)
	}

	if runtime.Compiler == "tinygo" {
		t.Skip("TinyGo does not support testing.AllocsPerRun accurately")
	}
	var dec ChunkedDecoder
	_ = dec.Configure(DefaultChunkedConfig())
	src := wire.Bytes()
	var dst [32]byte
	allocs := testing.AllocsPerRun(100, func() {
		dec.Reset()
		_, _, _ = dec.Decode(dst[:], src)
	})
	if allocs != 0 {
		t.Fatalf("ChunkedDecoder.Decode allocated %v times, want 0", allocs)
	}
	var encBuf [64]byte
	payload := []byte("hello world")
	allocs = testing.AllocsPerRun(100, func() {
		b := AppendChunk(encBuf[:0], payload)
		_ = AppendFinalChunk(b)
	})
	if allocs != 0 {
		t.Fatalf("AppendChunk allocated %v times, want 0", allocs)
	}
}

type failAfterWriter struct {
	limit int
	wrote int
	err   error
}

func (w *failAfterWriter) Write(p []byte) (int, error) {
	rem := w.limit - w.wrote
	if rem <= 0 {
		return 0, w.err
	}
	if len(p) <= rem {
		w.wrote += len(p)
		return len(p), nil
	}
	w.wrote += rem
	return rem, w.err
}

// ChunkedWriter.Write must return accepted payload bytes on failure in the
// size line, mid-payload, or trailing CRLF.
func TestChunkedWriterErrorByteCounts(t *testing.T) {
	errWrite := errors.New("write failed")
	payload := []byte("hello") // Wire framing is "5\r\n" (3) + "hello" (5) + "\r\n" (2).
	tests := []struct {
		name  string
		limit int
		wantN int
	}{
		{"fail in size line", 1, 0},
		{"fail mid-payload", 3 + 2, 2},
		{"fail in trailing CRLF", 3 + 5 + 1, 5},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var cw ChunkedWriter
			cw.Reset(&failAfterWriter{limit: tc.limit, err: errWrite}, nil)
			n, err := cw.Write(payload)
			if !errors.Is(err, errWrite) {
				t.Fatalf("Write err = %v, want %v", err, errWrite)
			}
			if n != tc.wantN {
				t.Fatalf("Write n = %d, want %d", n, tc.wantN)
			}
		})
	}
}

const (
	// FuzzChunkedDecode ctrl bit fields (frozen per httphi_fuzz_test.go rules).
	chkSegShift, chkSegMask         = 0, 0x7
	chkDstShift, chkDstMask         = 3, 0x7
	chkLineShift, chkLineMask       = 6, 0x3f
	chkTrailerShift, chkTrailerMask = 12, 0x3f
	chkSplitShift, chkSplitMask     = 18, 0xff
	// Next knob starts at bit 26.
)

// FuzzChunkedDecode checks split invariance and safety on arbitrary wire bytes.
func FuzzChunkedDecode(f *testing.F) {
	for _, s := range []string{
		"0\r\n\r\n",
		"5\r\nhello\r\n0\r\n\r\n",
		"1;a=1;b=\"q\"\r\nx\r\n0\r\nX-T: v\r\n\r\n",
		"4\r\nbody\r\n0\r\n\r\nTRAIL",
		"4\nbody\r\n0\r\n\r\n",
		"ffffffffffffffff\r\na",
		"00000000000000001\r\na\r\n0\r\n\r\n",
		"",
	} {
		f.Add(uint64(0), []byte(s))
	}
	segSizes := [8]int{0, 1, 2, 3, 5, 11, 31, 64}
	dstSizes := [8]int{1, 2, 3, 7, 16, 64, 256, 1024}
	f.Fuzz(func(t *testing.T, ctrl uint64, data []byte) {
		if len(data) > 16<<10 {
			return
		}
		seg := segSizes[(ctrl>>chkSegShift)&chkSegMask]
		dstLen := dstSizes[(ctrl>>chkDstShift)&chkDstMask]
		maxLine := 8 + int((ctrl>>chkLineShift)&chkLineMask)*4
		maxTrailers := 8 + int((ctrl>>chkTrailerShift)&chkTrailerMask)*4
		cfg := ChunkedConfig{MaxLine: maxLine, MaxTrailers: maxTrailers}

		// Decode unsplit with a single output buffer as reference.
		var refDec ChunkedDecoder
		if err := refDec.Configure(cfg); err != nil {
			t.Fatal(err)
		}
		refOut := make([]byte, len(data))
		rw, rc, refErr := refDec.Decode(refOut, data)
		if rw > len(data) || rc > len(data) {
			t.Fatalf("ref out of bounds: w=%d c=%d len=%d", rw, rc, len(data))
		}
		if refErr == nil {
			refErr = io.ErrUnexpectedEOF
		}

		// Split decode via ChunkedReader.
		var cr ChunkedReader
		if err := cr.Configure(cfg, nil); err != nil {
			t.Fatal(err)
		}
		surplusSplit := min(int((ctrl>>chkSplitShift)&chkSplitMask), len(data))
		cr.Reset(&splitReader{data: data[surplusSplit:], step: seg}, data[:surplusSplit])
		var got bytes.Buffer
		buf := make([]byte, dstLen)
		var gotErr error
		for {
			n, err := cr.Read(buf)
			if n < 0 || n > len(buf) {
				t.Fatalf("invalid Read count %d", n)
			}
			got.Write(buf[:n])
			if err != nil {
				gotErr = err
				break
			}
		}
		if refErr == io.EOF {
			if gotErr != io.EOF {
				t.Fatalf("split err = %v, want io.EOF", gotErr)
			}
			if !bytes.Equal(got.Bytes(), refOut[:rw]) {
				t.Fatalf("payload mismatch: got %q want %q", got.Bytes(), refOut[:rw])
			}
			if cr.HasTrailing() && rc == len(data) {
				t.Fatalf("HasTrailing() = true when all bytes were consumed")
			}
			if seg == 0 && surplusSplit == len(data) && cr.HasTrailing() != (rc < len(data)) {
				t.Fatalf("HasTrailing() = %v, want %v (rc=%d len=%d)", cr.HasTrailing(), rc < len(data), rc, len(data))
			}
		} else if gotErr == io.EOF {
			t.Fatalf("split succeeded with io.EOF, ref failed with %v", refErr)
		}
	})
}

const (
	// FuzzChunkedEncodeRoundTrip ctrl bit fields.
	chkRTChunkShift, chkRTChunkMask = 0, 0x7
	chkRTReadShift, chkRTReadMask   = 3, 0x7
	// Next knob starts at bit 6.
)

// FuzzChunkedEncodeRoundTrip encodes data in ctrl-sized chunks and decodes back.
func FuzzChunkedEncodeRoundTrip(f *testing.F) {
	f.Add(uint64(0), []byte(""))
	f.Add(uint64(1), []byte("hello world"))
	f.Add(uint64(2), bytes.Repeat([]byte("abc123"), 50))
	chunkSizes := [8]int{1, 2, 3, 7, 16, 64, 255, 1024}
	f.Fuzz(func(t *testing.T, ctrl uint64, data []byte) {
		if len(data) > 16<<10 {
			return
		}
		csize := chunkSizes[(ctrl>>chkRTChunkShift)&chkRTChunkMask]
		readStep := chunkSizes[(ctrl>>chkRTReadShift)&chkRTReadMask]

		var wire bytes.Buffer
		var cw ChunkedWriter
		cw.Reset(&wire, nil)
		for off := 0; off < len(data); off += csize {
			end := min(off+csize, len(data))
			if _, err := cw.Write(data[off:end]); err != nil {
				t.Fatalf("Write: %v", err)
			}
		}
		if err := cw.Close(); err != nil {
			t.Fatalf("Close: %v", err)
		}

		var cr ChunkedReader
		if err := cr.Configure(DefaultChunkedConfig(), nil); err != nil {
			t.Fatal(err)
		}
		cr.Reset(&splitReader{data: wire.Bytes(), step: readStep}, nil)
		got, err := io.ReadAll(&cr)
		if err != nil {
			t.Fatalf("ReadAll: %v", err)
		}
		if !bytes.Equal(got, data) {
			t.Fatalf("roundtrip mismatch: len %d vs %d", len(got), len(data))
		}
		if !cr.Done() || cr.HasTrailing() {
			t.Fatalf("Done=%v HasTrailing=%v", cr.Done(), cr.HasTrailing())
		}
	})
}

type badCountRW struct {
	readN  int
	writeN int
}

func (b *badCountRW) Read(p []byte) (int, error) {
	if b.readN < 0 {
		return b.readN, nil
	}
	return len(p) + b.readN, nil
}

func (b *badCountRW) Write(p []byte) (int, error) {
	if b.writeN < 0 {
		return b.writeN, nil
	}
	return len(p) + b.writeN, nil
}

func TestChunkedBadIOCounts(t *testing.T) {
	for _, tc := range []struct {
		name string
		n    int
	}{
		{"negative", -1},
		{"too large", 1},
	} {
		t.Run("reader header "+tc.name, func(t *testing.T) {
			var cr ChunkedReader
			if err := cr.Configure(DefaultChunkedConfig(), nil); err != nil {
				t.Fatal(err)
			}
			cr.Reset(&badCountRW{readN: tc.n}, nil)
			var dst [8]byte
			if _, err := cr.Read(dst[:]); !errors.Is(err, lneto.ErrMismatchLen) {
				t.Fatalf("err = %v, want %v", err, lneto.ErrMismatchLen)
			}
		})
		t.Run("reader data "+tc.name, func(t *testing.T) {
			var cr ChunkedReader
			if err := cr.Configure(DefaultChunkedConfig(), nil); err != nil {
				t.Fatal(err)
			}
			cr.Reset(&badCountRW{readN: tc.n}, []byte("5\r\n"))
			var dst [4]byte
			if _, err := cr.Read(dst[:]); !errors.Is(err, lneto.ErrMismatchLen) {
				t.Fatalf("err = %v, want %v", err, lneto.ErrMismatchLen)
			}
		})
		t.Run("writer "+tc.name, func(t *testing.T) {
			var cw ChunkedWriter
			cw.Reset(&badCountRW{writeN: tc.n}, nil)
			if _, err := cw.Write([]byte("hi")); !errors.Is(err, lneto.ErrMismatchLen) {
				t.Fatalf("err = %v, want %v", err, lneto.ErrMismatchLen)
			}
		})
	}
}

func TestChunkedSmallExtensionOverhead(t *testing.T) {
	var dec ChunkedDecoder
	if err := dec.Configure(ChunkedConfig{MaxLine: 64, MaxTrailers: 64, MaxExcess: 128}); err != nil {
		t.Fatal(err)
	}
	// Bare 1-byte chunks stay under credit indefinitely.
	bare := bytes.Repeat([]byte("1\r\nX\r\n"), 500)
	bare = append(bare, "0\r\n\r\n"...)
	out := make([]byte, 500)
	w, _, err := dec.Decode(out, bare)
	if err != io.EOF || w != 500 {
		t.Fatalf("bare 1-byte chunks: w=%d err=%v, want 500 io.EOF", w, err)
	}

	// 1-byte chunks carrying a 10-byte extension must hit ErrChunkOverhead.
	dec.Reset()
	ext := bytes.Repeat([]byte("1;aaaaaaaa\r\nX\r\n"), 64)
	ext = append(ext, "0\r\n\r\n"...)
	_, _, err = dec.Decode(out, ext)
	if !errors.Is(err, ErrChunkOverhead) {
		t.Fatalf("small-extension flood: err = %v, want %v", err, ErrChunkOverhead)
	}
}

type stepsChunkReader struct {
	steps []struct {
		data string
		err  error
	}
	idx int
}

func (s *stepsChunkReader) Read(p []byte) (int, error) {
	if s.idx >= len(s.steps) {
		return 0, io.EOF
	}
	st := s.steps[s.idx]
	s.idx++
	return copy(p, st.data), st.err
}

type zeroOnceWriter struct {
	zeros int
	buf   bytes.Buffer
}

func (w *zeroOnceWriter) Write(p []byte) (int, error) {
	if w.zeros > 0 {
		w.zeros--
		return 0, nil
	}
	return w.buf.Write(p)
}

type countBackoff struct{ calls int }

func (b *countBackoff) fn(uint) time.Duration {
	b.calls++
	return 0
}

func TestChunkedEdgeBranches(t *testing.T) {
	var unconfDec ChunkedDecoder
	if _, _, err := unconfDec.Decode(make([]byte, 4), []byte("0\r\n\r\n")); !errors.Is(err, lneto.ErrInvalidConfig) {
		t.Fatalf("unconfigured Decode: %v", err)
	}
	if unconfDec.Remaining() != 0 || unconfDec.Err() != nil {
		t.Fatalf("unconfigured Remaining=%d Err=%v", unconfDec.Remaining(), unconfDec.Err())
	}

	// Extension BWS, quoted escapes, and trailer error branches.
	var dec ChunkedDecoder
	validExt := []string{
		"1;a =b\r\nx\r\n0\r\n\r\n",
		"1;a ;b=c\r\nx\r\n0\r\n\r\n",
		"1;a=b ;c=\"q\"\r\nx\r\n0\r\n\r\n",
		"1;a=\"q\" ;b=1\r\nx\r\n0\r\n\r\n",
	}
	out := make([]byte, 8)
	for _, s := range validExt {
		if err := dec.Configure(DefaultChunkedConfig()); err != nil {
			t.Fatal(err)
		}
		if w, _, err := dec.Decode(out, []byte(s)); w != 1 || err != io.EOF || dec.Err() != io.EOF {
			t.Fatalf("%q: w=%d err=%v dec.Err=%v", s, w, err, dec.Err())
		}
	}
	badExt := []string{
		"1;a \r\nx\r\n0\r\n\r\n",
		"1;a=b \r\nx\r\n0\r\n\r\n",
		"1;a= \r\nx\r\n0\r\n\r\n",
		"1;a=\"q\"!\r\nx\r\n0\r\n\r\n",
		"1;a=\"\\\x01\"\r\nx\r\n0\r\n\r\n",
		"1;a=b@\r\nx\r\n0\r\n\r\n",
		"0\r\nX-Bad\x01: 1\r\n\r\n",
		"0\r\n@bad\r\n\r\n",
	}
	for _, s := range badExt {
		if err := dec.Configure(DefaultChunkedConfig()); err != nil {
			t.Fatal(err)
		}
		if _, _, err := dec.Decode(out, []byte(s)); !errors.Is(err, ErrBadChunk) {
			t.Fatalf("%q: err = %v, want %v", s, err, ErrBadChunk)
		}
	}

	// ChunkedReader edge cases for invalid config, unconfigured, zero-len, Done, backoff, and errors.
	var cr ChunkedReader
	if err := cr.Configure(ChunkedConfig{}, nil); !errors.Is(err, lneto.ErrInvalidConfig) {
		t.Fatalf("invalid Configure: %v", err)
	}
	if _, err := cr.Read(out); !errors.Is(err, lneto.ErrInvalidConfig) {
		t.Fatalf("unconfigured Read: %v", err)
	}
	var bo countBackoff
	if err := cr.Configure(DefaultChunkedConfig(), bo.fn); err != nil {
		t.Fatal(err)
	}
	cr.Reset(nil, []byte("2\r\nhi\r\n0\r\n\r\n"))
	if !cr.HasSurplus() {
		t.Fatal("expected HasSurplus() = true")
	}
	if n, err := cr.Read(nil); n != 0 || err != nil {
		t.Fatalf("zero-len Read: %d, %v", n, err)
	}
	got, err := io.ReadAll(&cr)
	if err != nil || string(got) != "hi" || cr.HasSurplus() || cr.PeerEOF() {
		t.Fatalf("surplus read: %q err=%v surplus=%v peerEOF=%v", got, err, cr.HasSurplus(), cr.PeerEOF())
	}
	if n, err := cr.Read(out); n != 0 || err != io.EOF {
		t.Fatalf("read after Done: %d, %v", n, err)
	}

	// Backoff retries in header and data reads, plus PeerEOF tracking.
	r := &stepsChunkReader{steps: []struct {
		data string
		err  error
	}{
		{"", nil},
		{"3\r\n", nil},
		{"", nil},
		{"abc", nil},
		{"\r\n0\r\n\r\n", io.EOF},
	}}
	cr.Reset(r, nil)
	got, err = io.ReadAll(&cr)
	if err != nil || string(got) != "abc" || bo.calls != 2 || !cr.PeerEOF() {
		t.Fatalf("backoff chunked: %q err=%v calls=%d peerEOF=%v", got, err, bo.calls, cr.PeerEOF())
	}

	// Non-EOF read error during chunkData and header read.
	errNet := errors.New("net reset")
	cr.Reset(&stepsChunkReader{steps: []struct {
		data string
		err  error
	}{{"ab", errNet}}}, []byte("4\r\n"))
	if n, err := cr.Read(out); string(out[:n]) != "ab" || !errors.Is(err, errNet) {
		t.Fatalf("data err: %q %v", out[:n], err)
	}
	if _, err := cr.Read(out); !errors.Is(err, errNet) {
		t.Fatalf("sticky err: %v", err)
	}
	cr.Reset(&stepsChunkReader{steps: []struct {
		data string
		err  error
	}{{"", errNet}}}, nil)
	if _, err := cr.Read(out); !errors.Is(err, errNet) {
		t.Fatalf("header err: %v", err)
	}

	// ChunkedWriter edge cases for uninitialized, empty write, idempotent Close, backoff, and no-progress.
	var cw ChunkedWriter
	if err := cw.Close(); !errors.Is(err, lneto.ErrBadState) {
		t.Fatalf("uninitialized Close: %v", err)
	}
	if _, err := cw.Write([]byte("x")); !errors.Is(err, lneto.ErrBadState) {
		t.Fatalf("uninitialized Write: %v", err)
	}
	var wbo countBackoff
	zw := &zeroOnceWriter{zeros: 1}
	cw.Reset(zw, wbo.fn)
	if n, err := cw.Write(nil); n != 0 || err != nil {
		t.Fatalf("empty Write: %d, %v", n, err)
	}
	if n, err := cw.Write([]byte("ok")); n != 2 || err != nil || wbo.calls != 1 {
		t.Fatalf("backoff Write: %d %v calls=%d", n, err, wbo.calls)
	}
	if err := cw.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if err := cw.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
	if _, err := cw.Write([]byte("x")); !errors.Is(err, lneto.ErrBadState) {
		t.Fatalf("Write after Close: %v", err)
	}
	cw.Reset(&zeroOnceWriter{zeros: 1}, nil)
	if _, err := cw.Write([]byte("x")); err != io.ErrNoProgress {
		t.Fatalf("Write no progress: %v", err)
	}
}

func BenchmarkChunkedDecode(b *testing.B) {
	chunk := "400\r\n" + strings.Repeat("a", 1024) + "\r\n"
	wire := []byte(strings.Repeat(chunk, 4) + "0\r\nX-Checksum: " + strings.Repeat("f", 64) + "\r\n\r\n")
	dst := make([]byte, 4096)
	var dec ChunkedDecoder
	if err := dec.Configure(DefaultChunkedConfig()); err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.SetBytes(4096)
	for b.Loop() {
		dec.Reset()
		w, _, err := dec.Decode(dst, wire)
		if err != io.EOF || w != 4096 {
			b.Fatalf("w=%d err=%v", w, err)
		}
	}
}

func BenchmarkChunkedDecodeTrailers(b *testing.B) {
	wire := []byte("4;ext=\"" + strings.Repeat("a", 64) + "\"\r\nbody\r\n0\r\n" +
		"X-Trailer-One: " + strings.Repeat("v", 64) + "\r\n" +
		"X-Trailer-Two: " + strings.Repeat("w", 64) + "\r\n\r\n")
	dst := make([]byte, 16)
	var dec ChunkedDecoder
	if err := dec.Configure(DefaultChunkedConfig()); err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.SetBytes(int64(len(wire)))
	for b.Loop() {
		dec.Reset()
		w, _, err := dec.Decode(dst, wire)
		if err != io.EOF || w != 4 {
			b.Fatalf("w=%d err=%v", w, err)
		}
	}
}

func BenchmarkChunkedWriter(b *testing.B) {
	payload := bytes.Repeat([]byte("a"), 1024)
	var cw ChunkedWriter
	b.ReportAllocs()
	b.SetBytes(int64(len(payload)))
	for b.Loop() {
		cw.Reset(io.Discard, nil)
		if _, err := cw.Write(payload); err != nil {
			b.Fatal(err)
		}
		if err := cw.Close(); err != nil {
			b.Fatal(err)
		}
	}
}
