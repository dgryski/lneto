//go:build !tinygo

// Differential chunked decoding against net/http/httputil (excluded under tinygo).
package httpraw

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"net/http/httputil"
	"strconv"
	"testing"
)

const (
	// FuzzChunkedDecodeDiff ctrl bit fields.
	chkDiffSegShift, chkDiffSegMask = 0, 0x7
	chkDiffDstShift, chkDiffDstMask = 3, 0x7
	// Next knob starts at bit 6.
)

// FuzzChunkedDecodeDiff compares ChunkedReader against httputil.NewChunkedReader
// in both directions, allowing only documented RFC 9112 7.1 vs net/http differences.
func FuzzChunkedDecodeDiff(f *testing.F) {
	for _, s := range []string{
		"0\r\n\r\n",
		"5\r\nhello\r\n0\r\n\r\n",
		"1\r\na\r\n2\r\nbc\r\n0\r\n\r\n",
		"4;a=b\r\nbody\r\n0\r\n\r\n",
		"4\r\nbody\r\n0\r\nX-Trailer: ok\r\n\r\n",
		"4\nbody\r\n0\r\n\r\n",
		"0\r\n",
	} {
		f.Add(uint64(0), []byte(s))
	}
	segSizes := [8]int{0, 1, 2, 3, 5, 11, 31, 64}
	dstSizes := [8]int{64, 1, 2, 3, 7, 16, 128, 512}
	f.Fuzz(func(t *testing.T, ctrl uint64, data []byte) {
		if len(data) > 8<<10 {
			return
		}
		seg := segSizes[(ctrl>>chkDiffSegShift)&chkDiffSegMask]
		dstLen := dstSizes[(ctrl>>chkDiffDstShift)&chkDiffDstMask]

		var cr ChunkedReader
		if err := cr.Configure(DefaultChunkedConfig(), nil); err != nil {
			t.Fatal(err)
		}
		cr.Reset(&splitReader{data: data, step: seg}, nil)
		var gotLneto bytes.Buffer
		buf := make([]byte, dstLen)
		var errLneto error
		for {
			n, err := cr.Read(buf)
			gotLneto.Write(buf[:n])
			if err == io.EOF {
				break
			}
			if err != nil {
				errLneto = err
				break
			}
		}

		br := bufio.NewReader(bytes.NewReader(data))
		gotStd, errStd := io.ReadAll(httputil.NewChunkedReader(br))
		// httputil.NewChunkedReader stops after "0\r\n" without reading trailers or final CRLF.
		if errStd == nil {
			peek, perr := br.Peek(2)
			if perr != nil {
				errStd = io.ErrUnexpectedEOF
			} else if string(peek) == "\r\n" {
				_, _ = br.Discard(2)
			} else {
				if errLneto == nil && !bytes.Equal(gotLneto.Bytes(), gotStd) {
					t.Fatalf("payload mismatch with trailers: lneto=%q std=%q", gotLneto.Bytes(), gotStd)
				}
				return
			}
		}

		if errLneto == nil && errStd == nil {
			if !bytes.Equal(gotLneto.Bytes(), gotStd) {
				t.Fatalf("payload mismatch: lneto=%q std=%q on %q", gotLneto.Bytes(), gotStd, data)
			}
		} else if errLneto == nil && errStd != nil {
			// RFC 9112 7.1.1 allows BWS before ';', rejected by net/http trim-before-cut.
			if hasChunkBWSBeforeSemi(data) {
				return
			}
			t.Fatalf("lneto accepted %q (got %q) while std rejected: %v", data, gotLneto.Bytes(), errStd)
		} else if errLneto != nil && errStd == nil {
			// Allowed stricter rejections for limits, trailing OWS (RFC 9112 7.1),
			// or malformed chunk extensions ignored by net/http.
			if errors.Is(errLneto, ErrChunkLineTooLong) ||
				errors.Is(errLneto, ErrTrailerTooLarge) ||
				errors.Is(errLneto, ErrChunkOverhead) ||
				(errors.Is(errLneto, ErrBadChunk) && hasStdPermissiveChunkLine(data)) {
				return
			}
			t.Fatalf("lneto rejected %q (%v) while std accepted (got %q)", data, errLneto, gotStd)
		}
	})
}

// hasChunkBWSBeforeSemi and hasStdPermissiveChunkLine look at chunk-size lines
// only, so bytes inside chunk data never excuse a disagreement.
func hasChunkBWSBeforeSemi(data []byte) (found bool) {
	walkChunkLines(data, func(line []byte) {
		found = found || bytes.Contains(line, []byte(" ;")) || bytes.Contains(line, []byte("\t;"))
	})
	return found
}

func hasStdPermissiveChunkLine(data []byte) (found bool) {
	// net/http accepts trailing SP/HTAB before CRLF ("1 \r\n") and arbitrary bytes after ';'.
	walkChunkLines(data, func(line []byte) {
		found = found || bytes.IndexByte(line, ';') >= 0 ||
			bytes.HasSuffix(line, []byte(" ")) || bytes.HasSuffix(line, []byte("\t"))
	})
	return found
}

// walkChunkLines calls line with each chunk-size line of a chunked body, CRLF excluded.
func walkChunkLines(body []byte, line func([]byte)) {
	for {
		nl := bytes.IndexByte(body, '\n')
		if nl < 0 {
			line(body)
			return
		}
		l := bytes.TrimSuffix(body[:nl], []byte("\r"))
		line(l)
		body = body[nl+1:]
		// Read the size as net/http does, with the extension cut off and BWS trimmed.
		digits, _, _ := bytes.Cut(l, []byte(";"))
		size, err := strconv.ParseUint(string(bytes.TrimRight(digits, " \t")), 16, 64)
		if err != nil || size == 0 || size > uint64(len(body)) || uint64(len(body))-size < 2 {
			return
		}
		body = body[size+2:] // Chunk data and its CRLF.
	}
}
