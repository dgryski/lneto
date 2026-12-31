package httpclient

import (
	"bytes"
	"io"
	"math"

	"github.com/soypat/lneto"
	"github.com/soypat/lneto/http/httpraw"
	"github.com/soypat/lneto/internal"
)

type bodyMode uint8

const (
	// bodyModeInvalid is the zero value, with no response bound to the reader.
	bodyModeInvalid bodyMode = iota
	bodyModeNone
	bodyModeContentLength
	bodyModeChunked
	bodyModeClose
	bodyModeUpgrade
)

// BodyReader streams a framed HTTP/1.1 response body without allocating.
// Reusable reports whether the connection may carry another request after io.EOF.
type BodyReader struct {
	mode      bodyMode
	r         io.Reader
	surplus   []byte
	rem       uint64
	chunked   httpraw.ChunkedReader
	backoff   lneto.BackoffStrategy
	keepAlive bool
	done      bool
	trailing  bool
	err       error
}

// Configure sets chunked framing limits and optional backoff for (0, nil) reads.
func (b *BodyReader) Configure(cfg httpraw.ChunkedConfig, backoff lneto.BackoffStrategy) error {
	if err := b.chunked.Configure(cfg, backoff); err != nil {
		return err
	}
	b.backoff = backoff
	b.resetInvalid()
	return nil
}

// resetInvalid unbinds the reader until the next response.
func (b *BodyReader) resetInvalid() {
	b.mode = bodyModeInvalid
	b.r = nil
	b.surplus = nil
	b.rem = 0
	b.keepAlive = false
	b.done = false
	b.trailing = false
	b.err = nil
}

func (b *BodyReader) init(mode bodyMode, r io.Reader, surplus []byte, contentLen uint64, keepAlive bool) {
	b.mode = mode
	b.r = r
	b.surplus = surplus
	b.rem = contentLen
	b.keepAlive = keepAlive
	b.done = false
	b.trailing = false
	b.err = nil
	switch mode {
	case bodyModeNone:
		b.done = true
		if len(surplus) > 0 {
			b.trailing = true
		}
		b.surplus = nil
	case bodyModeContentLength:
		if contentLen == 0 {
			b.done = true
			if len(surplus) > 0 {
				b.trailing = true
			}
			b.surplus = nil
		}
	case bodyModeChunked:
		b.chunked.Reset(r, surplus)
		b.surplus = nil
	case bodyModeClose, bodyModeUpgrade:
		b.keepAlive = false
	}
}

// Reusable reports whether the connection may carry another request.
// False until the body ends cleanly with no trailing bytes or errors.
func (b *BodyReader) Reusable() bool {
	return b.keepAlive && b.done && !b.trailing && b.err == nil
}

func (b *BodyReader) hasSurplus() bool {
	switch b.mode {
	case bodyModeContentLength, bodyModeClose, bodyModeUpgrade:
		return len(b.surplus) > 0
	case bodyModeChunked:
		return b.chunked.HasSurplus()
	default:
		return false
	}
}

// Read reads decoded response body bytes into p.
func (b *BodyReader) Read(p []byte) (int, error) {
	if b.err != nil {
		return 0, b.err
	}
	if b.done {
		return 0, io.EOF
	}
	if len(p) == 0 {
		return 0, nil
	}
	switch b.mode {
	case bodyModeNone:
		b.done = true
		return 0, io.EOF
	case bodyModeContentLength:
		return b.readContentLength(p)
	case bodyModeChunked:
		return b.readChunked(p)
	case bodyModeClose, bodyModeUpgrade:
		return b.readToClose(p)
	default:
		b.err = lneto.ErrBadState
		b.keepAlive = false
		return 0, b.err
	}
}

func (b *BodyReader) readContentLength(p []byte) (int, error) {
	if b.rem == 0 {
		b.done = true
		if len(b.surplus) > 0 {
			b.trailing = true
		}
		return 0, io.EOF
	}
	if len(b.surplus) > 0 {
		take := len(b.surplus)
		if uint64(take) > b.rem {
			take = int(b.rem)
		}
		if take > len(p) {
			take = len(p)
		}
		n := copy(p, b.surplus[:take])
		b.surplus = b.surplus[n:]
		b.rem -= uint64(n)
		if b.rem == 0 {
			b.done = true
			if len(b.surplus) > 0 {
				b.trailing = true
			}
			b.surplus = nil
			return n, io.EOF
		}
		return n, nil
	}
	if b.r == nil {
		b.err = io.ErrUnexpectedEOF
		b.keepAlive = false
		return 0, io.ErrUnexpectedEOF
	}
	dst := p
	if uint64(len(dst)) > b.rem {
		dst = dst[:int(b.rem)]
	}
	var consecutiveBackoffs uint
	for {
		n, rerr := b.r.Read(dst)
		if n < 0 || n > len(dst) {
			b.err = lneto.ErrMismatchLen
			b.keepAlive = false
			return 0, lneto.ErrMismatchLen
		}
		if n > 0 {
			b.rem -= uint64(n)
			if b.rem == 0 {
				b.done = true
				if rerr == io.EOF {
					b.keepAlive = false
					return n, io.EOF
				}
				if rerr != nil {
					b.err = rerr
					b.keepAlive = false
					return n, rerr
				}
				return n, io.EOF
			}
			if rerr == io.EOF {
				b.err = io.ErrUnexpectedEOF
				b.keepAlive = false
				return n, io.ErrUnexpectedEOF
			}
			if rerr != nil {
				b.err = rerr
				b.keepAlive = false
				return n, rerr
			}
			return n, nil
		}
		if rerr == io.EOF {
			b.err = io.ErrUnexpectedEOF
			b.keepAlive = false
			return 0, io.ErrUnexpectedEOF
		}
		if rerr != nil {
			b.err = rerr
			b.keepAlive = false
			return 0, rerr
		}
		if b.backoff == nil {
			return 0, io.ErrNoProgress
		}
		b.backoff.Do(consecutiveBackoffs)
		consecutiveBackoffs++
	}
}

func (b *BodyReader) readChunked(p []byte) (int, error) {
	n, err := b.chunked.Read(p)
	if err == io.ErrNoProgress {
		return n, err
	}
	if err == io.EOF {
		b.done = true
		if b.chunked.HasTrailing() {
			b.trailing = true
		}
		if b.chunked.PeerEOF() {
			b.keepAlive = false
		}
		return n, io.EOF
	}
	if err != nil {
		b.err = err
		b.keepAlive = false
		return n, err
	}
	return n, nil
}

func (b *BodyReader) readToClose(p []byte) (int, error) {
	if len(b.surplus) > 0 {
		n := copy(p, b.surplus)
		b.surplus = b.surplus[n:]
		return n, nil
	}
	if b.r == nil {
		b.done = true
		return 0, io.EOF
	}
	var consecutiveBackoffs uint
	for {
		n, rerr := b.r.Read(p)
		if n < 0 || n > len(p) {
			b.err = lneto.ErrMismatchLen
			return 0, lneto.ErrMismatchLen
		}
		if n > 0 {
			if rerr == io.EOF {
				b.done = true
				return n, io.EOF
			}
			if rerr != nil {
				b.err = rerr
				return n, rerr
			}
			return n, nil
		}
		if rerr == io.EOF {
			b.done = true
			return 0, io.EOF
		}
		if rerr != nil {
			b.err = rerr
			return 0, rerr
		}
		if b.backoff == nil {
			return 0, io.ErrNoProgress
		}
		b.backoff.Do(consecutiveBackoffs)
		consecutiveBackoffs++
	}
}

// hasProhibited1xxFraming reports whether a 1xx header carries Transfer-Encoding
// or Content-Length (RFC 9112 6.1, 6.2).
func hasProhibited1xxFraming(hdr *httpraw.HeaderV1) bool {
	for i := range hdr.Len() {
		key, _ := hdr.Pair(i)
		if internal.BytesEqualFoldASCII(key, []byte("Transfer-Encoding")) ||
			internal.BytesEqualFoldASCII(key, []byte("Content-Length")) {
			return true
		}
	}
	return false
}

// determineFraming selects response body framing per RFC 9112 6.3 in one pass.
func determineFraming(hdr *httpraw.HeaderV1, reqMethod string, statusCode int, reqClose bool) (mode bodyMode, contentLen uint64, keepAlive bool, err error) {
	noHTTP11 := hdr.Flags().HasAny(httpraw.FlagNoHTTP11)
	if statusCode == 101 && noHTTP11 {
		return bodyModeNone, 0, false, ErrBadStatusLine
	}

	var sawClose, sawKeepAlive, hasUpgrade bool
	var hasTE, hasCL bool
	var teCount int
	var teBad bool
	var clVal uint64
	var clSet, clBad bool

	// A ForEach closure writing these locals would heap-allocate them on TinyGo.
	for i := range hdr.Len() {
		key, val := hdr.Pair(i)
		switch len(key) {
		case 7: // Upgrade
			if internal.BytesEqualFoldASCII(key, []byte("Upgrade")) && len(val) > 0 {
				hasUpgrade = true
			}
		case 10: // Connection
			if internal.BytesEqualFoldASCII(key, []byte("Connection")) {
				scanConnectionTokens(val, &sawClose, &sawKeepAlive)
			}
		case 14: // Content-Length
			if internal.BytesEqualFoldASCII(key, []byte("Content-Length")) {
				hasCL = true
				if !clBad && !parseContentLengthList(val, &clVal, &clSet) {
					clBad = true
				}
			}
		case 17: // Transfer-Encoding
			if internal.BytesEqualFoldASCII(key, []byte("Transfer-Encoding")) {
				hasTE = true
				if !teBad && !parseTransferEncoding(val, &teCount) {
					teBad = true
				}
			}
		}
	}

	if statusCode == 101 {
		if hasTE || hasCL || !hasUpgrade {
			return bodyModeNone, 0, false, ErrBadFraming // RFC 9112 6.1, 6.2 and RFC 9110 15.2.2.
		}
		return bodyModeUpgrade, 0, false, nil
	}

	// Reject malformed or conflicting framing headers even on HEAD/204/304.
	if hasTE && (noHTTP11 || hasCL || teBad || teCount != 1) {
		return bodyModeNone, 0, false, ErrBadFraming
	}
	if hasCL && (clBad || !clSet) {
		return bodyModeNone, 0, false, ErrBadFraming
	}

	connClose := reqClose || sawClose || (noHTTP11 && !sawKeepAlive)

	// HEAD, 1xx, 204, and 304 never carry a body (RFC 9112 6.3).
	if reqMethod == "HEAD" || (statusCode >= 100 && statusCode <= 199) || statusCode == 204 || statusCode == 304 {
		return bodyModeNone, 0, !connClose, nil
	}
	if hasTE {
		return bodyModeChunked, 0, !connClose, nil
	}
	if hasCL {
		return bodyModeContentLength, clVal, !connClose, nil
	}
	// Close-delimited body runs to EOF and cannot be reused (RFC 9112 6.3).
	return bodyModeClose, 0, false, nil
}

func scanConnectionTokens(val []byte, sawClose, sawKeepAlive *bool) {
	for len(val) > 0 {
		item := val
		if comma := bytes.IndexByte(val, ','); comma >= 0 {
			item, val = val[:comma], val[comma+1:]
		} else {
			val = nil
		}
		item = trimOWS(item)
		if internal.BytesEqualFoldASCII(item, []byte("close")) {
			*sawClose = true
		} else if internal.BytesEqualFoldASCII(item, []byte("keep-alive")) {
			*sawKeepAlive = true
		}
	}
}

// parseTransferEncoding accepts only a single "chunked" token (case-insensitive)
// across all Transfer-Encoding lines (RFC 9112 6.3).
func parseTransferEncoding(val []byte, count *int) bool {
	if len(val) == 0 {
		return false
	}
	rest := val
	for {
		item := rest
		more := false
		if comma := bytes.IndexByte(rest, ','); comma >= 0 {
			item, rest = rest[:comma], rest[comma+1:]
			more = true
		}
		item = trimOWS(item)
		if len(item) == 0 || !internal.BytesEqualFoldASCII(item, []byte("chunked")) {
			return false
		}
		*count++
		if *count > 1 {
			return false
		}
		if !more {
			return true
		}
	}
}

// parseContentLengthList parses comma-separated unsigned decimal integers
// bounded to int64 range, requiring all values to be identical (RFC 9110 8.6).
func parseContentLengthList(val []byte, out *uint64, set *bool) bool {
	if len(val) == 0 {
		return false
	}
	rest := val
	for {
		item := rest
		more := false
		if comma := bytes.IndexByte(rest, ','); comma >= 0 {
			item, rest = rest[:comma], rest[comma+1:]
			more = true
		}
		item = trimOWS(item)
		n, ok := parseUint63(item)
		if !ok {
			return false
		}
		if !*set {
			*out = n
			*set = true
		} else if *out != n {
			return false
		}
		if !more {
			return true
		}
	}
}

func parseUint63(b []byte) (uint64, bool) {
	if len(b) == 0 {
		return 0, false
	}
	var n uint64
	for _, c := range b {
		if c < '0' || c > '9' {
			return 0, false
		}
		d := uint64(c - '0')
		if n > (math.MaxInt64-d)/10 {
			return 0, false
		}
		n = n*10 + d
	}
	return n, true
}

func trimOWS(b []byte) []byte {
	for len(b) > 0 && (b[0] == ' ' || b[0] == '\t') {
		b = b[1:]
	}
	for len(b) > 0 && (b[len(b)-1] == ' ' || b[len(b)-1] == '\t') {
		b = b[:len(b)-1]
	}
	return b
}
