package httpraw

import (
	"errors"
	"io"
	"strconv"

	"github.com/soypat/lneto"
)

var (
	// ErrBadChunk signals malformed HTTP/1.1 chunked framing (RFC 9112 7.1).
	ErrBadChunk = errors.New("httpraw: malformed chunked encoding")
	// ErrChunkLineTooLong signals a chunk-size or trailer line exceeding MaxLine.
	ErrChunkLineTooLong = errors.New("httpraw: chunked line too long")
	// ErrTrailerTooLarge signals total chunked trailer bytes exceeding MaxTrailers.
	ErrTrailerTooLarge = errors.New("httpraw: chunked trailers too large")
	// ErrChunkOverhead signals excessive non-data chunk framing overhead.
	ErrChunkOverhead = errors.New("httpraw: excessive chunked overhead")
)

const defaultMaxChunkExcess = 16 * 1024

// ChunkedConfig configures a [ChunkedDecoder] or [ChunkedReader].
// Limits must be positive so zero never means unlimited.
type ChunkedConfig struct {
	// Required [>0] max bytes in a chunk-size or trailer line, excluding CRLF.
	MaxLine int
	// Required [>0] max total trailer bytes across all trailer lines.
	MaxTrailers int
	// Optional [>=0] max cumulative non-data overhead, 0 defaults to 16 KiB.
	MaxExcess int64
}

// Validate reports [lneto.ErrInvalidConfig] when any limit is invalid.
func (cfg ChunkedConfig) Validate() error {
	if cfg.MaxLine <= 0 || cfg.MaxTrailers <= 0 || cfg.MaxExcess < 0 {
		return lneto.ErrInvalidConfig
	}
	return nil
}

// DefaultChunkedConfig returns conservative limits for general HTTP/1.1 traffic.
func DefaultChunkedConfig() ChunkedConfig {
	return ChunkedConfig{
		MaxLine:     4096,
		MaxTrailers: 4096,
		MaxExcess:   defaultMaxChunkExcess,
	}
}

type chunkState uint8

const (
	chunkSize chunkState = iota
	chunkExtBWSBeforeSemi
	chunkExtBeforeName
	chunkExtName
	chunkExtAfterNameBWS
	chunkExtBeforeVal
	chunkExtValToken
	chunkExtValQuote
	chunkExtValQuoteEsc
	chunkExtAfterQuote
	chunkExtAfterValBWS
	chunkSizeLF
	chunkData
	chunkDataCR
	chunkDataLF
	chunkTrailerStart
	chunkTrailerEndLF
	chunkTrailerName
	chunkTrailerValue
	chunkTrailerLF
	chunkDone
)

// ChunkedDecoder decodes an HTTP/1.1 chunked body (RFC 9112 7.1) as a
// byte-driven state machine without heap allocation.
type ChunkedDecoder struct {
	maxLine     int
	maxTrailers int
	maxExcess   int64

	rem        uint64
	excess     int64
	lineLen    int
	trailerLen int
	digits     uint8
	state      chunkState
	err        error
}

// Configure sets decoder limits and resets state. Must be called before Decode.
func (d *ChunkedDecoder) Configure(cfg ChunkedConfig) error {
	if err := cfg.Validate(); err != nil {
		return err
	}
	maxExcess := cfg.MaxExcess
	if maxExcess == 0 {
		maxExcess = defaultMaxChunkExcess
	}
	*d = ChunkedDecoder{
		maxLine:     cfg.MaxLine,
		maxTrailers: cfg.MaxTrailers,
		maxExcess:   maxExcess,
	}
	return nil
}

// Reset discards decoding progress while keeping configured limits.
func (d *ChunkedDecoder) Reset() {
	d.rem = 0
	d.excess = 0
	d.lineLen = 0
	d.trailerLen = 0
	d.digits = 0
	d.state = chunkSize
	d.err = nil
}

// Done reports whether the final chunk and closing CRLF have been consumed.
func (d *ChunkedDecoder) Done() bool { return d.state == chunkDone }

// Err returns the terminal error, or [io.EOF] once complete.
func (d *ChunkedDecoder) Err() error { return d.err }

// InData reports whether the decoder is currently reading raw chunk payload bytes.
func (d *ChunkedDecoder) InData() bool { return d.state == chunkData }

// Remaining returns the unread bytes left in the current chunk when InData is true.
func (d *ChunkedDecoder) Remaining() uint64 {
	if d.state != chunkData {
		return 0
	}
	return d.rem
}

// advanceData records n payload bytes read directly into caller memory.
func (d *ChunkedDecoder) advanceData(n uint64) {
	d.rem -= n
	if d.rem == 0 {
		d.state = chunkDataCR
	}
}

// Decode decodes chunked wire bytes from src into dst and returns payload written,
// wire consumed, and any terminal error (io.EOF on completion).
func (d *ChunkedDecoder) Decode(dst, src []byte) (written, consumed int, err error) {
	if d.maxLine <= 0 || d.maxTrailers <= 0 {
		return 0, 0, lneto.ErrInvalidConfig
	}
	if d.err != nil {
		return 0, 0, d.err
	}
	for consumed < len(src) {
		switch d.state {
		case chunkData:
			if written == len(dst) {
				return written, consumed, nil
			}
			avail := min(min(uint64(len(dst)-written), uint64(len(src)-consumed)), d.rem)
			n := copy(dst[written:written+int(avail)], src[consumed:consumed+int(avail)])
			written += n
			consumed += n
			d.advanceData(uint64(n))
			continue
		case chunkTrailerValue:
			n := valueCtl.IndexAny(b2s(src[consumed:]))
			if n < 0 {
				n = len(src) - consumed
			}
			if n > 0 {
				c, ferr := d.consumeTrailerRun(n)
				consumed += c
				if ferr != nil {
					d.err = ferr
					return written, consumed, ferr
				}
				continue
			}
		case chunkTrailerName:
			n := notToken.IndexAny(b2s(src[consumed:]))
			if n < 0 {
				n = len(src) - consumed
			}
			if n > 0 {
				c, ferr := d.consumeTrailerRun(n)
				consumed += c
				if ferr != nil {
					d.err = ferr
					return written, consumed, ferr
				}
				continue
			}
		case chunkExtName, chunkExtValToken:
			n := notToken.IndexAny(b2s(src[consumed:]))
			if n < 0 {
				n = len(src) - consumed
			}
			if n > 0 {
				c, ferr := d.consumeLineRun(n)
				consumed += c
				if ferr != nil {
					d.err = ferr
					return written, consumed, ferr
				}
				continue
			}
		case chunkExtValQuote:
			rem := src[consumed:]
			n := 0
			for n < len(rem) && isQDText(rem[n]) {
				n++
			}
			if n > 0 {
				c, ferr := d.consumeLineRun(n)
				consumed += c
				if ferr != nil {
					d.err = ferr
					return written, consumed, ferr
				}
				continue
			}
		}
		b := src[consumed]
		consumed++
		if err = d.step(b); err != nil {
			d.err = err
			return written, consumed, err
		}
	}
	return written, consumed, nil
}

func (d *ChunkedDecoder) consumeLineRun(n int) (int, error) {
	room := d.maxLine - d.lineLen
	if n > room {
		d.lineLen = d.maxLine + 1
		return room + 1, ErrChunkLineTooLong
	}
	d.lineLen += n
	return n, nil
}

func (d *ChunkedDecoder) consumeTrailerRun(n int) (int, error) {
	lineRoom := d.maxLine - d.lineLen
	trailerRoom := d.maxTrailers - d.trailerLen
	if n > lineRoom || n > trailerRoom {
		if lineRoom <= trailerRoom {
			d.lineLen = d.maxLine + 1
			d.trailerLen += lineRoom
			return lineRoom + 1, ErrChunkLineTooLong
		}
		d.lineLen += trailerRoom + 1
		d.trailerLen = d.maxTrailers + 1
		return trailerRoom + 1, ErrTrailerTooLarge
	}
	d.lineLen += n
	d.trailerLen += n
	return n, nil
}

func (d *ChunkedDecoder) step(b byte) error {
	switch d.state {
	case chunkSize:
		if v, ok := unhexdigit(b); ok {
			if d.digits >= 16 {
				return ErrBadChunk // Exceeds uint64 hex width.
			}
			if err := d.incLine(); err != nil {
				return err
			}
			d.rem = (d.rem << 4) | uint64(v)
			d.digits++
			return nil
		}
		if d.digits == 0 {
			return ErrBadChunk
		}
		switch b {
		case '\r':
			d.state = chunkSizeLF
			return nil
		case ';':
			if err := d.incLine(); err != nil {
				return err
			}
			d.state = chunkExtBeforeName
			return nil
		case ' ', '\t':
			if err := d.incLine(); err != nil {
				return err
			}
			d.state = chunkExtBWSBeforeSemi
			return nil
		default:
			return ErrBadChunk
		}

	case chunkExtBWSBeforeSemi:
		if b == ' ' || b == '\t' {
			return d.incLine()
		} else if b == ';' {
			if err := d.incLine(); err != nil {
				return err
			}
			d.state = chunkExtBeforeName
			return nil
		}
		return ErrBadChunk

	case chunkExtBeforeName:
		if b == ' ' || b == '\t' {
			return d.incLine()
		} else if !notToken.Contains(b) {
			if err := d.incLine(); err != nil {
				return err
			}
			d.state = chunkExtName
			return nil
		}
		return ErrBadChunk

	case chunkExtName:
		if !notToken.Contains(b) {
			return d.incLine()
		}
		switch b {
		case '\r':
			d.state = chunkSizeLF
			return nil
		case ' ', '\t':
			if err := d.incLine(); err != nil {
				return err
			}
			d.state = chunkExtAfterNameBWS
			return nil
		case '=':
			if err := d.incLine(); err != nil {
				return err
			}
			d.state = chunkExtBeforeVal
			return nil
		case ';':
			if err := d.incLine(); err != nil {
				return err
			}
			d.state = chunkExtBeforeName
			return nil
		default:
			return ErrBadChunk
		}

	case chunkExtAfterNameBWS:
		switch b {
		case ' ', '\t':
			return d.incLine()
		case '=':
			if err := d.incLine(); err != nil {
				return err
			}
			d.state = chunkExtBeforeVal
			return nil
		case ';':
			if err := d.incLine(); err != nil {
				return err
			}
			d.state = chunkExtBeforeName
			return nil
		default:
			return ErrBadChunk
		}

	case chunkExtBeforeVal:
		if b == ' ' || b == '\t' {
			return d.incLine()
		} else if b == '"' {
			if err := d.incLine(); err != nil {
				return err
			}
			d.state = chunkExtValQuote
			return nil
		} else if !notToken.Contains(b) {
			if err := d.incLine(); err != nil {
				return err
			}
			d.state = chunkExtValToken
			return nil
		}
		return ErrBadChunk

	case chunkExtValToken:
		if !notToken.Contains(b) {
			return d.incLine()
		}
		switch b {
		case '\r':
			d.state = chunkSizeLF
			return nil
		case ' ', '\t':
			if err := d.incLine(); err != nil {
				return err
			}
			d.state = chunkExtAfterValBWS
			return nil
		case ';':
			if err := d.incLine(); err != nil {
				return err
			}
			d.state = chunkExtBeforeName
			return nil
		default:
			return ErrBadChunk
		}

	case chunkExtValQuote:
		if err := d.incLine(); err != nil {
			return err
		}
		if b == '"' {
			d.state = chunkExtAfterQuote
			return nil
		} else if b == '\\' {
			d.state = chunkExtValQuoteEsc
			return nil
		} else if isQDText(b) {
			return nil
		}
		return ErrBadChunk

	case chunkExtValQuoteEsc:
		if err := d.incLine(); err != nil {
			return err
		}
		if isQuotedPairChar(b) {
			d.state = chunkExtValQuote
			return nil
		}
		return ErrBadChunk

	case chunkExtAfterQuote:
		switch b {
		case '\r':
			d.state = chunkSizeLF
			return nil
		case ' ', '\t':
			if err := d.incLine(); err != nil {
				return err
			}
			d.state = chunkExtAfterValBWS
			return nil
		case ';':
			if err := d.incLine(); err != nil {
				return err
			}
			d.state = chunkExtBeforeName
			return nil
		default:
			return ErrBadChunk
		}

	case chunkExtAfterValBWS:
		if b == ' ' || b == '\t' {
			return d.incLine()
		} else if b == ';' {
			if err := d.incLine(); err != nil {
				return err
			}
			d.state = chunkExtBeforeName
			return nil
		}
		return ErrBadChunk

	case chunkSizeLF:
		if b != '\n' {
			return ErrBadChunk // Strict CRLF, RFC 9112 Errata 7633.
		}
		overhead := int64(d.lineLen) + 2
		credit := int64(6)
		if d.rem > 0 {
			overhead += 2 // Trailing CRLF after chunk data.
			credit += 2 * int64(min(d.rem, 1<<30))
		}
		d.excess = max(d.excess+overhead-credit, 0)
		if d.excess > d.maxExcess {
			return ErrChunkOverhead
		}
		d.lineLen = 0
		d.digits = 0
		if d.rem == 0 {
			d.state = chunkTrailerStart
		} else {
			d.state = chunkData
		}
		return nil

	case chunkDataCR:
		if b != '\r' {
			return ErrBadChunk
		}
		d.state = chunkDataLF
		return nil

	case chunkDataLF:
		if b != '\n' {
			return ErrBadChunk
		}
		d.state = chunkSize
		return nil

	case chunkTrailerStart:
		if b == '\r' {
			d.state = chunkTrailerEndLF
			return nil
		} else if !notToken.Contains(b) {
			if err := d.incTrailerLine(); err != nil {
				return err
			}
			d.state = chunkTrailerName
			return nil
		}
		return ErrBadChunk

	case chunkTrailerEndLF:
		if b != '\n' {
			return ErrBadChunk
		}
		d.state = chunkDone
		return io.EOF

	case chunkTrailerName:
		if !notToken.Contains(b) {
			return d.incTrailerLine()
		} else if b == ':' {
			if err := d.incTrailerLine(); err != nil {
				return err
			}
			d.state = chunkTrailerValue
			return nil
		}
		return ErrBadChunk

	case chunkTrailerValue:
		if b == '\r' {
			if err := d.incTrailerBytes(2); err != nil {
				return err
			}
			d.state = chunkTrailerLF
			return nil
		} else if !valueCtl.Contains(b) {
			return d.incTrailerLine()
		}
		return ErrBadChunk

	case chunkTrailerLF:
		if b != '\n' {
			return ErrBadChunk
		}
		d.lineLen = 0
		d.state = chunkTrailerStart
		return nil

	default:
		return ErrBadChunk
	}
}

func (d *ChunkedDecoder) incLine() error {
	d.lineLen++
	if d.lineLen > d.maxLine {
		return ErrChunkLineTooLong
	}
	return nil
}

func (d *ChunkedDecoder) incTrailerBytes(n int) error {
	d.trailerLen += n
	if d.trailerLen > d.maxTrailers {
		return ErrTrailerTooLarge
	}
	return nil
}

func (d *ChunkedDecoder) incTrailerLine() error {
	if err := d.incLine(); err != nil {
		return err
	}
	return d.incTrailerBytes(1)
}

// isQDText matches RFC 9110 5.6.4 qdtext.
func isQDText(b byte) bool {
	return b == '\t' || b == ' ' || b == 0x21 ||
		(b >= 0x23 && b <= 0x5b) ||
		(b >= 0x5d && b <= 0x7e) ||
		b >= 0x80
}

// isQuotedPairChar matches the escaped octet of RFC 9110 5.6.4 quoted-pair.
func isQuotedPairChar(b byte) bool {
	return b == '\t' || (b >= 0x20 && b <= 0x7e) || b >= 0x80
}

// ChunkedReader wraps [ChunkedDecoder] as an [io.Reader] over a stream plus
// optional initial surplus bytes already buffered after an HTTP header.
type ChunkedReader struct {
	dec         ChunkedDecoder
	r           io.Reader
	surplus     []byte
	scratch     [64]byte
	sOff        int
	sLen        int
	backoff     lneto.BackoffStrategy
	eof         bool
	hasTrailing bool
	pendingErr  error
	err         error
}

// Configure sets decoder limits and optional backoff for (0, nil) reads.
func (cr *ChunkedReader) Configure(cfg ChunkedConfig, backoff lneto.BackoffStrategy) error {
	if err := cr.dec.Configure(cfg); err != nil {
		return err
	}
	cr.backoff = backoff
	cr.Reset(nil, nil)
	return nil
}

// Reset binds the reader to r and optional surplus bytes without reallocating.
func (cr *ChunkedReader) Reset(r io.Reader, surplus []byte) {
	cr.dec.Reset()
	cr.r = r
	cr.surplus = surplus
	cr.sOff = 0
	cr.sLen = 0
	cr.eof = false
	cr.hasTrailing = false
	cr.pendingErr = nil
	cr.err = nil
}

// Done reports whether the chunked body finished cleanly at the final CRLF.
func (cr *ChunkedReader) Done() bool { return cr.dec.Done() }

// HasTrailing reports whether unconsumed bytes followed the final chunk CRLF
// in the surplus or scratch buffer.
func (cr *ChunkedReader) HasTrailing() bool { return cr.hasTrailing }

// PeerEOF reports whether the underlying reader returned EOF or an error.
func (cr *ChunkedReader) PeerEOF() bool { return cr.eof || cr.pendingErr != nil }

// HasSurplus reports whether unread initial surplus bytes remain buffered.
func (cr *ChunkedReader) HasSurplus() bool { return len(cr.surplus) > 0 }

// Read decodes chunked payload bytes into p.
func (cr *ChunkedReader) Read(p []byte) (int, error) {
	if cr.dec.maxLine <= 0 || cr.dec.maxTrailers <= 0 {
		return 0, lneto.ErrInvalidConfig
	}
	if cr.err != nil {
		return 0, cr.err
	}
	if cr.dec.Done() {
		return 0, io.EOF
	}
	if len(p) == 0 {
		return 0, nil
	}
	var written int
	var consecutiveBackoffs uint
	for written == 0 {
		if len(cr.surplus) > 0 {
			w, c, err := cr.dec.Decode(p, cr.surplus)
			cr.surplus = cr.surplus[c:]
			written += w
			if err != nil {
				if err == io.EOF && len(cr.surplus) > 0 {
					cr.hasTrailing = true
				}
				if err != io.EOF {
					cr.err = err
				}
				return written, err
			}
			if written > 0 {
				return written, nil
			}
			continue
		}
		if cr.sOff < cr.sLen {
			w, c, err := cr.dec.Decode(p, cr.scratch[cr.sOff:cr.sLen])
			cr.sOff += c
			written += w
			if err != nil {
				if err == io.EOF && cr.sOff < cr.sLen {
					cr.hasTrailing = true
				}
				if err != io.EOF {
					cr.err = err
				}
				return written, err
			}
			if cr.sOff == cr.sLen {
				cr.sOff, cr.sLen = 0, 0
			}
			if written > 0 {
				return written, nil
			}
			continue
		}
		if cr.pendingErr != nil {
			cr.err = cr.pendingErr
			return 0, cr.err
		}
		if cr.eof || cr.r == nil {
			cr.err = io.ErrUnexpectedEOF
			return 0, io.ErrUnexpectedEOF
		}
		// Stream payload directly into p when in chunkData to avoid copying and
		// never read past the current chunk boundary.
		if cr.dec.InData() {
			dst := p
			if rem := cr.dec.Remaining(); uint64(len(dst)) > rem {
				dst = dst[:int(rem)]
			}
			n, rerr := cr.r.Read(dst)
			if n < 0 || n > len(dst) {
				cr.err = lneto.ErrMismatchLen
				return 0, lneto.ErrMismatchLen
			}
			if n > 0 {
				cr.dec.advanceData(uint64(n))
				if rerr == io.EOF {
					cr.eof = true
					return n, nil
				}
				if rerr != nil {
					cr.err = rerr
				}
				return n, rerr
			}
			if rerr == io.EOF {
				cr.err = io.ErrUnexpectedEOF
				return 0, io.ErrUnexpectedEOF
			} else if rerr != nil {
				cr.err = rerr
				return 0, rerr
			}
			if cr.backoff == nil {
				return 0, io.ErrNoProgress
			}
			cr.backoff.Do(consecutiveBackoffs)
			consecutiveBackoffs++
			continue
		}
		n, rerr := cr.r.Read(cr.scratch[:])
		if n < 0 || n > len(cr.scratch) {
			cr.err = lneto.ErrMismatchLen
			return 0, lneto.ErrMismatchLen
		}
		if n > 0 {
			cr.sOff, cr.sLen = 0, n
			if rerr == io.EOF {
				cr.eof = true
			} else if rerr != nil {
				cr.pendingErr = rerr
			}
			consecutiveBackoffs = 0
			continue
		}
		if rerr == io.EOF {
			cr.err = io.ErrUnexpectedEOF
			return 0, io.ErrUnexpectedEOF
		} else if rerr != nil {
			cr.err = rerr
			return 0, rerr
		}
		if cr.backoff == nil {
			return 0, io.ErrNoProgress
		}
		cr.backoff.Do(consecutiveBackoffs)
		consecutiveBackoffs++
	}
	return written, nil
}

// AppendChunk appends one chunk-encoded payload to dst (RFC 9112 7.1).
// An empty payload is a no-op because zero length terminates the stream.
func AppendChunk(dst, payload []byte) []byte {
	if len(payload) == 0 {
		return dst
	}
	dst = strconv.AppendUint(dst, uint64(len(payload)), 16)
	dst = append(dst, '\r', '\n')
	dst = append(dst, payload...)
	return append(dst, '\r', '\n')
}

// AppendFinalChunk appends the terminating zero-length chunk and closing CRLF.
func AppendFinalChunk(dst []byte) []byte {
	return append(dst, '0', '\r', '\n', '\r', '\n')
}

// ChunkedWriter encodes each Write as one HTTP/1.1 chunk in three writes to w,
// without allocating. Close writes the terminating "0\r\n\r\n".
type ChunkedWriter struct {
	w       io.Writer
	hdr     [18]byte // up to 16 hex digits + CRLF
	backoff lneto.BackoffStrategy
	closed  bool
	err     error
}

// Reset binds the writer to w and clears prior state.
func (cw *ChunkedWriter) Reset(w io.Writer, backoff lneto.BackoffStrategy) {
	cw.w = w
	cw.backoff = backoff
	cw.closed = false
	cw.err = nil
}

// Write emits p as a single chunk. Empty writes are ignored.
func (cw *ChunkedWriter) Write(p []byte) (int, error) {
	if cw.err != nil {
		return 0, cw.err
	} else if cw.closed || cw.w == nil {
		return 0, lneto.ErrBadState
	} else if len(p) == 0 {
		return 0, nil
	}
	hdr := strconv.AppendUint(cw.hdr[:0], uint64(len(p)), 16)
	hdr = append(hdr, '\r', '\n')
	if _, err := cw.writeFull(hdr); err != nil {
		return 0, err
	}
	n, err := cw.writeFull(p)
	if err != nil {
		return n, err
	}
	if _, err := cw.writeFull(crlfBytes[:]); err != nil {
		return len(p), err
	}
	return len(p), nil
}

// Close writes the final zero-length chunk and closing CRLF.
func (cw *ChunkedWriter) Close() error {
	if cw.err != nil {
		return cw.err
	} else if cw.closed {
		return nil
	} else if cw.w == nil {
		return lneto.ErrBadState
	}
	cw.closed = true
	_, err := cw.writeFull(finalChunkBytes[:])
	return err
}

var (
	crlfBytes       = [2]byte{'\r', '\n'}
	finalChunkBytes = [5]byte{'0', '\r', '\n', '\r', '\n'}
)

func (cw *ChunkedWriter) writeFull(p []byte) (int, error) {
	var written int
	var consecutiveBackoffs uint
	for len(p) > 0 {
		n, err := cw.w.Write(p)
		if n < 0 || n > len(p) {
			cw.err = lneto.ErrMismatchLen
			return written, lneto.ErrMismatchLen
		}
		written += n
		p = p[n:]
		if err != nil {
			cw.err = err
			return written, err
		}
		if n == 0 {
			if cw.backoff == nil {
				cw.err = io.ErrNoProgress
				return written, io.ErrNoProgress
			}
			cw.backoff.Do(consecutiveBackoffs)
			consecutiveBackoffs++
		} else {
			consecutiveBackoffs = 0
		}
	}
	return written, nil
}
