package httpclient

import (
	"io"
	"log/slog"
	"strconv"
	"strings"

	"github.com/soypat/lneto"
	"github.com/soypat/lneto/http/httpraw"
	"github.com/soypat/lneto/internal"
)

// Request describes one outgoing HTTP/1.1 request.
// Extra header fields are staged beforehand with [Client.StageHeader].
type Request struct {
	Method        string
	Host          string
	Target        string    // origin-form (starts with "/") or "*" for OPTIONS
	Body          io.Reader // nil for no body; must return io.EOF after ContentLength bytes
	ContentLength int64     // -1 sends Body chunked; 0 with nil Body sends no body
	Close         bool      // sends Connection: close
	Upgrade       string    // optional; sends Connection: Upgrade and Upgrade: <value>
}

type requestWriter struct {
	buf      []byte
	probe    [1]byte
	staged   int
	stageErr error
	backoff  lneto.BackoffStrategy
	log      internal.Logger
}

// requestPlan carries a validated request from prepare to send.
type requestPlan struct {
	staged   int
	totalLen int
	clVal    int64
	sendCL   bool
	chunked  bool
}

func (rw *requestWriter) configure(buf []byte, backoff lneto.BackoffStrategy, log internal.Logger) {
	rw.buf = buf
	rw.backoff = backoff
	rw.log = log
	rw.resetRequest()
}

func (rw *requestWriter) resetRequest() {
	rw.staged = 0
	rw.stageErr = nil
}

func (rw *requestWriter) stageHeader(key, value string, reserved int) error {
	if len(rw.buf) == 0 {
		return lneto.ErrInvalidConfig
	}
	if rw.stageErr != nil {
		return rw.stageErr
	}
	if !httpraw.ValidFieldName(key) || !httpraw.ValidFieldValue(value) || isOwnedHeader(key) {
		rw.stageErr = ErrBadRequest
		return ErrBadRequest
	}
	dst, err := rw.reserveStagedHeader(key, len(value), reserved)
	if err != nil {
		return err
	}
	copy(dst, value)
	return nil
}

// reserveStagedHeader reserves space at the tail of HeaderBuf for key: <valLen>\r\n
// and returns the slice where the caller writes the value bytes.
func (rw *requestWriter) reserveStagedHeader(key string, valLen, reserved int) ([]byte, error) {
	if len(rw.buf) == 0 {
		return nil, lneto.ErrInvalidConfig
	}
	if rw.stageErr != nil {
		return nil, rw.stageErr
	}
	need := len(key) + len(": ") + valLen + len("\r\n")
	if reserved < 0 || reserved > len(rw.buf) || need > len(rw.buf)-reserved-rw.staged {
		rw.stageErr = ErrBufferTooSmall
		return nil, ErrBufferTooSmall
	}
	// Stage at the tail of HeaderBuf so Response.Header views at the front stay intact.
	newStart := len(rw.buf) - rw.staged - need
	if rw.staged > 0 {
		copy(rw.buf[newStart:newStart+rw.staged], rw.buf[len(rw.buf)-rw.staged:])
	}
	off := len(rw.buf) - need
	off += copy(rw.buf[off:], key)
	rw.buf[off] = ':'
	rw.buf[off+1] = ' '
	off += 2
	valDst := rw.buf[off : off+valLen]
	off += valLen
	rw.buf[off] = '\r'
	rw.buf[off+1] = '\n'
	rw.staged += need
	return valDst, nil
}

func (rw *requestWriter) writeRequest(w io.Writer, req *Request) error {
	plan, err := rw.prepare(w, req)
	if err != nil {
		return err
	}
	return rw.send(w, req, plan)
}

// prepare validates req and consumes the staged headers. It leaves buf untouched,
// so a rejected request keeps the previous response intact.
func (rw *requestWriter) prepare(w io.Writer, req *Request) (plan requestPlan, err error) {
	if len(rw.buf) == 0 {
		return plan, lneto.ErrInvalidConfig
	}
	plan.staged = rw.staged
	stageErr := rw.stageErr
	rw.resetRequest()

	if stageErr != nil {
		return plan, stageErr
	}
	if w == nil || req == nil {
		return plan, ErrBadRequest
	}
	plan.sendCL, plan.clVal, plan.chunked, err = validateRequest(req)
	if err != nil {
		return plan, err
	}

	prefixLen := len(req.Method) + 1 + len(req.Target) + len(" HTTP/1.1\r\n")
	prefixLen += len("Host: ") + len(req.Host) + len("\r\n")
	if plan.sendCL {
		prefixLen += len("Content-Length: ") + internal.IntLen(plan.clVal, 10) + len("\r\n")
	} else if plan.chunked {
		prefixLen += len("Transfer-Encoding: chunked\r\n")
	}
	if req.Close {
		prefixLen += len("Connection: close\r\n")
	} else if req.Upgrade != "" {
		prefixLen += len("Connection: Upgrade\r\nUpgrade: ") + len(req.Upgrade) + len("\r\n")
	}
	plan.totalLen = prefixLen + plan.staged + len("\r\n")
	if plan.totalLen > len(rw.buf) {
		return plan, ErrBufferTooSmall
	}
	return plan, nil
}

// send writes the request line and owned headers into the front of buf, moves
// the tail-staged headers in behind them, and writes header and body to w.
func (rw *requestWriter) send(w io.Writer, req *Request, plan requestPlan) error {
	stagedStart := len(rw.buf) - plan.staged
	off := 0
	off += copy(rw.buf[off:], req.Method)
	rw.buf[off] = ' '
	off++
	off += copy(rw.buf[off:], req.Target)
	off += copy(rw.buf[off:], " HTTP/1.1\r\nHost: ")
	off += copy(rw.buf[off:], req.Host)
	off += copy(rw.buf[off:], "\r\n")
	if plan.sendCL {
		off += copy(rw.buf[off:], "Content-Length: ")
		off += len(strconv.AppendInt(rw.buf[off:off], plan.clVal, 10))
		off += copy(rw.buf[off:], "\r\n")
	} else if plan.chunked {
		off += copy(rw.buf[off:], "Transfer-Encoding: chunked\r\n")
	}
	if req.Close {
		off += copy(rw.buf[off:], "Connection: close\r\n")
	} else if req.Upgrade != "" {
		off += copy(rw.buf[off:], "Connection: Upgrade\r\nUpgrade: ")
		off += copy(rw.buf[off:], req.Upgrade)
		off += copy(rw.buf[off:], "\r\n")
	}
	if plan.staged > 0 {
		copy(rw.buf[off:off+plan.staged], rw.buf[stagedStart:])
		off += plan.staged
	}
	rw.buf[off] = '\r'
	rw.buf[off+1] = '\n'

	if rw.log.Slog() != nil {
		// Log method and path only, never query strings, header values, or bodies.
		path, _, _ := strings.Cut(req.Target, "?")
		internal.LogAttrs(rw.log.Slog(), slog.LevelDebug, "httpclient:write",
			slog.String("method", req.Method),
			slog.String("path", path),
		)
	}

	if req.Body == nil {
		return writeFull(w, rw.buf[:plan.totalLen], rw.backoff)
	}
	if !plan.chunked && plan.clVal <= int64(len(rw.buf)-plan.totalLen) {
		return rw.writeCoalescedBody(w, req.Body, plan.totalLen, int(plan.clVal))
	}
	if err := writeFull(w, rw.buf[:plan.totalLen], rw.backoff); err != nil {
		return err
	}
	if plan.chunked {
		return rw.writeChunkedBody(w, req.Body)
	}
	return rw.writeFixedBody(w, req.Body, plan.clVal)
}

// writeCoalescedBody appends a small fixed body into HeaderBuf so headers and
// payload go out in a single write.
func (rw *requestWriter) writeCoalescedBody(w io.Writer, body io.Reader, hdrLen, length int) error {
	var filled int
	var sawEOF bool
	for filled < length {
		dst := rw.buf[hdrLen+filled : hdrLen+length]
		n, rerr := body.Read(dst)
		if n < 0 || n > len(dst) {
			return lneto.ErrMismatchLen
		}
		filled += n
		if rerr == io.EOF {
			sawEOF = true
			break
		}
		if rerr != nil {
			return rerr
		}
		if n == 0 {
			return io.ErrNoProgress
		}
	}
	if filled < length {
		return ErrBodyTooShort
	}
	if !sawEOF {
		n, rerr := body.Read(rw.probe[:1])
		if n < 0 || n > 1 {
			return lneto.ErrMismatchLen
		}
		if n > 0 {
			return ErrBodyTooLong
		}
		if rerr != nil && rerr != io.EOF {
			return rerr
		}
		if rerr == nil {
			return io.ErrNoProgress
		}
	}
	return writeFull(w, rw.buf[:hdrLen+filled], rw.backoff)
}

func (rw *requestWriter) writeFixedBody(w io.Writer, body io.Reader, length int64) error {
	var sent int64
	var sawEOF bool
	for sent < length {
		rem := length - sent
		dst := rw.buf
		if int64(len(dst)) > rem {
			dst = dst[:int(rem)]
		}
		n, rerr := body.Read(dst)
		if n < 0 || n > len(dst) {
			return lneto.ErrMismatchLen
		}
		if n > 0 {
			if err := writeFull(w, dst[:n], rw.backoff); err != nil {
				return err
			}
			sent += int64(n)
		}
		if rerr == io.EOF {
			sawEOF = true
			break
		}
		if rerr != nil {
			return rerr
		}
		if n == 0 {
			return io.ErrNoProgress
		}
	}
	if sent < length {
		return ErrBodyTooShort
	}
	if !sawEOF {
		n, rerr := body.Read(rw.buf[:1])
		if n < 0 || n > 1 {
			return lneto.ErrMismatchLen
		}
		if n > 0 {
			return ErrBodyTooLong
		}
		if rerr == io.EOF {
			return nil
		}
		if rerr != nil {
			return rerr
		}
		return io.ErrNoProgress
	}
	return nil
}

const (
	// chunkHead holds a chunk-size line of up to 4 hex digits (HeaderBuf is under 64 KiB) and CRLF.
	chunkHead = 4 + 2
	// chunkTail holds the CRLF closing a chunk and the final "0\r\n\r\n".
	chunkTail = 2 + 5
)

// writeChunkedBody frames each read in place inside buf, so a chunk and the
// final chunk each cost one write to w (RFC 9112 7.1).
func (rw *requestWriter) writeChunkedBody(w io.Writer, body io.Reader) error {
	data := rw.buf[chunkHead : len(rw.buf)-chunkTail]
	for {
		n, rerr := body.Read(data)
		if n < 0 || n > len(data) {
			return lneto.ErrMismatchLen
		}
		start, end := chunkHead, chunkHead
		if n > 0 {
			rw.buf[chunkHead-2], rw.buf[chunkHead-1] = '\r', '\n'
			start -= 2
			for v := n; v > 0; v >>= 4 {
				start--
				rw.buf[start] = "0123456789abcdef"[v&0xf]
			}
			end += n
			rw.buf[end], rw.buf[end+1] = '\r', '\n'
			end += 2
		}
		if rerr == io.EOF {
			end += copy(rw.buf[end:], "0\r\n\r\n")
		}
		if err := writeFull(w, rw.buf[start:end], rw.backoff); err != nil {
			return err
		}
		if rerr == io.EOF {
			return nil
		}
		if rerr != nil {
			return rerr
		}
		if n == 0 {
			return io.ErrNoProgress
		}
	}
}

func writeFull(w io.Writer, p []byte, backoff lneto.BackoffStrategy) error {
	var consecutiveBackoffs uint
	for len(p) > 0 {
		n, err := w.Write(p)
		if n < 0 || n > len(p) {
			return lneto.ErrMismatchLen
		}
		p = p[n:]
		if err != nil {
			return err
		}
		if n == 0 {
			if backoff == nil {
				return io.ErrNoProgress
			}
			backoff.Do(consecutiveBackoffs)
			consecutiveBackoffs++
		} else {
			consecutiveBackoffs = 0
		}
	}
	return nil
}

func validateRequest(req *Request) (sendCL bool, clVal int64, chunked bool, err error) {
	if !validMethod(req.Method) {
		return false, 0, false, ErrBadRequest
	}
	if !validTarget(req.Method, req.Target) {
		return false, 0, false, ErrBadRequest
	}
	if !validHost(req.Host) {
		return false, 0, false, ErrBadRequest
	}
	if req.Upgrade != "" {
		if req.Close || !httpraw.ValidFieldValue(req.Upgrade) || hasOuterOWS(req.Upgrade) {
			return false, 0, false, ErrBadRequest
		}
	}
	if req.ContentLength < -1 {
		return false, 0, false, ErrBadRequest
	}
	if req.Body == nil {
		if req.ContentLength != 0 {
			return false, 0, false, ErrBadRequest
		}
		// Send Content-Length 0 for methods that define content (RFC 9110 8.6).
		if req.Method == "POST" || req.Method == "PUT" || req.Method == "PATCH" {
			return true, 0, false, nil
		}
		return false, 0, false, nil
	}
	if req.ContentLength == 0 {
		return false, 0, false, ErrBadRequest
	}
	if req.ContentLength == -1 {
		return false, 0, true, nil
	}
	return true, req.ContentLength, false, nil
}

func validMethod(m string) bool {
	return httpraw.ValidFieldName(m) && m != "CONNECT"
}

func validTarget(method, target string) bool {
	if len(target) == 0 {
		return false
	}
	if method == "OPTIONS" && target == "*" {
		return true
	}
	if target[0] != '/' {
		return false // origin-form only in v1 (RFC 9112 3.2.1).
	}
	for i := 0; i < len(target); i++ {
		c := target[i]
		if c <= 0x20 || c >= 0x7f || c == '#' {
			return false
		}
		if c == '%' {
			if i+2 >= len(target) || !isHex(target[i+1]) || !isHex(target[i+2]) {
				return false // pct-encoded = "%" HEXDIG HEXDIG, RFC 3986 2.1.
			}
			i += 2
		}
	}
	return true
}

func validHost(host string) bool {
	if len(host) == 0 {
		return false
	}
	if host[0] == '[' {
		end := strings.IndexByte(host, ']')
		if end <= 1 || !validIPv6(host[1:end]) {
			return false // RFC 3986 3.2.2 IPv6 literal without zone ID.
		}
		rest := host[end+1:]
		if len(rest) == 0 {
			return true
		}
		return rest[0] == ':' && validPort(rest[1:])
	}
	name := host
	if before, after, ok := strings.Cut(host, ":"); ok {
		name = before
		if !validPort(after) {
			return false
		}
	}
	if len(name) == 0 || name[0] == '.' {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		if c == '.' && i > 0 && name[i-1] == '.' {
			return false
		}
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
			(c >= '0' && c <= '9') || c == '-' || c == '.' || c == '_' || c == '~'
		if !ok {
			return false
		}
	}
	return true
}

func validPort(p string) bool {
	if len(p) == 0 || len(p) > 5 || p[0] == '0' {
		return false
	}
	var n int
	for i := 0; i < len(p); i++ {
		if p[i] < '0' || p[i] > '9' {
			return false
		}
		n = n*10 + int(p[i]-'0')
	}
	return n <= 65535
}

func isHex(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
}

// validIPv6 checks an RFC 3986 3.2.2 IPv6 literal without zone ID.
func validIPv6(s string) bool {
	if len(s) < 2 {
		return false
	}
	var groups int
	var ellipsis bool
	i := 0
	if s[0] == ':' {
		if s[1] != ':' {
			return false
		}
		ellipsis = true
		i = 2
		if i == len(s) {
			return true // "::"
		}
	}
	for i < len(s) {
		if groups >= 8 {
			return false
		}
		start := i
		for i < len(s) && isHex(s[i]) {
			i++
		}
		digits := i - start
		if digits == 0 {
			return false
		}
		if i < len(s) && s[i] == '.' {
			// Trailing IPv4 dotted-quad consumes 2 groups (RFC 3986 3.2.2).
			if groups > 6 || !validIPv4(s[start:]) {
				return false
			}
			groups += 2
			i = len(s)
			break
		}
		if digits > 4 {
			return false
		}
		groups++
		if i == len(s) {
			break
		}
		if s[i] != ':' {
			return false
		}
		i++
		if i == len(s) {
			return false // Trailing single ':'.
		}
		if s[i] == ':' {
			if ellipsis {
				return false
			}
			ellipsis = true
			i++
		}
	}
	if ellipsis {
		return groups < 8
	}
	return groups == 8
}

// validIPv4 checks a dotted-quad IPv4address with no leading zeros (RFC 3986 3.2.2).
func validIPv4(s string) bool {
	var octets int
	for i := 0; i < len(s); {
		if octets >= 4 {
			return false
		}
		start := i
		var val int
		for i < len(s) && s[i] >= '0' && s[i] <= '9' {
			val = val*10 + int(s[i]-'0')
			i++
			if i-start > 3 || val > 255 {
				return false
			}
		}
		if i == start || (i-start > 1 && s[start] == '0') {
			return false
		}
		octets++
		if i == len(s) {
			break
		}
		if s[i] != '.' {
			return false
		}
		i++
		if i == len(s) {
			return false
		}
	}
	return octets == 4
}

func hasOuterOWS(s string) bool {
	if len(s) == 0 {
		return false
	}
	first, last := s[0], s[len(s)-1]
	return first == ' ' || first == '\t' || last == ' ' || last == '\t'
}

func isOwnedHeader(key string) bool {
	return internal.EqualFoldASCII(key, "Host") ||
		internal.EqualFoldASCII(key, "Content-Length") ||
		internal.EqualFoldASCII(key, "Transfer-Encoding") ||
		internal.EqualFoldASCII(key, "Connection") ||
		internal.EqualFoldASCII(key, "Upgrade")
}
