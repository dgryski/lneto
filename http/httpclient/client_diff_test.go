//go:build !tinygo

// End-to-end tests against net/http.Server over net.Pipe and differential
// fuzzing against net/http.ReadResponse (excluded under tinygo).
package httpclient

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"testing"

	"github.com/soypat/lneto/http/httpraw"
	"github.com/soypat/lneto/internal"
)

type singleConnListener struct {
	ch   chan net.Conn
	done chan struct{}
}

func newSingleConnListener() *singleConnListener {
	return &singleConnListener{ch: make(chan net.Conn, 1), done: make(chan struct{})}
}

func (l *singleConnListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.ch:
		return c, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}

func (l *singleConnListener) Close() error {
	select {
	case <-l.done:
	default:
		close(l.done)
	}
	return nil
}

func (l *singleConnListener) Addr() net.Addr {
	return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 80}
}

// TestClientAgainstNetHTTP exercises GET, HEAD, POST (fixed and chunked),
// chunked responses, and keep-alive reuse against Go's net/http.Server over net.Pipe.
func TestClientAgainstNetHTTP(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/echo", func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		w.Header().Set("X-Method", r.Method)
		w.Header().Set("X-Custom", r.Header.Get("X-Custom"))
		_, _ = w.Write(body)
	})
	mux.HandleFunc("/chunked", func(w http.ResponseWriter, r *http.Request) {
		flusher, _ := w.(http.Flusher)
		w.WriteHeader(http.StatusOK)
		for _, part := range []string{"part1-", "part2-", "part3"} {
			_, _ = w.Write([]byte(part))
			if flusher != nil {
				flusher.Flush()
			}
		}
	})
	mux.HandleFunc("/head", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", "999")
		w.WriteHeader(http.StatusOK)
	})

	ln := newSingleConnListener()
	srv := &http.Server{Handler: mux}
	srvDone := make(chan error, 1)
	go func() { srvDone <- srv.Serve(ln) }()

	serverConn, clientConn := net.Pipe()
	ln.ch <- serverConn
	defer func() {
		_ = clientConn.Close()
		_ = ln.Close()
		<-srvDone
	}()

	var c Client
	if err := c.Configure(ClientConfig{
		HeaderBuf:   make([]byte, 2048),
		MaxFields:   32,
		MaxBodyLine: 512,
	}); err != nil {
		t.Fatal(err)
	}

	// 1. Fixed-length POST.
	if err := c.StageHeader("X-Custom", "one"); err != nil {
		t.Fatal(err)
	}
	resp, err := c.Do(clientConn, &Request{
		Method:        "POST",
		Host:          "localhost",
		Target:        "/echo",
		Body:          strings.NewReader("hello fixed"),
		ContentLength: 11,
	})
	if err != nil {
		t.Fatalf("POST fixed: %v", err)
	}
	got, err := io.ReadAll(resp.Body)
	if err != nil || resp.StatusCode != 200 || string(got) != "hello fixed" {
		t.Fatalf("POST fixed got status=%d body=%q err=%v", resp.StatusCode, got, err)
	}
	if string(resp.Header.GetFold("X-Custom")) != "one" {
		t.Fatalf("X-Custom = %q", resp.Header.GetFold("X-Custom"))
	}
	if !resp.Body.Reusable() {
		t.Fatal("expected reusable after POST fixed")
	}

	// 2. Chunked POST on the same keep-alive connection.
	resp, err = c.Do(clientConn, &Request{
		Method:        "POST",
		Host:          "localhost",
		Target:        "/echo",
		Body:          strings.NewReader("hello chunked body"),
		ContentLength: -1,
	})
	if err != nil {
		t.Fatalf("POST chunked: %v", err)
	}
	got, err = io.ReadAll(resp.Body)
	if err != nil || resp.StatusCode != 200 || string(got) != "hello chunked body" {
		t.Fatalf("POST chunked got status=%d body=%q err=%v", resp.StatusCode, got, err)
	}
	if !resp.Body.Reusable() {
		t.Fatal("expected reusable after POST chunked")
	}

	// 3. Chunked response on the same keep-alive connection.
	resp, err = c.Do(clientConn, &Request{
		Method: "GET",
		Host:   "localhost",
		Target: "/chunked",
	})
	if err != nil {
		t.Fatalf("GET chunked: %v", err)
	}
	got, err = io.ReadAll(resp.Body)
	if err != nil || resp.StatusCode != 200 || string(got) != "part1-part2-part3" {
		t.Fatalf("GET chunked got status=%d body=%q err=%v", resp.StatusCode, got, err)
	}
	if !resp.Body.Reusable() {
		t.Fatal("expected reusable after GET chunked")
	}

	// 4. HEAD with Connection close on the same connection.
	resp, err = c.Do(clientConn, &Request{
		Method: "HEAD",
		Host:   "localhost",
		Target: "/head",
		Close:  true,
	})
	if err != nil {
		t.Fatalf("HEAD: %v", err)
	}
	got, err = io.ReadAll(resp.Body)
	if err != nil || resp.StatusCode != 200 || len(got) != 0 {
		t.Fatalf("HEAD got status=%d body=%q err=%v", resp.StatusCode, got, err)
	}
	if resp.Body.Reusable() {
		t.Fatal("expected non-reusable when Close=true")
	}
}

const (
	// FuzzClientDifferential ctrl bit fields.
	diffMethodShift, diffMethodMask   = 0, 0x1
	diffSegShift, diffSegMask         = 1, 0x7
	diffUpgradeShift, diffUpgradeMask = 4, 0x1
	// Next knob starts at bit 5.
)

// FuzzClientDifferential compares httpclient.Client against net/http.ReadResponse
// in both directions, allowing only documented RFC or limit differences.
func FuzzClientDifferential(f *testing.F) {
	for _, s := range []string{
		"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello",
		"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n",
		"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nContent-Length: 4\r\n\r\nbody",
		"HTTP/1.1 200 OK\r\nContent-Length: 1\r\nContent-Length: 01\r\n\r\nx",
		"HTTP/1.1 200 OK\r\nContent-Length: 1\r\nContent-Length: 02\r\n\r\nx",
		"HTTP/1.1 200 OK\r\nContent-Length: 1, 01\r\n\r\nx",
		"HTTP/1.1 204 No Content\r\n\r\n",
		"HTTP/1.1 304 Not Modified\r\nContent-Length: 99\r\n\r\n",
		"HTTP/1.1 200 OK\r\n\r\nclose delimited",
		"HTTP/1.0 200 OK\r\nContent-Length: 2\r\n\r\nhi",
		"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nbodyEXTRA",
		"HTTP/1.0 000 \r\nContent-length:A\r\n\r\n",
		"HTTP/1.0 000\nTrAnsfer-EnCoding:Chunked\n\n",
		"HTTP/0.0 100\n\nHTTP/1.0 000\n\n",                                               // net/http skips a 1xx of any HTTP version.
		"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n \r\n\r\n2\r\nhi\r\n0\r\n\r\n", // net/http keeps the SP of an empty obs-fold line.
	} {
		f.Add(uint64(0), []byte(s))
	}
	upgradeSeed := []byte("HTTP/1.1 101 Switching Protocols\r\nUpgrade: ws\r\nConnection: Upgrade\r\n\r\nUPGRADED")
	f.Add(uint64(0), upgradeSeed)
	f.Add(uint64(1<<diffUpgradeShift), upgradeSeed)
	f.Add(uint64(1<<diffUpgradeShift|1<<diffSegShift), upgradeSeed)
	f.Add(uint64(1<<diffUpgradeShift|4<<diffSegShift), upgradeSeed)

	methods := [2]string{"GET", "HEAD"}
	segSizes := [8]int{0, 1, 2, 3, 7, 16, 64, 256}
	f.Fuzz(func(t *testing.T, ctrl uint64, data []byte) {
		if len(data) > 4<<10 {
			return
		}
		method := methods[(ctrl>>diffMethodShift)&diffMethodMask]
		seg := segSizes[(ctrl>>diffSegShift)&diffSegMask]
		reqUpgrade := (ctrl>>diffUpgradeShift)&diffUpgradeMask != 0
		upgrade := ""
		if reqUpgrade {
			upgrade = "ws"
		}

		cfg := ClientConfig{
			HeaderBuf:   make([]byte, 4096),
			MaxFields:   64,
			MaxBodyLine: 512,
		}
		var c Client
		if err := c.Configure(cfg); err != nil {
			t.Fatal(err)
		}
		conn := &scriptConn{in: data, seg: seg}
		respL, errL := c.Do(conn, &Request{Method: method, Host: "example.com", Target: "/", Upgrade: upgrade})
		var bodyL []byte
		if errL == nil {
			bodyL, errL = io.ReadAll(respL.Body)
		}

		reqStd, _ := http.NewRequest(method, "http://example.com/", nil)
		br := bufio.NewReader(bytes.NewReader(data))
		var respStd *http.Response
		var errStd error
		var skipped1xx int
		var saw1xxHTTP10, saw1xxNotV1, saw1xxFraming, saw1xxDupHost bool
		// Loop over 1xx like net/http.Transport because ReadResponse returns them.
		for {
			respStd, errStd = http.ReadResponse(br, reqStd)
			if errStd != nil {
				break
			}
			if respStd.StatusCode >= 100 && respStd.StatusCode <= 199 && respStd.StatusCode != 101 {
				if respStd.ProtoMajor == 1 && respStd.ProtoMinor == 0 {
					saw1xxHTTP10 = true
				}
				if respStd.ProtoMajor != 1 {
					saw1xxNotV1 = true
				}
				if len(respStd.Header.Values("Content-Length")) > 0 || len(respStd.Header.Values("Transfer-Encoding")) > 0 || len(respStd.TransferEncoding) > 0 {
					saw1xxFraming = true
				}
				if len(respStd.Header.Values("Host")) > 1 {
					saw1xxDupHost = true
				}
				skipped1xx++
				if skipped1xx <= defaultMax1xx {
					_ = respStd.Body.Close()
					continue
				}
			}
			break
		}
		var bodyStd []byte
		if errStd == nil {
			if respStd.StatusCode == 101 {
				bodyStd, errStd = io.ReadAll(br)
			} else {
				bodyStd, errStd = io.ReadAll(respStd.Body)
			}
			_ = respStd.Body.Close()
		}

		if errL == nil && errStd == nil {
			if respL.StatusCode != respStd.StatusCode {
				t.Fatalf("status mismatch on %q: lneto=%d std=%d", data, respL.StatusCode, respStd.StatusCode)
			}
			if !bytes.Equal(bodyL, bodyStd) {
				t.Fatalf("body mismatch on %q: lneto=%q std=%q", data, bodyL, bodyStd)
			}
			if respL.Body.Reusable() && respStd.Close {
				t.Fatalf("lneto would reuse a connection net/http closes on %q", data)
			}
		} else if errL == nil && errStd != nil {
			if allowLnetoAcceptStdReject(&c, respL, data, errStd) {
				return
			}
			t.Fatalf("lneto accepted (status=%d body=%q) while net/http rejected (%v) on %q", respL.StatusCode, bodyL, errStd, data)
		} else if errL != nil && errStd == nil {
			info := stdRespInfo{
				resp:          respStd,
				skipped1xx:    skipped1xx,
				saw1xxHTTP10:  saw1xxHTTP10,
				saw1xxNotV1:   saw1xxNotV1,
				saw1xxFraming: saw1xxFraming,
				saw1xxDupHost: saw1xxDupHost,
				reqUpgrade:    reqUpgrade,
			}
			if allowLnetoRejectStdAccept(errL, data, info, cfg) {
				return
			}
			t.Fatalf("lneto rejected (%v) while net/http accepted (status=%d body=%q) on %q", errL, respStd.StatusCode, bodyStd, data)
		}
	})
}

type stdRespInfo struct {
	resp          *http.Response
	skipped1xx    int
	saw1xxHTTP10  bool
	saw1xxNotV1   bool
	saw1xxFraming bool
	saw1xxDupHost bool
	reqUpgrade    bool
}

// TestDifferentialOracleRejectsFalseErrors ensures rejecting a plain valid
// response with ErrBadFraming or ErrBadStatusLine fails the reverse oracle.
func TestDifferentialOracleRejectsFalseErrors(t *testing.T) {
	wire := []byte("HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello")
	req, _ := http.NewRequest("GET", "http://example.com/", nil)
	respStd, err := http.ReadResponse(bufio.NewReader(bytes.NewReader(wire)), req)
	if err != nil {
		t.Fatal(err)
	}
	defer respStd.Body.Close()
	cfg := ClientConfig{HeaderBuf: make([]byte, 4096), MaxFields: 64, MaxBodyLine: 512}
	info := stdRespInfo{resp: respStd}
	for _, errCase := range []error{ErrBadFraming, ErrBadStatusLine, ErrBadHeader, ErrBadChunk, io.ErrUnexpectedEOF} {
		if allowLnetoRejectStdAccept(errCase, wire, info, cfg) {
			t.Errorf("allowLnetoRejectStdAccept(%v) = true on valid response, want false", errCase)
		}
	}
}

func allowLnetoAcceptStdReject(c *Client, resp *Response, data []byte, errStd error) bool {
	if proto := resp.Header.Protocol(); len(proto) == 8 && string(proto[:7]) == "HTTP/1." && proto[7] >= '2' && proto[7] <= '9' {
		return true // RFC 9110 6.2 HTTP/1.x minor versions accepted by httpraw.
	}
	if hasEquivalentLengths(resp.Header, errStd) {
		return true // RFC 9110 8.6 permits repeated equal decimal values.
	}
	_, body, ok := splitResponse(data, c.skipped1xx)
	if ok && resp.Body.mode == bodyModeChunked && anyChunkLine(body, hasBWSBeforeSemi) {
		return true // RFC 9112 7.1.1 BWS before ';' rejected by net/http chunked reader.
	}
	return hasFoldedChunkedTE(errStd)
}

// hasFoldedChunkedTE reports net/http rejecting "chunked" only for the trailing SP it
// keeps when the last obs-fold line is empty. The SP is not part of the value (RFC 9112 5.2).
func hasFoldedChunkedTE(errStd error) bool {
	quoted, ok := strings.CutPrefix(errStd.Error(), "unsupported transfer encoding: ")
	if !ok {
		return false
	}
	v, err := strconv.Unquote(quoted)
	trimmed := strings.TrimRight(v, " ")
	return err == nil && trimmed != v && strings.EqualFold(trimmed, "chunked")
}

func allowLnetoRejectStdAccept(err error, data []byte, info stdRespInfo, cfg ClientConfig) bool {
	sections, body, ok := splitResponse(data, min(info.skipped1xx, defaultMax1xx))
	final := sections[len(sections)-1]
	switch {
	case errors.Is(err, ErrBufferTooSmall):
		return len(data) > len(cfg.HeaderBuf)
	case errors.Is(err, ErrTooManyFields):
		for _, hdr := range sections {
			// A section holds its status line, its fields and an empty line.
			if bytes.Count(hdr, []byte("\n"))-2 > cfg.MaxFields {
				return true
			}
		}
		return false
	case errors.Is(err, ErrTooMany1xx):
		return info.skipped1xx > defaultMax1xx
	case errors.Is(err, httpraw.ErrChunkLineTooLong),
		errors.Is(err, httpraw.ErrTrailerTooLarge),
		errors.Is(err, httpraw.ErrChunkOverhead):
		return len(info.resp.TransferEncoding) > 0
	case errors.Is(err, ErrBadFraming):
		return hasStrictFramingDiff(final, info)
	case errors.Is(err, ErrBadChunk):
		return ok && len(info.resp.TransferEncoding) > 0 && hasStrictChunkDiff(body)
	case errors.Is(err, ErrBadStatusLine):
		return hasStrictStatusLineDiff(data, sections, info)
	case errors.Is(err, ErrBadHeader):
		return hasStrictFieldDiff(sections, info)
	default:
		return false
	}
}

// hasStrictFramingDiff takes the header section of the final response.
func hasStrictFramingDiff(hdr []byte, info stdRespInfo) bool {
	if info.saw1xxFraming {
		return true // RFC 9112 6.1, 6.2 forbid CL and TE on 1xx.
	}
	hasTE := headerHasKeyFold(hdr, "Transfer-Encoding") || len(info.resp.TransferEncoding) > 0
	hasCL := headerHasKeyFold(hdr, "Content-Length")
	if info.resp.StatusCode == 101 && (hasTE || hasCL || !info.reqUpgrade || len(strings.TrimSpace(info.resp.Header.Get("Upgrade"))) == 0) {
		return true // RFC 9112 6.1, 6.2 and RFC 9110 7.8, 15.2.2 rules for 101.
	}
	if info.resp.ProtoMajor == 1 && info.resp.ProtoMinor == 0 && hasTE {
		return true // HTTP/1.0 TE rejected by lneto, ignored by net/http.
	}
	if hasTE && hasCL {
		return true // RFC 9112 6.3 TE + CL rejected.
	}
	if hasTE && !hasSingleChunkedTE(hdr) {
		return true // Only single "chunked" TE is supported.
	}
	if hasCL && hasNonDigitOrConflictingCL(hdr) {
		return true // net/http skips CL validation on some 204/304/HEAD responses.
	}
	return false
}

// hasStrictChunkDiff reports chunked framing net/http tolerates and httpraw
// rejects. It looks at chunk-size lines and the trailer, never at chunk data.
func hasStrictChunkDiff(body []byte) bool {
	if anyChunkLine(body, hasStdPermissiveSyntax) {
		return true // Trailing BWS and unchecked chunk extensions.
	}
	trailer, sawLast := walkChunkLines(body, func([]byte) {})
	// net/http reads trailer fields as leniently as header fields.
	return sawLast && !bytes.HasPrefix(trailer, []byte("\r\n"))
}

func hasStdPermissiveSyntax(line []byte) bool {
	return bytes.IndexByte(line, ';') >= 0 || bytes.HasSuffix(line, []byte(" ")) || bytes.HasSuffix(line, []byte("\t"))
}

func hasBWSBeforeSemi(line []byte) bool {
	return bytes.Contains(line, []byte(" ;")) || bytes.Contains(line, []byte("\t;"))
}

func anyChunkLine(body []byte, pred func(line []byte) bool) (found bool) {
	walkChunkLines(body, func(line []byte) { found = found || pred(line) })
	return found
}

// walkChunkLines calls line with each chunk-size line of a chunked body, CRLF
// excluded, and returns what follows the last-chunk line once it is reached.
func walkChunkLines(body []byte, line func([]byte)) (trailer []byte, sawLast bool) {
	for {
		nl := bytes.IndexByte(body, '\n')
		if nl < 0 {
			line(body)
			return nil, false
		}
		l := bytes.TrimSuffix(body[:nl], []byte("\r"))
		line(l)
		body = body[nl+1:]
		// Read the size as net/http does, with the extension cut off and BWS trimmed.
		digits, _, _ := bytes.Cut(l, []byte(";"))
		size, err := strconv.ParseUint(string(bytes.TrimRight(digits, " \t")), 16, 64)
		if err != nil {
			return nil, false
		} else if size == 0 {
			return body, true
		} else if size > uint64(len(body)) || uint64(len(body))-size < 2 {
			return nil, false
		}
		body = body[size+2:] // Chunk data and its CRLF.
	}
}

func hasStrictStatusLineDiff(data []byte, sections [][]byte, info stdRespInfo) bool {
	if info.saw1xxHTTP10 || info.saw1xxNotV1 {
		return true // RFC 9110 15.2 forbids HTTP/1.0 1xx, httpraw reads HTTP/1.x only.
	}
	if info.resp.StatusCode >= 100 && info.resp.StatusCode <= 199 && info.resp.ProtoMajor == 1 && info.resp.ProtoMinor == 0 {
		return true // RFC 9110 15.2 forbids HTTP/1.0 1xx.
	}
	if info.resp.ProtoMajor != 1 {
		return true // httpraw supports HTTP/1.x only (RFC 9112 2.3).
	}
	if len(data) > 0 && (data[0] == '\r' || data[0] == '\n') {
		return true // RFC 9112 2.2 forbids leading CRLF on responses.
	}
	for _, hdr := range sections {
		line, _, _ := bytes.Cut(hdr, []byte("\n"))
		line = bytes.TrimSuffix(line, []byte("\r"))
		// RFC 9112 4 status-line is "HTTP/1.x SP 3DIGIT [SP reason-phrase]".
		if len(line) < 12 || line[8] != ' ' || line[9] < '0' || line[9] > '9' ||
			line[10] < '0' || line[10] > '9' || line[11] < '0' || line[11] > '9' ||
			(len(line) > 12 && line[12] != ' ') {
			return true
		}
		for _, b := range line {
			if (b < 0x20 && b != '\t') || b == 0x7f {
				return true
			}
		}
	}
	return false
}

// hasStrictFieldDiff reports field lines net/http tolerates and httpraw rejects.
func hasStrictFieldDiff(sections [][]byte, info stdRespInfo) bool {
	if info.saw1xxDupHost || len(info.resp.Header.Values("Host")) > 1 {
		return true // httpraw rejects duplicate Host on responses.
	}
	for _, hdr := range sections {
		lines := bytes.Split(hdr, []byte("\n"))
		for _, line := range lines[1:] {
			line = bytes.TrimSuffix(line, []byte("\r"))
			if len(line) == 0 {
				continue
			}
			// Non-token name or disallowed value CTLs, also on an obs-fold line.
			if line[0] == ' ' || line[0] == '\t' {
				if !httpraw.ValidFieldValue(string(line)) {
					return true
				}
				continue
			}
			name, val, ok := bytes.Cut(line, []byte(":"))
			if !ok || !httpraw.ValidFieldName(string(name)) || !httpraw.ValidFieldValue(string(val)) {
				return true
			}
		}
	}
	return false
}

// splitHeader cuts data after the first empty line, which ends a header section.
func splitHeader(data []byte) (hdr, rest []byte, ok bool) {
	for off := 0; off < len(data); {
		nl := bytes.IndexByte(data[off:], '\n')
		if nl < 0 {
			break
		}
		line := bytes.TrimSuffix(data[off:off+nl], []byte("\r"))
		off += nl + 1
		if len(line) == 0 {
			return data[:off], data[off:], true
		}
	}
	return data, nil, false
}

// splitResponse returns the header sections of skipped 1xx responses and of the
// final response, followed by the body of the final response.
func splitResponse(data []byte, skipped int) (sections [][]byte, body []byte, ok bool) {
	rest := data
	for range skipped + 1 {
		hdr, after, found := splitHeader(rest)
		sections = append(sections, hdr)
		if !found {
			return sections, nil, false
		}
		rest = after
	}
	return sections, rest, true
}

func headerHasKeyFold(hdr []byte, want string) bool {
	wantBytes := []byte(want)
	for line := range bytes.SplitSeq(hdr, []byte("\n")) {
		name, _, ok := bytes.Cut(bytes.TrimSuffix(line, []byte("\r")), []byte(":"))
		if ok && internal.BytesEqualFoldASCII(name, wantBytes) {
			return true
		}
	}
	return false
}

func hasSingleChunkedTE(hdr []byte) bool {
	count := 0
	for line := range bytes.SplitSeq(hdr, []byte("\n")) {
		name, val, ok := bytes.Cut(bytes.TrimSuffix(line, []byte("\r")), []byte(":"))
		if !ok || !internal.BytesEqualFoldASCII(name, []byte("Transfer-Encoding")) {
			continue
		}
		if !parseTransferEncoding(val, &count) {
			return false
		}
	}
	return count == 1
}

func hasNonDigitOrConflictingCL(hdr []byte) bool {
	var val uint64
	var set bool
	for line := range bytes.SplitSeq(hdr, []byte("\n")) {
		name, raw, ok := bytes.Cut(bytes.TrimSuffix(line, []byte("\r")), []byte(":"))
		if !ok || !internal.BytesEqualFoldASCII(name, []byte("Content-Length")) {
			continue
		}
		if !parseContentLengthList(raw, &val, &set) {
			return true
		}
	}
	return false
}

// net/http rejects comma lists and compares separate Content-Length fields as text.
// Check each decimal independently of the client's framing parser.
func hasEquivalentLengths(hdr *httpraw.HeaderV1, errStd error) bool {
	msg := errStd.Error()
	if !strings.HasPrefix(msg, "bad Content-Length ") &&
		!strings.HasPrefix(msg, "http: message cannot contain multiple Content-Length headers") {
		return false
	}
	var length uint64
	var count int
	for i := range hdr.Len() {
		key, val := hdr.Pair(i)
		if !internal.BytesEqualFoldASCII(key, []byte("Content-Length")) {
			continue
		}
		for item := range bytes.SplitSeq(val, []byte(",")) {
			n, err := strconv.ParseUint(string(bytes.Trim(item, " \t")), 10, 63)
			if err != nil || (count > 0 && n != length) {
				return false
			}
			length = n
			count++
		}
	}
	return count > 1
}

// TestClientKeepAliveSequence verifies a multi-request keep-alive exchange over
// one net.Pipe covering GET, HEAD, 204, 304, POST, 103, chunked trailers, and poisoning.
func TestClientKeepAliveSequence(t *testing.T) {
	clientConn, serverConn := net.Pipe()
	defer clientConn.Close()

	type step struct {
		req        Request
		stageKey   string
		stageVal   string
		wire       string
		wantStatus int
		wantBody   string
		wantReuse  bool
		wantReqSub string
	}
	steps := []step{
		{
			req:        Request{Method: "GET", Host: "example.com", Target: "/one"},
			wire:       "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nfirst",
			wantStatus: 200, wantBody: "first", wantReuse: true,
		},
		{
			req:        Request{Method: "HEAD", Host: "example.com", Target: "/head"},
			wire:       "HTTP/1.1 200 OK\r\nContent-Length: 999\r\n\r\n",
			wantStatus: 200, wantBody: "", wantReuse: true,
		},
		{
			req:        Request{Method: "GET", Host: "example.com", Target: "/empty"},
			wire:       "HTTP/1.1 204 No Content\r\n\r\n",
			wantStatus: 204, wantBody: "", wantReuse: true,
		},
		{
			req:        Request{Method: "GET", Host: "example.com", Target: "/cached"},
			wire:       "HTTP/1.1 304 Not Modified\r\nContent-Length: 42\r\n\r\n",
			wantStatus: 304, wantBody: "", wantReuse: true,
		},
		{
			req:      Request{Method: "POST", Host: "example.com", Target: "/fixed", Body: strings.NewReader("payload"), ContentLength: 7},
			stageKey: "X-Step", stageVal: "5",
			wire:       "HTTP/1.1 201 Created\r\nContent-Length: 2\r\n\r\nok",
			wantStatus: 201, wantBody: "ok", wantReuse: true,
			wantReqSub: "payload",
		},
		{
			req:        Request{Method: "POST", Host: "example.com", Target: "/chunked", Body: strings.NewReader("streamed"), ContentLength: -1},
			wire:       "HTTP/1.1 103 Early Hints\r\nLink: </a.css>\r\n\r\nHTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nTrailer: X-Sum\r\n\r\n4\r\ndone\r\n0\r\nX-Sum: 123\r\n\r\n",
			wantStatus: 200, wantBody: "done", wantReuse: true,
			wantReqSub: "streamed",
		},
		{
			req:        Request{Method: "GET", Host: "example.com", Target: "/poison"},
			wire:       "HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nendEXTRA",
			wantStatus: 200, wantBody: "end", wantReuse: false,
		},
	}

	serverErr := make(chan error, 1)
	go func() {
		defer serverConn.Close()
		br := bufio.NewReader(serverConn)
		for i, st := range steps {
			req, err := http.ReadRequest(br)
			if err != nil {
				serverErr <- err
				return
			}
			body, err := io.ReadAll(req.Body)
			_ = req.Body.Close()
			if err != nil {
				serverErr <- err
				return
			}
			if st.wantReqSub != "" && string(body) != st.wantReqSub {
				serverErr <- errors.New("unexpected request body at step " + strconv.Itoa(i))
				return
			}
			if _, err := io.WriteString(serverConn, st.wire); err != nil {
				serverErr <- err
				return
			}
		}
		serverErr <- nil
	}()

	var c Client
	if err := c.Configure(ClientConfig{
		HeaderBuf:   make([]byte, 1024),
		MaxFields:   32,
		MaxBodyLine: 256,
	}); err != nil {
		t.Fatal(err)
	}
	for i, st := range steps {
		if st.stageKey != "" {
			if err := c.StageHeader(st.stageKey, st.stageVal); err != nil {
				t.Fatalf("step %d StageHeader: %v", i, err)
			}
		}
		resp, err := c.Do(clientConn, &st.req)
		if err != nil {
			t.Fatalf("step %d Do: %v", i, err)
		}
		got, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatalf("step %d body: %v", i, err)
		}
		if resp.StatusCode != st.wantStatus || string(got) != st.wantBody || resp.Body.Reusable() != st.wantReuse {
			t.Fatalf("step %d: status=%d body=%q reuse=%v, want %d %q %v", i, resp.StatusCode, got, resp.Body.Reusable(), st.wantStatus, st.wantBody, st.wantReuse)
		}
	}
	if err := <-serverErr; err != nil {
		t.Fatalf("server: %v", err)
	}
}

type seqKeepAliveConn struct {
	resps [2][]byte
	turn  int
	pos   int
	seg   int
	wrote bool
}

func (s *seqKeepAliveConn) Write(p []byte) (int, error) {
	if !s.wrote {
		s.wrote = true
	}
	return len(p), nil
}

func (s *seqKeepAliveConn) advance() {
	s.turn++
	s.pos = 0
	s.wrote = false
}

func (s *seqKeepAliveConn) Read(p []byte) (int, error) {
	cur := s.resps[s.turn]
	if s.pos >= len(cur) {
		return 0, io.EOF
	}
	rem := cur[s.pos:]
	if s.seg > 0 && len(rem) > s.seg {
		rem = rem[:s.seg]
	}
	n := copy(p, rem)
	s.pos += n
	return n, nil
}

const (
	// FuzzClientKeepAliveDifferential ctrl bit fields.
	kaM1Shift, kaM1Mask       = 0, 0x1
	kaM2Shift, kaM2Mask       = 1, 0x1
	kaSegShift, kaSegMask     = 2, 0x7
	kaSplitShift, kaSplitMask = 5, 0xfff
	// Next knob starts at bit 17.
)

// FuzzClientKeepAliveDifferential feeds two back-to-back responses to httpclient
// and net/http whenever the first response reports Reusable() == true.
func FuzzClientKeepAliveDifferential(f *testing.F) {
	seed1 := "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi"
	seed2 := "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok\r\n0\r\n\r\n"
	f.Add(uint64(len(seed1))<<kaSplitShift, []byte(seed1+seed2))
	seed3 := "HTTP/1.1 204 No Content\r\n\r\n"
	f.Add(uint64(len(seed3))<<kaSplitShift, []byte(seed3+seed1))
	seed4 := "HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"
	f.Add(uint64(len(seed4))<<kaSplitShift, []byte(seed4+seed2))

	methods := [2]string{"GET", "HEAD"}
	segSizes := [8]int{0, 1, 2, 3, 7, 16, 64, 256}
	f.Fuzz(func(t *testing.T, ctrl uint64, data []byte) {
		if len(data) < 2 || len(data) > 4<<10 {
			return
		}
		m1 := methods[(ctrl>>kaM1Shift)&kaM1Mask]
		m2 := methods[(ctrl>>kaM2Shift)&kaM2Mask]
		seg := segSizes[(ctrl>>kaSegShift)&kaSegMask]
		split := min(1+int((ctrl>>kaSplitShift)&kaSplitMask), len(data)-1)
		r1, r2 := data[:split], data[split:]

		cfg := ClientConfig{
			HeaderBuf:   make([]byte, 4096),
			MaxFields:   64,
			MaxBodyLine: 512,
		}
		var c Client
		if err := c.Configure(cfg); err != nil {
			t.Fatal(err)
		}
		conn := &seqKeepAliveConn{resps: [2][]byte{r1, r2}, seg: seg}
		respL1, errL1 := c.Do(conn, &Request{Method: m1, Host: "example.com", Target: "/1"})
		if errL1 != nil {
			return
		}
		bodyL1, errL1 := io.ReadAll(respL1.Body)
		if errL1 != nil || !respL1.Body.Reusable() {
			return
		}

		// Verify net/http agrees on response 1 and does not close before running response 2.
		reqStd1, _ := http.NewRequest(m1, "http://example.com/1", nil)
		br1 := bufio.NewReader(bytes.NewReader(r1))
		var respStd1 *http.Response
		var errStd1 error
		var skipped1 int
		for {
			respStd1, errStd1 = http.ReadResponse(br1, reqStd1)
			if errStd1 != nil {
				break
			}
			if respStd1.StatusCode >= 100 && respStd1.StatusCode <= 199 && respStd1.StatusCode != 101 {
				skipped1++
				if skipped1 <= defaultMax1xx {
					_ = respStd1.Body.Close()
					continue
				}
			}
			break
		}
		var bodyStd1 []byte
		if errStd1 == nil {
			bodyStd1, errStd1 = io.ReadAll(respStd1.Body)
			_ = respStd1.Body.Close()
		}
		if errStd1 != nil {
			if allowLnetoAcceptStdReject(&c, respL1, r1, errStd1) {
				return
			}
			t.Fatalf("resp1: lneto reusable (status=%d body=%q) while std rejected (%v) on %q", respL1.StatusCode, bodyL1, errStd1, r1)
		}
		if respL1.StatusCode != respStd1.StatusCode || !bytes.Equal(bodyL1, bodyStd1) {
			t.Fatalf("resp1 mismatch: lneto=(%d,%q) std=(%d,%q)", respL1.StatusCode, bodyL1, respStd1.StatusCode, bodyStd1)
		}
		if respStd1.Close {
			t.Fatalf("resp1: lneto Reusable()=true while net/http Close=true on %q", r1)
		}

		// Run second exchange on the reused Client and compare with net/http in both directions.
		conn.advance()
		respL2, errL2 := c.Do(conn, &Request{Method: m2, Host: "example.com", Target: "/2"})
		var bodyL2 []byte
		if errL2 == nil {
			bodyL2, errL2 = io.ReadAll(respL2.Body)
		}
		reqStd2, _ := http.NewRequest(m2, "http://example.com/2", nil)
		br2 := bufio.NewReader(bytes.NewReader(r2))
		var respStd2 *http.Response
		var errStd2 error
		var skipped2 int
		var saw1xxHTTP10, saw1xxNotV1, saw1xxFraming, saw1xxDupHost bool
		for {
			respStd2, errStd2 = http.ReadResponse(br2, reqStd2)
			if errStd2 != nil {
				break
			}
			if respStd2.StatusCode >= 100 && respStd2.StatusCode <= 199 && respStd2.StatusCode != 101 {
				if respStd2.ProtoMajor == 1 && respStd2.ProtoMinor == 0 {
					saw1xxHTTP10 = true
				}
				if respStd2.ProtoMajor != 1 {
					saw1xxNotV1 = true
				}
				if len(respStd2.Header.Values("Content-Length")) > 0 || len(respStd2.Header.Values("Transfer-Encoding")) > 0 || len(respStd2.TransferEncoding) > 0 {
					saw1xxFraming = true
				}
				if len(respStd2.Header.Values("Host")) > 1 {
					saw1xxDupHost = true
				}
				skipped2++
				if skipped2 <= defaultMax1xx {
					_ = respStd2.Body.Close()
					continue
				}
			}
			break
		}
		var bodyStd2 []byte
		if errStd2 == nil {
			if respStd2.StatusCode == 101 {
				bodyStd2, errStd2 = io.ReadAll(br2)
			} else {
				bodyStd2, errStd2 = io.ReadAll(respStd2.Body)
			}
			_ = respStd2.Body.Close()
		}
		if errL2 == nil && errStd2 == nil {
			if respL2.StatusCode != respStd2.StatusCode || !bytes.Equal(bodyL2, bodyStd2) {
				t.Fatalf("resp2 mismatch after keep-alive: lneto=(%d,%q) std=(%d,%q) on r1=%q r2=%q",
					respL2.StatusCode, bodyL2, respStd2.StatusCode, bodyStd2, r1, r2)
			}
			if respL2.Body.Reusable() && respStd2.Close {
				t.Fatalf("resp2: lneto reusable while std closes on r1=%q r2=%q", r1, r2)
			}
		} else if errL2 == nil && errStd2 != nil {
			if !allowLnetoAcceptStdReject(&c, respL2, r2, errStd2) {
				t.Fatalf("resp2: lneto accepted (%d,%q) while std rejected (%v) on r1=%q r2=%q",
					respL2.StatusCode, bodyL2, errStd2, r1, r2)
			}
		} else if errL2 != nil && errStd2 == nil {
			info2 := stdRespInfo{
				resp:          respStd2,
				skipped1xx:    skipped2,
				saw1xxHTTP10:  saw1xxHTTP10,
				saw1xxNotV1:   saw1xxNotV1,
				saw1xxFraming: saw1xxFraming,
				saw1xxDupHost: saw1xxDupHost,
			}
			if !allowLnetoRejectStdAccept(errL2, r2, info2, cfg) {
				t.Fatalf("resp2: lneto rejected (%v) while std accepted (%d,%q) on r1=%q r2=%q",
					errL2, respStd2.StatusCode, bodyStd2, r1, r2)
			}
		}
	})
}
