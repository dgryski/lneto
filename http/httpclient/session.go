package httpclient

import (
	"io"
	"strings"

	"github.com/soypat/lneto"
	"github.com/soypat/lneto/http/httpraw"
	"github.com/soypat/lneto/internal"
)

// HeaderField is one caller-supplied header for [SessionRequest].
type HeaderField struct {
	Key   string
	Value string
}

// SessionConfig configures a [Session].
type SessionConfig struct {
	Client   ClientConfig
	Redirect RedirectConfig
	// URLBuf holds resolved redirect URLs split into two halves (at least 64 bytes).
	URLBuf []byte
	Jar    *CookieJar
	// Dial opens a transport connection for scheme ("http" or "https") and host:port.
	Dial func(scheme, addr string) (io.ReadWriteCloser, error)
	// Now returns Unix seconds for cookie expiration, or nil to disable wall-clock expiry.
	Now func() int64
}

// SessionRequest describes a high-level HTTP request executed by [Session.Do].
type SessionRequest struct {
	Method        string
	URL           string
	Headers       []HeaderField
	Body          io.Reader
	ContentLength int64
	GetBody       func() (io.Reader, error) // required to replay Body on 307/308 redirects
	Close         bool
}

// Session composes [Client], URL resolution, redirects, and an optional [CookieJar]
// over a caller-provided dialer with bounded memory.
type Session struct {
	client        Client
	redirect      RedirectConfig
	urlBuf        [2][]byte
	jar           *CookieJar
	dial          func(scheme, addr string) (io.ReadWriteCloser, error)
	now           func() int64
	conn          io.ReadWriteCloser
	connOrigin    URL
	connOriginBuf [264]byte
	connOpen      bool
	lastURL       URL
	dialBuf       [264]byte
	drainBuf      [64]byte
	configured    bool
}

// Configure initializes s with caller-owned buffers and callbacks.
func (s *Session) Configure(cfg SessionConfig) error {
	if cfg.Dial == nil || len(cfg.URLBuf) < 64 || cfg.Redirect.MaxRedirects < 0 || cfg.Redirect.MaxBodyDrain < 0 {
		return lneto.ErrInvalidConfig
	}
	if err := s.client.Configure(cfg.Client); err != nil {
		return err
	}
	s.Close()
	half := len(cfg.URLBuf) / 2
	s.urlBuf[0] = cfg.URLBuf[:half:half]
	s.urlBuf[1] = cfg.URLBuf[half : half*2 : half*2]
	s.redirect = cfg.Redirect
	if s.redirect.MaxBodyDrain == 0 {
		s.redirect.MaxBodyDrain = defaultMaxRedirectBodyDrain
	}
	s.jar = cfg.Jar
	s.dial = cfg.Dial
	s.now = cfg.Now
	s.lastURL = URL{}
	s.configured = true
	return nil
}

// Close closes any active keep-alive connection held by s.
func (s *Session) Close() error {
	s.client.body.resetInvalid()
	if !s.connOpen {
		return nil
	}
	err := s.conn.Close()
	s.conn = nil
	s.connOpen = false
	return err
}

// LastURL returns the last hop URL attempted by [Session.Do].
// Its fields borrow the request URL or URLBuf until the next Do or Configure.
func (s *Session) LastURL() URL { return s.lastURL }

// Do sends sreq, applying cookies and following redirects per SessionConfig.
// The returned Response is borrowed from s until the next Do, Configure, or Close.
func (s *Session) Do(sreq *SessionRequest) (*Response, error) {
	if !s.configured {
		return nil, lneto.ErrInvalidConfig
	}
	if sreq == nil {
		return nil, ErrBadRequest
	}
	curURL, err := ParseURL(sreq.URL)
	if err != nil {
		return nil, err
	}
	target := curURL.Path
	if curURL.Query != "" {
		if raw, ok := rawTargetFromURL(sreq.URL, curURL); ok {
			target = raw
		} else {
			if len(curURL.Path)+1+len(curURL.Query) > len(s.urlBuf[0]) {
				return nil, ErrBufferTooSmall
			}
			target = bytesToString(curURL.AppendTarget(s.urlBuf[0][:0]))
		}
	}
	req := Request{
		Method:        sreq.Method,
		Host:          curURL.Host,
		Target:        target,
		Body:          sreq.Body,
		ContentLength: sreq.ContentLength,
		Close:         sreq.Close,
	}

	var hops int
	var urlSlot int
	var strippedAuth, droppedBody bool

	for {
		if _, _, _, err := validateRequest(&req); err != nil {
			return nil, err
		}
		now := s.nowUnix()
		s.client.hasLiveResp = false
		s.client.ResetRequest()
		if err := s.stageHopHeaders(sreq.Headers, curURL, now, strippedAuth, droppedBody); err != nil {
			s.client.ResetRequest()
			return nil, err
		}
		s.lastURL = curURL
		if err := s.ensureConn(curURL); err != nil {
			s.client.ResetRequest()
			return nil, err
		}
		resp, err := s.client.Do(s.conn, &req)
		if err != nil {
			_ = s.Close()
			return nil, err
		}
		if s.jar != nil {
			s.jar.SetCookies(curURL, resp.Header, now)
		}
		if s.redirect.MaxRedirects == 0 {
			return resp, nil
		}

		nextSlot := 1 - urlSlot
		res, err := NextRedirect(s.urlBuf[nextSlot], curURL, &req, resp.StatusCode, resp.Header, s.redirect)
		if err != nil {
			_ = s.Close()
			return nil, err
		}
		if !res.Follow {
			return resp, nil
		}
		hops++
		if hops > s.redirect.MaxRedirects {
			_ = s.Close()
			return nil, ErrTooManyRedirects
		}
		if s.redirect.CheckRedirect != nil {
			if err := s.redirect.CheckRedirect(res.URL, hops); err != nil {
				_ = s.Close()
				return nil, err
			}
		}
		if res.Request.Body != nil {
			if sreq.GetBody == nil {
				_ = s.Close()
				return nil, ErrCannotReplayBody
			}
			b, err := sreq.GetBody()
			if err != nil {
				_ = s.Close()
				return nil, err
			}
			res.Request.Body = b
		}

		if res.SameOrigin && !req.Close && s.drainForReuse(resp.Body) {
			// Keep s.conn open for the same-origin next hop.
		} else {
			_ = s.Close()
		}
		if res.StripAuth {
			strippedAuth = true
		}
		if res.DropBodyHeader {
			droppedBody = true
		}
		curURL = res.URL
		req = res.Request
		urlSlot = nextSlot
	}
}

func (s *Session) ensureConn(u URL) error {
	if s.connOpen {
		if s.connOrigin.SameOrigin(u) && s.client.body.Reusable() {
			return nil
		}
		_ = s.Close()
	}
	if len(u.Hostname)+len(u.EffectivePort())+3 > len(s.dialBuf) || len(u.Host) > len(s.connOriginBuf) {
		return ErrBufferTooSmall
	}
	dialAddr := bytesToString(u.AppendDialAddr(s.dialBuf[:0]))
	conn, err := s.dial(u.Scheme, dialAddr)
	if err != nil {
		return err
	}
	s.client.body.resetInvalid()
	// Copy origin host into dedicated storage so ping-pong urlBuf never aliases connOrigin.
	n := copy(s.connOriginBuf[:], u.Host)
	hostCopy := bytesToString(s.connOriginBuf[:n])
	hostname, port := splitHostPort(hostCopy)
	s.conn = conn
	s.connOrigin = URL{Scheme: u.Scheme, Host: hostCopy, Hostname: hostname, Port: port}
	s.connOpen = true
	return nil
}

func (s *Session) drainForReuse(b *BodyReader) bool {
	var drained int
	for {
		n, err := b.Read(s.drainBuf[:])
		drained += n
		if err == io.EOF {
			return b.Reusable()
		}
		if err != nil || drained > s.redirect.MaxBodyDrain {
			return false
		}
	}
}

func (s *Session) nowUnix() int64 {
	if s.now == nil {
		return 0
	}
	return s.now()
}

// stageHopHeaders stages caller headers and merges caller and jar cookies into
// one Cookie header field (RFC 6265 5.4).
func (s *Session) stageHopHeaders(headers []HeaderField, u URL, now int64, strippedAuth, droppedBody bool) error {
	var callerCookieLen int
	for _, h := range headers {
		if strippedAuth && IsSensitiveRedirectHeader(h.Key) {
			continue
		}
		if droppedBody && IsBodyHeader(h.Key) {
			continue
		}
		if internal.EqualFoldASCII(h.Key, "Cookie") {
			if !httpraw.ValidFieldValue(h.Value) {
				return ErrBadRequest
			}
			if len(h.Value) > 0 {
				if callerCookieLen > 0 {
					callerCookieLen += 2
				}
				callerCookieLen += len(h.Value)
			}
			continue
		}
		if err := s.client.StageHeader(h.Key, h.Value); err != nil {
			return err
		}
	}
	var m, jarLen int
	if s.jar != nil {
		m, jarLen = s.jar.matchCookies(u, now)
	}
	totalCookieLen := callerCookieLen + jarLen
	if callerCookieLen > 0 && jarLen > 0 {
		totalCookieLen += 2
	}
	if totalCookieLen == 0 {
		return nil
	}
	dst, err := s.client.req.reserveStagedHeader("Cookie", totalCookieLen, s.client.liveResponseEnd())
	if err != nil {
		return err
	}
	off := 0
	for _, h := range headers {
		if strippedAuth && IsSensitiveRedirectHeader(h.Key) {
			continue
		}
		if !internal.EqualFoldASCII(h.Key, "Cookie") || len(h.Value) == 0 {
			continue
		}
		if off > 0 {
			dst[off] = ';'
			dst[off+1] = ' '
			off += 2
		}
		off += copy(dst[off:], h.Value)
	}
	if m > 0 {
		if off > 0 {
			dst[off] = ';'
			dst[off+1] = ' '
			off += 2
		}
		s.jar.writeMatched(dst[off:], m)
	}
	return nil
}

func rawTargetFromURL(raw string, u URL) (string, bool) {
	if hash := strings.IndexByte(raw, '#'); hash >= 0 {
		raw = raw[:hash]
	}
	off := len(u.Scheme) + len("://") + len(u.Host)
	if off < len(raw) && raw[off] == '/' {
		return raw[off:], true
	}
	return "", false
}
