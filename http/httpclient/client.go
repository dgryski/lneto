package httpclient

import (
	"io"
	"log/slog"

	"github.com/soypat/lneto"
	"github.com/soypat/lneto/http/httpraw"
	"github.com/soypat/lneto/internal"
)

const defaultMax1xx = 5

// ClientConfig configures a [Client]. Limits must be positive so zero never
// means unlimited.
type ClientConfig struct {
	// Required [>=httpraw.MinimumHeaderV1BufferLength, <=httpraw.MaxKVBufferLen]
	// caller-owned buffer used for request headers then response headers.
	HeaderBuf []byte
	// Required [>0] max response header fields to parse.
	MaxFields int
	// Required [>0] max bytes in a chunk-size or trailer line, excluding CRLF.
	MaxBodyLine int
	// Optional [>=0] max total trailer bytes, 0 defaults to MaxBodyLine.
	MaxTrailers int
	// Optional [>=0] max non-101 1xx responses skipped, 0 defaults to 5.
	Max1xx int
	// Optional [nil returns io.ErrNoProgress] backoff for (0, nil) I/O, pair with conn deadlines.
	Backoff lneto.BackoffStrategy
	// Optional [nil disables] debug logger, never logs field values, queries, or bodies.
	Logger *slog.Logger
}

// Validate reports [lneto.ErrInvalidConfig] if cfg cannot configure a [Client].
func (cfg ClientConfig) Validate() error {
	if len(cfg.HeaderBuf) < httpraw.MinimumHeaderV1BufferLength ||
		len(cfg.HeaderBuf) > httpraw.MaxKVBufferLen ||
		cfg.MaxFields <= 0 ||
		cfg.MaxBodyLine <= 0 ||
		cfg.MaxTrailers < 0 ||
		cfg.Max1xx < 0 {
		return lneto.ErrInvalidConfig
	}
	return nil
}

// Response, Header and Body are borrowed from the Client. The next request
// write, response header read or Configure reuses their storage.
type Response struct {
	StatusCode int
	Header     *httpraw.HeaderV1
	Body       *BodyReader
}

type eofReader struct {
	r   io.Reader
	eof bool
}

func (e *eofReader) Read(p []byte) (int, error) {
	if e.eof {
		return 0, io.EOF
	}
	n, err := e.r.Read(p)
	if n < 0 || n > len(p) {
		return 0, lneto.ErrMismatchLen
	}
	if err == io.EOF {
		e.eof = true
	}
	return n, err
}

// Client is a heapless HTTP/1.1 client over any [io.ReadWriter].
// Call [Client.Configure] before use and set deadlines on the underlying conn.
type Client struct {
	headerBuf   []byte
	maxFields   int
	max1xx      int
	backoff     lneto.BackoffStrategy
	log         internal.Logger
	req         requestWriter
	hdr         httpraw.HeaderV1
	eofR        eofReader
	resp        Response
	body        BodyReader
	skipped1xx  int
	priorClose  bool
	wroteReq    bool
	reqUpgrade  bool
	hasLiveResp bool
	hdrPending  bool // ReadResponseHeader stopped on io.ErrNoProgress and can resume.
	configured  bool
}

// Configure sets the buffers and limits for c. No heap allocations occur on
// requests after Configure returns.
func (c *Client) Configure(cfg ClientConfig) error {
	if err := cfg.Validate(); err != nil {
		return err
	}
	maxTrailers := cfg.MaxTrailers
	if maxTrailers == 0 {
		maxTrailers = cfg.MaxBodyLine
	}
	max1xx := cfg.Max1xx
	if max1xx == 0 {
		max1xx = defaultMax1xx
	}
	chunkCfg := httpraw.ChunkedConfig{
		MaxLine:     cfg.MaxBodyLine,
		MaxTrailers: maxTrailers,
	}
	if err := c.body.Configure(chunkCfg, cfg.Backoff); err != nil {
		return err
	}
	// Clamp capacity to len(cfg.HeaderBuf) so httpraw never reads into caller arena tail.
	buf := cfg.HeaderBuf[:len(cfg.HeaderBuf):len(cfg.HeaderBuf)]
	// Drop any larger reused field table when lowering MaxFields.
	if c.configured && cfg.MaxFields < c.maxFields {
		c.hdr = httpraw.HeaderV1{}
	}
	c.headerBuf = buf
	c.maxFields = cfg.MaxFields
	c.max1xx = max1xx
	c.backoff = cfg.Backoff
	c.log = internal.MakeLogger(cfg.Logger)
	c.req.configure(buf, cfg.Backoff, c.log)
	c.hdr.ConfigBufferGrowth(false)
	c.hdr.Reset(buf[:0], cfg.MaxFields)
	c.hasLiveResp = false
	c.hdrPending = false
	c.wroteReq = false
	c.reqUpgrade = false
	c.configured = true
	return nil
}

func (c *Client) liveResponseEnd() int {
	if c.hdrPending {
		return c.hdr.BufferUsed()
	}
	if !c.hasLiveResp {
		return 0
	}
	if c.body.hasSurplus() {
		return c.hdr.BufferReceived()
	}
	return c.hdr.BufferParsed()
}

// StageHeader stages an outgoing field at the tail of HeaderBuf for the next request.
// Host, Content-Length, Transfer-Encoding, Connection, and Upgrade are rejected.
func (c *Client) StageHeader(key, value string) error {
	if !c.configured {
		return lneto.ErrInvalidConfig
	}
	return c.req.stageHeader(key, value, c.liveResponseEnd())
}

// ResetRequest discards any staged outgoing request headers.
func (c *Client) ResetRequest() {
	c.req.resetRequest()
}

// WriteRequest validates and writes req plus staged headers to w.
// Close the connection on [ErrRequestNoProgress]. A partial send cannot resume.
func (c *Client) WriteRequest(w io.Writer, req *Request) error {
	if !c.configured {
		return lneto.ErrInvalidConfig
	}
	plan, err := c.req.prepare(w, req)
	if err != nil {
		return err // Nothing written, the previous response stays readable.
	}
	// The request header overwrites HeaderBuf, which ends the previous response.
	c.hasLiveResp = false
	c.hdrPending = false
	c.wroteReq = true
	c.reqUpgrade = req.Upgrade != ""
	c.body.resetInvalid()
	err = c.req.send(w, req, plan)
	if err != nil {
		c.wroteReq = false
		c.reqUpgrade = false
		if err == io.ErrNoProgress {
			return ErrRequestNoProgress
		}
		return err
	}
	return nil
}

// ReadResponseHeader reads the response header from r, skipping non-101 1xx
// responses up to Max1xx. After io.ErrNoProgress, call it again to resume.
func (c *Client) ReadResponseHeader(r io.Reader, reqMethod string, reqClose bool) (*Response, error) {
	if !c.configured {
		return nil, lneto.ErrInvalidConfig
	}
	if r == nil || reqMethod == "CONNECT" {
		return nil, ErrBadRequest // A 2xx to CONNECT is a tunnel, RFC 9112 6.3.
	}
	c.eofR.r = r
	if !c.hdrPending {
		c.hasLiveResp = false
		c.body.resetInvalid()
		c.eofR.eof = false
		c.hdr.Reset(c.headerBuf[:0], 0)
		c.skipped1xx = 0
		c.priorClose = reqClose
	}
	c.hdrPending = false

	for {
		if err := c.readOneHeader(); err != nil {
			c.hdrPending = err == io.ErrNoProgress
			if !c.hdrPending {
				c.wroteReq = false
				c.reqUpgrade = false
			}
			return nil, err
		}
		code, ok := parseStatusCode(&c.hdr)
		if !ok {
			c.wroteReq = false
			c.reqUpgrade = false
			return nil, ErrBadStatusLine
		}
		if code >= 100 && code <= 199 {
			if c.hdr.Flags().HasAny(httpraw.FlagNoHTTP11) {
				c.wroteReq = false
				c.reqUpgrade = false
				return nil, ErrBadStatusLine // HTTP/1.0 forbids 1xx, RFC 9110 15.2.
			}
			if hasProhibited1xxFraming(&c.hdr) {
				c.wroteReq = false
				c.reqUpgrade = false
				return nil, ErrBadFraming // 1xx forbids CL and TE, RFC 9112 6.1, 6.2.
			}
			if code != 101 {
				if c.hdr.ConnectionClose() {
					c.priorClose = true
				}
				c.skipped1xx++
				if c.skipped1xx > c.max1xx {
					c.wroteReq = false
					c.reqUpgrade = false
					return nil, ErrTooMany1xx
				}
				surplus, err := c.hdr.Body()
				if err != nil {
					c.wroteReq = false
					c.reqUpgrade = false
					return nil, ErrBadStatusLine
				}
				rem := copy(c.headerBuf, surplus)
				c.hdr.Reset(c.headerBuf[:rem], 0)
				continue
			}
			if c.wroteReq && !c.reqUpgrade {
				c.wroteReq = false
				c.reqUpgrade = false
				return nil, ErrBadFraming // Unsolicited 101, RFC 9110 7.8, 15.2.2.
			}
		}

		c.wroteReq = false
		c.reqUpgrade = false
		mode, cl, keepAlive, err := determineFraming(&c.hdr, reqMethod, code, c.priorClose)
		if err != nil {
			return nil, err
		}
		if c.eofR.eof {
			keepAlive = false
		}
		surplus, err := c.hdr.Body()
		if err != nil {
			return nil, ErrBadStatusLine
		}
		c.body.init(mode, &c.eofR, surplus, cl, keepAlive)
		c.resp = Response{
			StatusCode: code,
			Header:     &c.hdr,
			Body:       &c.body,
		}
		c.hasLiveResp = true
		if c.log.Slog() != nil {
			internal.LogAttrs(c.log.Slog(), slog.LevelDebug, "httpclient:response",
				slog.Int("status", code),
			)
		}
		return &c.resp, nil
	}
}

// Do writes req to conn and reads the response header.
// On [io.ErrNoProgress], resume with [Client.ReadResponseHeader]. On [ErrRequestNoProgress], close conn.
func (c *Client) Do(conn io.ReadWriter, req *Request) (*Response, error) {
	if !c.configured {
		return nil, lneto.ErrInvalidConfig
	}
	if conn == nil || req == nil {
		return nil, ErrBadRequest
	}
	if err := c.WriteRequest(conn, req); err != nil {
		return nil, err
	}
	return c.ReadResponseHeader(conn, req.Method, req.Close)
}

func (c *Client) readOneHeader() error {
	var consecutiveBackoffs uint
	for {
		if c.hdr.BufferUsed() > 0 {
			raw := c.hdr.BufferRaw()
			// RFC 9112 2.2 permits skipping leading CRLF before requests, not responses.
			if raw[0] == '\r' || raw[0] == '\n' {
				return ErrBadStatusLine
			}
			const asResponse = true
			needMore, err := c.hdr.TryParse(asResponse)
			if !needMore {
				if err == nil {
					return nil
				}
				return c.mapParseError(err)
			}
		}
		free := c.hdr.BufferFree() - c.req.staged
		if free <= 0 {
			return ErrBufferTooSmall
		}
		n, rerr := c.hdr.ReadFromLimited(&c.eofR, free)
		if rerr != nil {
			if rerr == io.EOF {
				return io.ErrUnexpectedEOF
			}
			if rerr == httpraw.ErrBufferExhausted {
				return ErrBufferTooSmall
			}
			return rerr
		}
		if n == 0 {
			if c.backoff == nil {
				return io.ErrNoProgress
			}
			c.backoff.Do(consecutiveBackoffs)
			consecutiveBackoffs++
			continue
		}
		consecutiveBackoffs = 0
	}
}

func (c *Client) mapParseError(err error) error {
	switch err {
	case httpraw.ErrBufferExhausted:
		return ErrBufferTooSmall
	case httpraw.ErrHeaderTooMany:
		return ErrTooManyFields
	}
	if code, _ := c.hdr.Status(); len(code) > 0 {
		return ErrBadHeader // The status line parsed, so a field line failed.
	}
	return ErrBadStatusLine
}

func parseStatusCode(hdr *httpraw.HeaderV1) (int, bool) {
	code, _ := hdr.Status()
	if len(code) != 3 {
		return 0, false
	}
	for i := range 3 {
		if code[i] < '0' || code[i] > '9' {
			return 0, false
		}
	}
	return int(code[0]-'0')*100 + int(code[1]-'0')*10 + int(code[2]-'0'), true
}
