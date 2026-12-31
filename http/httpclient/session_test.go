package httpclient

import (
	"bytes"
	"errors"
	"io"
	"strings"
	"testing"
)

type scriptedExchange struct {
	wantReqContains []string
	wantReqAbsent   []string
	resp            string
}

type scriptedSessionConn struct {
	exch   []scriptedExchange
	idx    int
	inPos  int
	reqBuf bytes.Buffer
	closed bool
	t      *testing.T
}

func (c *scriptedSessionConn) Write(p []byte) (int, error) {
	c.reqBuf.Write(p)
	return len(p), nil
}

func (c *scriptedSessionConn) Read(p []byte) (int, error) {
	if c.idx >= len(c.exch) {
		return 0, io.EOF
	}
	if c.inPos == 0 {
		req := c.reqBuf.String()
		c.reqBuf.Reset()
		ex := c.exch[c.idx]
		for _, sub := range ex.wantReqContains {
			if !strings.Contains(req, sub) {
				c.t.Errorf("exchange %d: request %q missing %q", c.idx, req, sub)
			}
		}
		for _, sub := range ex.wantReqAbsent {
			if strings.Contains(req, sub) {
				c.t.Errorf("exchange %d: request %q unexpectedly contained %q", c.idx, req, sub)
			}
		}
	}
	resp := c.exch[c.idx].resp
	n := copy(p, resp[c.inPos:])
	c.inPos += n
	if c.inPos >= len(resp) {
		c.idx++
		c.inPos = 0
	}
	return n, nil
}

func (c *scriptedSessionConn) Close() error {
	c.closed = true
	return nil
}

func TestSessionRedirectsCookiesAndAuthStripping(t *testing.T) {
	var jar CookieJar
	if err := jar.Configure(CookieJarConfig{
		Buf:        make([]byte, 512),
		MaxCookies: 8,
	}); err != nil {
		t.Fatal(err)
	}

	var dials []string
	conn1 := &scriptedSessionConn{
		t: t,
		exch: []scriptedExchange{
			{
				wantReqContains: []string{"POST /login HTTP/1.1\r\n", "Host: a.example\r\n", "Authorization: Bearer secret\r\n", "Content-Type: text/plain\r\n", "creds"},
				resp:            "HTTP/1.1 302 Found\r\nLocation: /welcome\r\nSet-Cookie: sid=abc; Path=/; Secure\r\nContent-Length: 4\r\n\r\nmove",
			},
			{
				// Same-origin hop reuses conn1, rewrites POST->GET, drops Content-Type, keeps Authorization, sends Cookie.
				wantReqContains: []string{"GET /welcome HTTP/1.1\r\n", "Host: a.example\r\n", "Authorization: Bearer secret\r\n", "Cookie: sid=abc\r\n"},
				wantReqAbsent:   []string{"Content-Type:", "creds"},
				resp:            "HTTP/1.1 302 Found\r\nLocation: https://b.example/final\r\nContent-Length: 0\r\n\r\n",
			},
		},
	}
	conn2 := &scriptedSessionConn{
		t: t,
		exch: []scriptedExchange{
			{
				// Cross-origin hop dials b.example, strips Authorization and a.example Cookie.
				wantReqContains: []string{"GET /final HTTP/1.1\r\n", "Host: b.example\r\n"},
				wantReqAbsent:   []string{"Authorization:", "Cookie:", "secret", "sid=abc"},
				resp:            "HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\ndone",
			},
		},
	}

	var s Session
	if err := s.Configure(SessionConfig{
		Client: ClientConfig{
			HeaderBuf:   make([]byte, 512),
			MaxFields:   16,
			MaxBodyLine: 128,
		},
		Redirect: RedirectConfig{MaxRedirects: 5},
		URLBuf:   make([]byte, 256),
		Jar:      &jar,
		Dial: func(scheme, addr string) (io.ReadWriteCloser, error) {
			dials = append(dials, scheme+"://"+addr)
			if addr == "a.example:443" {
				return conn1, nil
			}
			return conn2, nil
		},
	}); err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	resp, err := s.Do(&SessionRequest{
		Method: "POST",
		URL:    "https://a.example/login",
		Headers: []HeaderField{
			{Key: "Authorization", Value: "Bearer secret"},
			{Key: "Content-Type", Value: "text/plain"},
		},
		Body:          strings.NewReader("creds"),
		ContentLength: 5,
	})
	if err != nil {
		t.Fatalf("Session.Do: %v", err)
	}
	got, err := io.ReadAll(resp.Body)
	if err != nil || resp.StatusCode != 200 || string(got) != "done" {
		t.Fatalf("got status=%d body=%q err=%v", resp.StatusCode, got, err)
	}
	if len(dials) != 2 || dials[0] != "https://a.example:443" || dials[1] != "https://b.example:443" {
		t.Fatalf("dials = %v, want 2 dials (reusing conn1 on same-origin hop)", dials)
	}
	if !conn1.closed {
		t.Fatal("expected conn1 closed before cross-origin hop")
	}
	if final := string(s.LastURL().AppendString(nil)); final != "https://b.example/final" {
		t.Fatalf("LastURL = %q", final)
	}
}

func TestSessionRedirectErrorsAndReplay(t *testing.T) {
	// 1. Redirect loop hits ErrTooManyRedirects.
	t.Run("redirect loop", func(t *testing.T) {
		var s Session
		if err := s.Configure(SessionConfig{
			Client:   ClientConfig{HeaderBuf: make([]byte, 256), MaxFields: 8, MaxBodyLine: 64},
			Redirect: RedirectConfig{MaxRedirects: 2},
			URLBuf:   make([]byte, 256),
			Dial: func(string, string) (io.ReadWriteCloser, error) {
				return &scriptedSessionConn{t: t, exch: []scriptedExchange{
					{resp: "HTTP/1.1 302 Found\r\nLocation: /loop\r\nContent-Length: 0\r\n\r\n"},
					{resp: "HTTP/1.1 302 Found\r\nLocation: /loop\r\nContent-Length: 0\r\n\r\n"},
					{resp: "HTTP/1.1 302 Found\r\nLocation: /loop\r\nContent-Length: 0\r\n\r\n"},
				}}, nil
			},
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := s.Do(&SessionRequest{Method: "GET", URL: "https://a.example/loop"}); !errors.Is(err, ErrTooManyRedirects) {
			t.Fatalf("err = %v, want %v", err, ErrTooManyRedirects)
		}
	})

	// 307 without GetBody fails with ErrCannotReplayBody, with GetBody succeeds.
	t.Run("307 body replay", func(t *testing.T) {
		newSession := func(exch []scriptedExchange) *Session {
			var s Session
			if err := s.Configure(SessionConfig{
				Client:   ClientConfig{HeaderBuf: make([]byte, 256), MaxFields: 8, MaxBodyLine: 64},
				Redirect: RedirectConfig{MaxRedirects: 2},
				URLBuf:   make([]byte, 256),
				Dial: func(string, string) (io.ReadWriteCloser, error) {
					return &scriptedSessionConn{t: t, exch: exch}, nil
				},
			}); err != nil {
				t.Fatal(err)
			}
			return &s
		}

		s1 := newSession([]scriptedExchange{
			{resp: "HTTP/1.1 307 Temporary Redirect\r\nLocation: /v2\r\nContent-Length: 0\r\n\r\n"},
		})
		if _, err := s1.Do(&SessionRequest{
			Method: "POST", URL: "https://a.example/v1",
			Body: strings.NewReader("abc"), ContentLength: 3,
		}); !errors.Is(err, ErrCannotReplayBody) {
			t.Fatalf("without GetBody: err = %v, want %v", err, ErrCannotReplayBody)
		}

		s2 := newSession([]scriptedExchange{
			{wantReqContains: []string{"POST /v1", "abc"}, resp: "HTTP/1.1 307 Temporary Redirect\r\nLocation: /v2\r\nContent-Length: 0\r\n\r\n"},
			{wantReqContains: []string{"POST /v2", "abc"}, resp: "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"},
		})
		resp, err := s2.Do(&SessionRequest{
			Method: "POST", URL: "https://a.example/v1",
			Body: strings.NewReader("abc"), ContentLength: 3,
			GetBody: func() (io.Reader, error) { return strings.NewReader("abc"), nil },
		})
		if err != nil {
			t.Fatalf("with GetBody: %v", err)
		}
		got, err := io.ReadAll(resp.Body)
		if err != nil || string(got) != "ok" {
			t.Fatalf("body = %q err=%v", got, err)
		}
	})

	// 3. CheckRedirect policy hook blocks disallowed host (SSRF guard).
	t.Run("CheckRedirect policy", func(t *testing.T) {
		errBlocked := errors.New("host not allowed")
		var s Session
		if err := s.Configure(SessionConfig{
			Client: ClientConfig{HeaderBuf: make([]byte, 256), MaxFields: 8, MaxBodyLine: 64},
			Redirect: RedirectConfig{
				MaxRedirects: 3,
				CheckRedirect: func(next URL, _ int) error {
					if next.Hostname == "169.254.169.254" {
						return errBlocked
					}
					return nil
				},
			},
			URLBuf: make([]byte, 256),
			Dial: func(string, string) (io.ReadWriteCloser, error) {
				return &scriptedSessionConn{t: t, exch: []scriptedExchange{
					{resp: "HTTP/1.1 302 Found\r\nLocation: https://169.254.169.254/meta\r\nContent-Length: 0\r\n\r\n"},
				}}, nil
			},
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := s.Do(&SessionRequest{Method: "GET", URL: "https://a.example/"}); !errors.Is(err, errBlocked) {
			t.Fatalf("err = %v, want %v", err, errBlocked)
		}
	})
}

func TestSessionCookieMergePreDialAndLongURLs(t *testing.T) {
	t.Run("merge caller and jar cookies into one header", func(t *testing.T) {
		var jar CookieJar
		if err := jar.Configure(CookieJarConfig{Buf: make([]byte, 256), MaxCookies: 8}); err != nil {
			t.Fatal(err)
		}
		u, _ := ParseURL("https://a.example/")
		sc, _ := ParseSetCookie([]byte("sid=jar; Path=/; Secure"))
		jar.SetCookie(u, sc, 0)

		var captured bytes.Buffer
		conn := &scriptedSessionConn{
			t: t,
			exch: []scriptedExchange{
				{
					wantReqContains: []string{"Cookie: c1=one; c2=two; sid=jar\r\n"},
					resp:            "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
				},
			},
		}
		var s Session
		if err := s.Configure(SessionConfig{
			Client: ClientConfig{HeaderBuf: make([]byte, 512), MaxFields: 16, MaxBodyLine: 128},
			URLBuf: make([]byte, 128),
			Jar:    &jar,
			Dial: func(string, string) (io.ReadWriteCloser, error) {
				return struct {
					io.Reader
					io.Writer
					io.Closer
				}{
					Reader: conn,
					Writer: io.MultiWriter(conn, &captured),
					Closer: conn,
				}, nil
			},
		}); err != nil {
			t.Fatal(err)
		}
		defer s.Close()

		resp, err := s.Do(&SessionRequest{
			Method: "GET",
			URL:    "https://a.example/app",
			Headers: []HeaderField{
				{Key: "Cookie", Value: "c1=one"},
				{Key: "Cookie", Value: ""},
				{Key: "Cookie", Value: "c2=two"},
			},
		})
		if err != nil {
			t.Fatalf("Do: %v", err)
		}
		if _, err := io.ReadAll(resp.Body); err != nil {
			t.Fatal(err)
		}
		if n := strings.Count(captured.String(), "\r\nCookie:"); n != 1 {
			t.Fatalf("Cookie header count = %d, want 1 in %q", n, captured.String())
		}
	})

	t.Run("invalid request or header does not dial", func(t *testing.T) {
		var dials int
		var s Session
		if err := s.Configure(SessionConfig{
			Client: ClientConfig{HeaderBuf: make([]byte, 128), MaxFields: 8, MaxBodyLine: 64},
			URLBuf: make([]byte, 128),
			Dial: func(string, string) (io.ReadWriteCloser, error) {
				dials++
				return &scriptedSessionConn{t: t, exch: []scriptedExchange{
					{resp: "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"},
				}}, nil
			},
		}); err != nil {
			t.Fatal(err)
		}
		defer s.Close()

		if _, err := s.Do(&SessionRequest{Method: "BAD METHOD", URL: "https://a.example/"}); !errors.Is(err, ErrBadRequest) {
			t.Fatalf("bad method: err = %v, want %v", err, ErrBadRequest)
		}
		if _, err := s.Do(&SessionRequest{
			Method:  "GET",
			URL:     "https://a.example/",
			Headers: []HeaderField{{Key: "Cookie", Value: "bad\r\n"}},
		}); !errors.Is(err, ErrBadRequest) {
			t.Fatalf("bad cookie header: err = %v, want %v", err, ErrBadRequest)
		}
		if _, err := s.Do(&SessionRequest{
			Method:  "GET",
			URL:     "https://a.example/",
			Headers: []HeaderField{{Key: "X-Big", Value: strings.Repeat("a", 200)}},
		}); !errors.Is(err, ErrBufferTooSmall) {
			t.Fatalf("oversized header: err = %v, want %v", err, ErrBufferTooSmall)
		}
		if dials != 0 {
			t.Fatalf("dials = %d, want 0 on pre-send validation errors", dials)
		}

		resp, err := s.Do(&SessionRequest{Method: "GET", URL: "https://a.example/"})
		if err != nil {
			t.Fatalf("valid follow-up Do: %v", err)
		}
		if _, err := io.ReadAll(resp.Body); err != nil {
			t.Fatal(err)
		}
		if dials != 1 {
			t.Fatalf("dials = %d, want 1 after valid request", dials)
		}
	})

	t.Run("long query URL and long hostname", func(t *testing.T) {
		longHost := strings.Repeat("a.", 80) + "example.com" // 171 bytes
		longQuery := "q=" + strings.Repeat("x", 320)
		var dialedAddr string
		var s Session
		if err := s.Configure(SessionConfig{
			Client: ClientConfig{HeaderBuf: make([]byte, 1024), MaxFields: 8, MaxBodyLine: 64},
			URLBuf: make([]byte, 128),
			Dial: func(scheme, addr string) (io.ReadWriteCloser, error) {
				dialedAddr = scheme + "://" + addr
				return &scriptedSessionConn{t: t, exch: []scriptedExchange{
					{
						wantReqContains: []string{"GET /search?" + longQuery + " HTTP/1.1\r\n", "Host: " + longHost + "\r\n"},
						resp:            "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
					},
					{
						wantReqContains: []string{"GET /?bare=1 HTTP/1.1\r\n"},
						resp:            "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
					},
				}}, nil
			},
		}); err != nil {
			t.Fatal(err)
		}
		defer s.Close()

		resp, err := s.Do(&SessionRequest{Method: "GET", URL: "https://" + longHost + "/search?" + longQuery + "#frag"})
		if err != nil {
			t.Fatalf("long URL Do: %v", err)
		}
		if _, err := io.ReadAll(resp.Body); err != nil {
			t.Fatal(err)
		}
		if dialedAddr != "https://"+longHost+":443" {
			t.Fatalf("dialed = %q", dialedAddr)
		}
		// Reuse connection for bare-query URL without explicit path slash.
		resp, err = s.Do(&SessionRequest{Method: "GET", URL: "https://" + longHost + "?bare=1"})
		if err != nil {
			t.Fatalf("bare query Do: %v", err)
		}
		if _, err := io.ReadAll(resp.Body); err != nil {
			t.Fatal(err)
		}
	})
}
