package httpclient

import (
	"errors"
	"runtime"
	"strings"
	"testing"

	"github.com/soypat/lneto/http/httpraw"
)

func parseRespHeaderForTest(t *testing.T, raw string) *httpraw.HeaderV1 {
	t.Helper()
	var hdr httpraw.HeaderV1
	buf := make([]byte, len(raw), len(raw)+16)
	copy(buf, raw)
	hdr.Reset(buf, 16)
	if err := hdr.ParseBytes(true, buf); err != nil {
		t.Fatalf("ParseBytes(%q): %v", raw, err)
	}
	return &hdr
}

func TestNextRedirect(t *testing.T) {
	baseHTTPS, _ := ParseURL("https://example.com/a/b?old=1")
	baseHTTP, _ := ParseURL("http://example.com/a/b")
	body := strings.NewReader("payload")

	tests := []struct {
		name       string
		base       URL
		req        Request
		status     int
		rawHdr     string
		cfg        RedirectConfig
		wantFollow bool
		wantURL    string
		wantMethod string
		wantTarget string
		wantSame   bool
		wantStrip  bool
		wantDrop   bool
		wantHasBdy bool
		wantErr    error
	}{
		{
			name:       "200 does not follow",
			base:       baseHTTPS,
			req:        Request{Method: "GET", Host: "example.com", Target: "/a/b?old=1"},
			status:     200,
			rawHdr:     "HTTP/1.1 200 OK\r\nLocation: /other\r\n\r\n",
			wantFollow: false,
		},
		{
			name:       "304 does not follow",
			base:       baseHTTPS,
			req:        Request{Method: "GET", Host: "example.com", Target: "/a/b"},
			status:     304,
			rawHdr:     "HTTP/1.1 304 Not Modified\r\nLocation: /other\r\n\r\n",
			wantFollow: false,
		},
		{
			name:       "302 without Location does not follow",
			base:       baseHTTPS,
			req:        Request{Method: "GET", Host: "example.com", Target: "/a/b"},
			status:     302,
			rawHdr:     "HTTP/1.1 302 Found\r\nContent-Length: 0\r\n\r\n",
			wantFollow: false,
		},
		{
			name:       "301 relative same-origin rewrites POST to GET",
			base:       baseHTTPS,
			req:        Request{Method: "POST", Host: "example.com", Target: "/a/b", Body: body, ContentLength: 7},
			status:     301,
			rawHdr:     "HTTP/1.1 301 Moved Permanently\r\nLocation: ../next?k=2#frag\r\n\r\n",
			wantFollow: true,
			wantURL:    "https://example.com/next?k=2",
			wantMethod: "GET",
			wantTarget: "/next?k=2",
			wantSame:   true,
			wantStrip:  false,
			wantDrop:   true,
			wantHasBdy: false,
		},
		{
			name:       "302 preserves HEAD",
			base:       baseHTTPS,
			req:        Request{Method: "HEAD", Host: "example.com", Target: "/a/b"},
			status:     302,
			rawHdr:     "HTTP/1.1 302 Found\r\nLocation: /new\r\n\r\n",
			wantFollow: true,
			wantURL:    "https://example.com/new",
			wantMethod: "HEAD",
			wantTarget: "/new",
			wantSame:   true,
		},
		{
			name:       "303 rewrites PUT to GET and drops body",
			base:       baseHTTPS,
			req:        Request{Method: "PUT", Host: "example.com", Target: "/a/b", Body: body, ContentLength: 7},
			status:     303,
			rawHdr:     "HTTP/1.1 303 See Other\r\nLocation: /done\r\n\r\n",
			wantFollow: true,
			wantURL:    "https://example.com/done",
			wantMethod: "GET",
			wantTarget: "/done",
			wantSame:   true,
			wantDrop:   true,
			wantHasBdy: false,
		},
		{
			name:       "307 preserves POST and body",
			base:       baseHTTPS,
			req:        Request{Method: "POST", Host: "example.com", Target: "/a/b", Body: body, ContentLength: 7},
			status:     307,
			rawHdr:     "HTTP/1.1 307 Temporary Redirect\r\nLocation: /retry\r\n\r\n",
			wantFollow: true,
			wantURL:    "https://example.com/retry",
			wantMethod: "POST",
			wantTarget: "/retry",
			wantSame:   true,
			wantDrop:   false,
			wantHasBdy: true,
		},
		{
			name:       "308 cross-origin preserves POST and strips auth",
			base:       baseHTTPS,
			req:        Request{Method: "POST", Host: "example.com", Target: "/a/b", Body: body, ContentLength: 7},
			status:     308,
			rawHdr:     "HTTP/1.1 308 Permanent Redirect\r\nLocation: https://other.example/upload\r\n\r\n",
			wantFollow: true,
			wantURL:    "https://other.example/upload",
			wantMethod: "POST",
			wantTarget: "/upload",
			wantSame:   false,
			wantStrip:  true,
			wantDrop:   false,
			wantHasBdy: true,
		},
		{
			name:       "http to https upgrade allowed and cross-origin",
			base:       baseHTTP,
			req:        Request{Method: "GET", Host: "example.com", Target: "/a/b"},
			status:     301,
			rawHdr:     "HTTP/1.1 301 Moved\r\nLocation: https://example.com/a/b\r\n\r\n",
			wantFollow: true,
			wantURL:    "https://example.com/a/b",
			wantMethod: "GET",
			wantTarget: "/a/b",
			wantSame:   false,
			wantStrip:  true,
		},
		{
			name:    "https to http downgrade refused by default",
			base:    baseHTTPS,
			req:     Request{Method: "GET", Host: "example.com", Target: "/a/b"},
			status:  302,
			rawHdr:  "HTTP/1.1 302 Found\r\nLocation: http://example.com/plain\r\n\r\n",
			wantErr: ErrHTTPSDowngrade,
		},
		{
			name:       "https to http downgrade allowed when opted in",
			base:       baseHTTPS,
			req:        Request{Method: "GET", Host: "example.com", Target: "/a/b"},
			status:     302,
			rawHdr:     "HTTP/1.1 302 Found\r\nLocation: http://example.com/plain\r\n\r\n",
			cfg:        RedirectConfig{AllowDowngrade: true},
			wantFollow: true,
			wantURL:    "http://example.com/plain",
			wantMethod: "GET",
			wantTarget: "/plain",
			wantSame:   false,
			wantStrip:  true,
		},
		{
			name:    "duplicate Location header rejected",
			base:    baseHTTPS,
			req:     Request{Method: "GET", Host: "example.com", Target: "/"},
			status:  302,
			rawHdr:  "HTTP/1.1 302 Found\r\nLocation: /a\r\nLocation: /b\r\n\r\n",
			wantErr: ErrBadRedirect,
		},
		{
			name:    "non-http Location scheme rejected",
			base:    baseHTTPS,
			req:     Request{Method: "GET", Host: "example.com", Target: "/"},
			status:  302,
			rawHdr:  "HTTP/1.1 302 Found\r\nLocation: file:///etc/passwd\r\n\r\n",
			wantErr: ErrBadRedirect,
		},
		{
			name:    "userinfo in Location rejected",
			base:    baseHTTPS,
			req:     Request{Method: "GET", Host: "example.com", Target: "/"},
			status:  302,
			rawHdr:  "HTTP/1.1 302 Found\r\nLocation: https://user:pass@evil.com/\r\n\r\n",
			wantErr: ErrBadRedirect,
		},
	}

	var dst [256]byte
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			hdr := parseRespHeaderForTest(t, tc.rawHdr)
			res, err := NextRedirect(dst[:], tc.base, &tc.req, tc.status, hdr, tc.cfg)
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("err = %v, want %v", err, tc.wantErr)
			}
			if tc.wantErr != nil {
				return
			}
			if res.Follow != tc.wantFollow {
				t.Fatalf("Follow = %v, want %v", res.Follow, tc.wantFollow)
			}
			if !tc.wantFollow {
				return
			}
			if gotURL := string(res.URL.AppendString(nil)); gotURL != tc.wantURL {
				t.Fatalf("URL = %q, want %q", gotURL, tc.wantURL)
			}
			if res.Request.Method != tc.wantMethod || res.Request.Target != tc.wantTarget {
				t.Fatalf("req = (%q, %q), want (%q, %q)", res.Request.Method, res.Request.Target, tc.wantMethod, tc.wantTarget)
			}
			if res.SameOrigin != tc.wantSame || res.StripAuth != tc.wantStrip || res.DropBodyHeader != tc.wantDrop {
				t.Fatalf("flags same=%v strip=%v drop=%v, want %v %v %v", res.SameOrigin, res.StripAuth, res.DropBodyHeader, tc.wantSame, tc.wantStrip, tc.wantDrop)
			}
			if (res.Request.Body != nil) != tc.wantHasBdy {
				t.Fatalf("hasBody = %v, want %v", res.Request.Body != nil, tc.wantHasBdy)
			}
		})
	}

	// Empty Location returns Follow=false without error.
	hdrEmpty := parseRespHeaderForTest(t, "HTTP/1.1 302 Found\r\nLocation:\r\n\r\n")
	resEmpty, err := NextRedirect(dst[:], baseHTTPS, &Request{Method: "GET", Host: "example.com", Target: "/"}, 302, hdrEmpty, RedirectConfig{})
	if err != nil || resEmpty.Follow {
		t.Fatalf("empty Location: follow=%v err=%v", resEmpty.Follow, err)
	}

	// Exact-fit dst holds Host + Path + '?' + Query without duplicating the target.
	hdrQ := parseRespHeaderForTest(t, "HTTP/1.1 302 Found\r\nLocation: /next/path?a=1&b=2\r\n\r\n")
	exactNeed := len("example.com") + len("/next/path") + 1 + len("a=1&b=2")
	exactBuf := make([]byte, exactNeed)
	resQ, err := NextRedirect(exactBuf, baseHTTPS, &Request{Method: "GET", Host: "example.com", Target: "/"}, 302, hdrQ, RedirectConfig{})
	if err != nil || !resQ.Follow || resQ.Request.Target != "/next/path?a=1&b=2" {
		t.Fatalf("exact-fit query redirect: res=%+v err=%v", resQ, err)
	}
	if _, err := NextRedirect(exactBuf[:exactNeed-1], baseHTTPS, &Request{Method: "GET", Host: "example.com", Target: "/"}, 302, hdrQ, RedirectConfig{}); !errors.Is(err, ErrBufferTooSmall) {
		t.Fatalf("one byte short err = %v, want %v", err, ErrBufferTooSmall)
	}
	// Reusing exactBuf while resQ.URL borrows it is rejected.
	if _, err := NextRedirect(exactBuf, resQ.URL, &resQ.Request, 302, hdrQ, RedirectConfig{}); !errors.Is(err, ErrBadRedirect) {
		t.Fatalf("aliased NextRedirect err = %v, want %v", err, ErrBadRedirect)
	}
}

func TestNextRedirectZeroAlloc(t *testing.T) {
	if runtime.Compiler == "tinygo" {
		t.Skip("testing.AllocsPerRun is not reliable under tinygo")
	}
	base, _ := ParseURL("https://example.com/a/b")
	req := Request{Method: "POST", Host: "example.com", Target: "/a/b"}
	hdr := parseRespHeaderForTest(t, "HTTP/1.1 302 Found\r\nLocation: ../next?k=1\r\n\r\n")
	var dst [256]byte
	allocs := testing.AllocsPerRun(100, func() {
		res, err := NextRedirect(dst[:], base, &req, 302, hdr, RedirectConfig{})
		if err != nil || !res.Follow {
			t.Fatal(err)
		}
	})
	if allocs != 0 {
		t.Fatalf("allocs = %v, want 0", allocs)
	}
}

const (
	// FuzzRedirectStep ctrl bit fields.
	redirMethodShift, redirMethodMask = 0, 0x7
	redirStatusShift, redirStatusMask = 3, 0x7
	redirSplitShift, redirSplitMask   = 6, 0xff
	redirDownShift, redirDownMask     = 14, 0x1
	// Next knob starts at bit 15.
)

func FuzzRedirectStep(f *testing.F) {
	addSeed := func(methodIdx, statusIdx uint64, base, loc string) {
		ctrl := (methodIdx << redirMethodShift) | (statusIdx << redirStatusShift) | (uint64(len(base)) << redirSplitShift)
		f.Add(ctrl, []byte(base+loc))
	}
	addSeed(2, 3, "https://example.com/a/b", "../next?k=1")
	addSeed(0, 2, "https://example.com/a", "http://example.com/plain")
	addSeed(3, 4, "http://example.com/a", "https://other.com/x")
	addSeed(2, 6, "https://example.com/a", "//other.com/y")

	methods := [8]string{"GET", "HEAD", "POST", "PUT", "DELETE", "PATCH", "OPTIONS", "PROPFIND"}
	statuses := [8]int{200, 300, 301, 302, 303, 304, 307, 308}
	f.Fuzz(func(t *testing.T, ctrl uint64, data []byte) {
		if len(data) > 256 {
			return
		}
		method := methods[(ctrl>>redirMethodShift)&redirMethodMask]
		status := statuses[(ctrl>>redirStatusShift)&redirStatusMask]
		split := min(int((ctrl>>redirSplitShift)&redirSplitMask), len(data))
		allowDowngrade := (ctrl>>redirDownShift)&redirDownMask != 0
		baseRaw, loc := string(data[:split]), string(data[split:])

		base, err := ParseURL(baseRaw)
		if err != nil {
			return
		}
		if !httpraw.ValidFieldValue(loc) {
			return
		}
		rawHdr := "HTTP/1.1 302 Found\r\nLocation: " + loc + "\r\n\r\n"
		var hdr httpraw.HeaderV1
		buf := []byte(rawHdr)
		hdr.Reset(buf, 8)
		if err := hdr.ParseBytes(true, buf); err != nil {
			return
		}
		req := Request{Method: method, Host: base.Host, Target: base.Path, Body: strings.NewReader("x"), ContentLength: 1}
		var dst [512]byte
		res, err := NextRedirect(dst[:], base, &req, status, &hdr, RedirectConfig{AllowDowngrade: allowDowngrade})
		if err != nil || !res.Follow {
			return
		}
		if !allowDowngrade && base.Scheme == "https" && res.URL.Scheme == "http" {
			t.Fatalf("allowed HTTPS downgrade: %q -> %q", baseRaw, loc)
		}
		if res.SameOrigin == res.StripAuth {
			t.Fatalf("StripAuth must equal !SameOrigin")
		}
		if !validHost(res.Request.Host) || !validTarget(res.Request.Method, res.Request.Target) {
			t.Fatalf("invalid next request: host=%q target=%q", res.Request.Host, res.Request.Target)
		}
		if status == 303 && res.Request.Method != "GET" && res.Request.Method != "HEAD" {
			t.Fatalf("303 did not rewrite %q to GET", method)
		}
		if (status == 301 || status == 302) && method == "POST" && (res.Request.Method != "GET" || res.Request.Body != nil) {
			t.Fatalf("%d did not rewrite POST to bodyless GET", status)
		}
		if (status == 307 || status == 308) && (res.Request.Method != method || res.Request.Body == nil) {
			t.Fatalf("%d did not preserve method/body for %q", status, method)
		}
	})
}
