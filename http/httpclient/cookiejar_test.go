package httpclient

import (
	"bytes"
	"runtime"
	"strings"
	"testing"

	"github.com/soypat/lneto/http/httpraw"
)

func TestParseSetCookie(t *testing.T) {
	tests := []struct {
		name     string
		raw      string
		wantOK   bool
		wantName string
		wantVal  string
		wantDom  string
		wantPath string
		wantSec  bool
		wantHTTP bool
		wantSS   SameSite
		wantMA   int64
		wantExp  int64
	}{
		{
			name:     "simple cookie",
			raw:      "sid=abc123",
			wantOK:   true,
			wantName: "sid",
			wantVal:  "abc123",
		},
		{
			name:     "full attributes case-insensitive",
			raw:      "id=42; DOMAIN=.Example.COM; path=/app; MAX-AGE=3600; expires=Wed, 09 Jun 2021 10:18:14 GMT; secure; httponly; samesite=strict",
			wantOK:   true,
			wantName: "id",
			wantVal:  "42",
			wantDom:  "Example.COM",
			wantPath: "/app",
			wantSec:  true,
			wantHTTP: true,
			wantSS:   SameSiteStrict,
			wantMA:   3600,
			wantExp:  1623233894,
		},
		{
			name:     "hyphenated cookie date with 2-digit year",
			raw:      "a=b; Expires=Sun, 06-Nov-94 08:49:37 GMT; SameSite=Lax",
			wantOK:   true,
			wantName: "a",
			wantVal:  "b",
			wantSS:   SameSiteLax,
			wantExp:  784111777,
		},
		{
			name:     "negative Max-Age deletion",
			raw:      "a=b; Max-Age=-1; SameSite=None",
			wantOK:   true,
			wantName: "a",
			wantVal:  "b",
			wantSS:   SameSiteNone,
			wantMA:   -1,
		},
		{name: "empty rejected", raw: "", wantOK: false},
		{name: "missing equals rejected", raw: "noequals", wantOK: false},
		{name: "empty name rejected", raw: "=val", wantOK: false},
		{name: "space in name rejected", raw: "a b=1", wantOK: false},
		{name: "CTL in value rejected", raw: "a=b\x01c", wantOK: false},
		{name: "CR in value rejected", raw: "a=b\rc", wantOK: false},
		{name: "non-ASCII in value rejected", raw: "a=b\x80c", wantOK: false},
		{name: "unbalanced quote in value rejected", raw: "a=\"unclosed", wantOK: false},
		{name: "leading space before quoted value rejected", raw: "a= \"hello\"", wantOK: false},
		{name: "backslash in value rejected", raw: "a=b\\c", wantOK: false},
		{name: "CTL in attribute rejected", raw: "a=b; x=\x01", wantOK: false},
		{name: "CRLF in attribute rejected", raw: "a=b; Secure\r\nX: 1", wantOK: false},
		{name: "non-ASCII in attribute rejected", raw: "a=b; Path=/\x80", wantOK: false},
		{name: "quoted value accepted", raw: "a=\"hello world\"", wantOK: true, wantName: "a", wantVal: "\"hello world\""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			sc, ok := ParseSetCookie([]byte(tc.raw))
			if ok != tc.wantOK {
				t.Fatalf("ok = %v, want %v", ok, tc.wantOK)
			}
			if !ok {
				return
			}
			if sc.Name != tc.wantName || sc.Value != tc.wantVal || sc.Domain != tc.wantDom ||
				sc.Path != tc.wantPath || sc.Secure != tc.wantSec || sc.HttpOnly != tc.wantHTTP ||
				sc.SameSite != tc.wantSS || sc.MaxAge != tc.wantMA || sc.Expires != tc.wantExp {
				t.Fatalf("got %+v", sc)
			}
		})
	}
}

func TestCookieJarSecurityAndScoping(t *testing.T) {
	var jar CookieJar
	if err := jar.Configure(CookieJarConfig{
		Buf:        make([]byte, 1024),
		MaxCookies: 16,
	}); err != nil {
		t.Fatal(err)
	}

	uHTTPS, _ := ParseURL("https://app.example.com/a/b/page")
	uHTTP, _ := ParseURL("http://app.example.com/a/b/page")
	uSibling, _ := ParseURL("https://other.example.com/a/b/page")
	uParent, _ := ParseURL("https://example.com/a/b/page")
	uIP, _ := ParseURL("https://192.0.2.1/a")

	// Default host-only cookie with default path (/a/b).
	hdr := parseRespHeaderForTest(t, "HTTP/1.1 200 OK\r\nSet-Cookie: sid=1; Secure\r\nSet-Cookie: root=2; Path=/\r\n\r\n")
	jar.SetCookies(uHTTPS, hdr, 1000)

	// HTTPS on /a/b/page gets longest path first.
	if got := string(jar.AppendCookieHeader(nil, uHTTPS, 1000)); got != "sid=1; root=2" {
		t.Fatalf("HTTPS /a/b/page = %q, want %q", got, "sid=1; root=2")
	}
	// HTTP does NOT get Secure cookie sid=1.
	if got := string(jar.AppendCookieHeader(nil, uHTTP, 1000)); got != "root=2" {
		t.Fatalf("HTTP /a/b/page = %q, want %q", got, "root=2")
	}
	// Sibling and parent hosts do NOT get host-only cookie.
	if got := string(jar.AppendCookieHeader(nil, uSibling, 1000)); got != "" {
		t.Fatalf("sibling got %q, want empty", got)
	}
	if got := string(jar.AppendCookieHeader(nil, uParent, 1000)); got != "" {
		t.Fatalf("parent got %q, want empty", got)
	}

	// HTTP cannot overwrite or delete an existing Secure cookie (RFC 6265bis 5.6).
	hdrOverwrite := parseRespHeaderForTest(t, "HTTP/1.1 200 OK\r\nSet-Cookie: sid=evil\r\nSet-Cookie: sid=del; Max-Age=0\r\n\r\n")
	jar.SetCookies(uHTTP, hdrOverwrite, 1000)
	if got := string(jar.AppendCookieHeader(nil, uHTTPS, 1000)); got != "sid=1; root=2" {
		t.Fatalf("HTTP clobbered Secure cookie: %q", got)
	}

	// Enforce __Secure- and __Host- prefixes (RFC 6265bis 4.1.3).
	for _, bad := range []struct {
		u   URL
		raw string
	}{
		{uHTTP, "__Secure-a=1; Secure"},
		{uHTTPS, "__Secure-a=1"},
		{uHTTPS, "__Host-a=1; Secure; Path=/a"},
		{uHTTPS, "__Host-a=1; Secure; Path=/; Domain=app.example.com"},
		{uIP, "ip=1; Domain=192.0.2.2"},
		{uHTTPS, "ip=1; Domain=192.0.2.1"},
	} {
		sc, ok := ParseSetCookie([]byte(bad.raw))
		if !ok {
			t.Fatalf("failed parse %q", bad.raw)
		}
		if jar.SetCookie(bad.u, sc, 1000) {
			t.Fatalf("accepted forbidden cookie %q for %s", bad.raw, bad.u.Host)
		}
	}
	// Exact-match IP Domain attribute falls back to host-only.
	uIPOther, _ := ParseURL("https://192.0.2.2/a")
	scIP, _ := ParseSetCookie([]byte("ip=1; Domain=192.0.2.1; Path=/"))
	if !jar.SetCookie(uIP, scIP, 1000) {
		t.Fatal("rejected exact-host IP cookie")
	}
	if got := string(jar.AppendCookieHeader(nil, uIP, 1000)); got != "ip=1" {
		t.Fatalf("IP host got %q, want ip=1", got)
	}
	if got := string(jar.AppendCookieHeader(nil, uIPOther, 1000)); got != "" {
		t.Fatalf("other IP got %q, want empty", got)
	}
	scHost, _ := ParseSetCookie([]byte("__Host-ok=yes; Secure; Path=/"))
	if !jar.SetCookie(uHTTPS, scHost, 1000) {
		t.Fatal("rejected valid __Host- cookie")
	}

	// Expiry and Max-Age=0 deletion.
	scExp, _ := ParseSetCookie([]byte("tmp=1; Max-Age=10; Path=/"))
	jar.SetCookie(uHTTPS, scExp, 1000)
	if !strings.Contains(string(jar.AppendCookieHeader(nil, uHTTPS, 1005)), "tmp=1") {
		t.Fatal("expected unexpired tmp=1")
	}
	if strings.Contains(string(jar.AppendCookieHeader(nil, uHTTPS, 1010)), "tmp=1") {
		t.Fatal("expected expired tmp=1 to be pruned")
	}
	scDel, _ := ParseSetCookie([]byte("root=gone; Max-Age=0; Path=/"))
	jar.SetCookie(uHTTPS, scDel, 1010)
	if strings.Contains(string(jar.AppendCookieHeader(nil, uHTTPS, 1010)), "root=") {
		t.Fatal("expected Max-Age=0 to delete root")
	}
}

func TestCookieJarSubdomainAndPublicSuffix(t *testing.T) {
	var jar CookieJar
	if err := jar.Configure(CookieJarConfig{
		Buf:        make([]byte, 512),
		MaxCookies: 8,
		IsPublicSuffix: func(dom string) bool {
			return strings.EqualFold(dom, "co.uk") || strings.EqualFold(dom, "com")
		},
	}); err != nil {
		t.Fatal(err)
	}
	uSub, _ := ParseURL("https://a.example.co.uk/")
	uOther, _ := ParseURL("https://b.example.co.uk/")

	// Public suffix "co.uk" must be rejected for subdomains.
	scPSL, _ := ParseSetCookie([]byte("bad=1; Domain=co.uk; Path=/"))
	if jar.SetCookie(uSub, scPSL, 0) {
		t.Fatal("accepted public suffix Domain=co.uk")
	}
	// Public suffix equal to request host falls back to host-only (RFC 6265 5.3).
	uPSL, _ := ParseURL("https://co.uk/")
	if !jar.SetCookie(uPSL, scPSL, 0) {
		t.Fatal("rejected exact-host public suffix cookie")
	}
	if got := string(jar.AppendCookieHeader(nil, uPSL, 0)); got != "bad=1" {
		t.Fatalf("PSL exact host got %q, want bad=1", got)
	}
	if got := string(jar.AppendCookieHeader(nil, uSub, 0)); got != "" {
		t.Fatalf("subdomain received PSL host-only cookie: %q", got)
	}
	// Valid parent domain "example.co.uk" is shared with sibling subdomain.
	scOK, _ := ParseSetCookie([]byte("shared=1; Domain=example.co.uk; Path=/"))
	if !jar.SetCookie(uSub, scOK, 0) {
		t.Fatal("rejected valid Domain=example.co.uk")
	}
	if got := string(jar.AppendCookieHeader(nil, uOther, 0)); got != "shared=1" {
		t.Fatalf("sibling got %q, want shared=1", got)
	}

	// HTTP cannot shadow a Secure cookie across subdomains (RFC 6265bis 5.6).
	scSec, _ := ParseSetCookie([]byte("sid=secret; Secure; Path=/"))
	if !jar.SetCookie(uSub, scSec, 0) {
		t.Fatal("failed to store Secure cookie")
	}
	uSubHTTP, _ := ParseURL("http://a.example.co.uk/app")
	uOtherHTTP, _ := ParseURL("http://b.example.co.uk/app")
	scShadow, _ := ParseSetCookie([]byte("sid=evil; Domain=example.co.uk; Path=/app"))
	if jar.SetCookie(uSubHTTP, scShadow, 0) {
		t.Fatal("HTTP shadowed Secure cookie from same host with parent Domain")
	}
	if jar.SetCookie(uOtherHTTP, scShadow, 0) {
		t.Fatal("HTTP shadowed Secure cookie from sibling subdomain")
	}
	if got := string(jar.AppendCookieHeader(nil, uSub, 0)); !strings.Contains(got, "sid=secret") || strings.Contains(got, "evil") {
		t.Fatalf("Secure cookie was shadowed: %q", got)
	}
}

func TestCookieJarOversizedReplacementPreservesExisting(t *testing.T) {
	var jar CookieJar
	if err := jar.Configure(CookieJarConfig{
		Buf:            make([]byte, 128),
		MaxCookies:     4,
		MaxCookieBytes: 64,
	}); err != nil {
		t.Fatal(err)
	}
	u, _ := ParseURL("https://example.com/")
	scOK, _ := ParseSetCookie([]byte("sid=good; Path=/"))
	if !jar.SetCookie(u, scOK, 0) {
		t.Fatal("initial SetCookie failed")
	}
	scTooBig, _ := ParseSetCookie([]byte("sid=" + strings.Repeat("x", 80) + "; Path=/"))
	if jar.SetCookie(u, scTooBig, 0) {
		t.Fatal("oversized replacement should fail")
	}
	if got := string(jar.AppendCookieHeader(nil, u, 0)); got != "sid=good" {
		t.Fatalf("existing cookie lost after rejected replacement: got %q, want sid=good", got)
	}
}

func TestCookieJarEvictionAndStageCookies(t *testing.T) {
	var jar CookieJar
	if err := jar.Configure(CookieJarConfig{
		Buf:        make([]byte, 256),
		MaxCookies: 2,
	}); err != nil {
		t.Fatal(err)
	}
	u, _ := ParseURL("https://example.com/")
	for _, raw := range []string{"c1=1; Path=/", "c2=2; Path=/", "c3=3; Path=/"} {
		sc, _ := ParseSetCookie([]byte(raw))
		jar.SetCookie(u, sc, 0)
	}
	if jar.Len() != 2 {
		t.Fatalf("Len() = %d, want 2 after LRU eviction", jar.Len())
	}
	if got := string(jar.AppendCookieHeader(nil, u, 0)); got != "c2=2; c3=3" {
		t.Fatalf("cookies = %q, want %q", got, "c2=2; c3=3")
	}

	var c Client
	if err := c.Configure(ClientConfig{
		HeaderBuf:   make([]byte, 256),
		MaxFields:   8,
		MaxBodyLine: 64,
	}); err != nil {
		t.Fatal(err)
	}
	if err := jar.StageCookies(&c, u, 0); err != nil {
		t.Fatal(err)
	}
	var wire bytes.Buffer
	if err := c.WriteRequest(&wire, &Request{Method: "GET", Host: "example.com", Target: "/"}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(wire.String(), "Cookie: c2=2; c3=3\r\n") {
		t.Fatalf("wire missing staged Cookie: %q", wire.String())
	}
}

func TestCookieJarZeroAlloc(t *testing.T) {
	if runtime.Compiler == "tinygo" {
		t.Skip("testing.AllocsPerRun is not reliable under tinygo")
	}
	var jar CookieJar
	if err := jar.Configure(CookieJarConfig{
		Buf:        make([]byte, 1024),
		MaxCookies: 8,
	}); err != nil {
		t.Fatal(err)
	}
	var c Client
	if err := c.Configure(ClientConfig{
		HeaderBuf:   make([]byte, 512),
		MaxFields:   8,
		MaxBodyLine: 64,
	}); err != nil {
		t.Fatal(err)
	}
	u, _ := ParseURL("https://example.com/a")
	longVal := strings.Repeat("v", 80)
	hdr := parseRespHeaderForTest(t, "HTTP/1.1 200 OK\r\nSet-Cookie: a="+longVal+"; Path=/; Secure\r\nSet-Cookie: b="+longVal+"; Path=/a; Max-Age=60\r\n\r\n")
	var out [256]byte
	allocs := testing.AllocsPerRun(100, func() {
		jar.SetCookies(u, hdr, 1000)
		_ = jar.AppendCookieHeader(out[:0], u, 1005)
		c.ResetRequest()
		if err := jar.StageCookies(&c, u, 1005); err != nil {
			t.Fatal(err)
		}
	})
	if allocs != 0 {
		t.Fatalf("allocs = %v, want 0", allocs)
	}
}

const (
	// FuzzCookieJar ctrl bit fields.
	jarSubdomShift, jarSubdomMask = 0, 0x1
	jarSchemeShift, jarSchemeMask = 1, 0x3fffffff
	// Next knob starts at bit 31.
)

func FuzzCookieJar(f *testing.F) {
	f.Add(uint64(0), []byte("a=1; Path=/; Secure\n__Host-b=2; Path=/; Secure\na=3; Max-Age=0; Path=/"))
	f.Add(uint64(1<<jarSubdomShift|2<<jarSchemeShift), []byte("sid=1; Path=/; Secure\nsid=evil; Domain=example.com; Path=/a"))
	f.Fuzz(func(t *testing.T, ctrl uint64, data []byte) {
		if len(data) > 1024 {
			return
		}
		var jar CookieJar
		if err := jar.Configure(CookieJarConfig{
			Buf:             make([]byte, 256),
			MaxCookies:      8,
			AllowSubdomains: (ctrl>>jarSubdomShift)&jarSubdomMask != 0,
		}); err != nil {
			t.Fatal(err)
		}
		uHTTPS, _ := ParseURL("https://app.example.com/a/b")
		uHTTP, _ := ParseURL("http://app.example.com/a/b")
		uOther, _ := ParseURL("https://evil.example/a/b")
		now := int64(1000)
		var out [512]byte
		schemeBits := (ctrl >> jarSchemeShift) & jarSchemeMask
		for line := range bytes.SplitSeq(data, []byte("\n")) {
			u := uHTTPS
			if schemeBits&1 != 0 {
				u = uHTTP
			}
			schemeBits >>= 1
			if sc, ok := ParseSetCookie(line); ok {
				jar.SetCookie(u, sc, now)
			}
			now += 5
			gotHTTPS := jar.AppendCookieHeader(out[:0], uHTTPS, now)
			if !httpraw.ValidFieldValue(string(gotHTTPS)) {
				t.Fatalf("invalid Cookie header emitted: %q", gotHTTPS)
			}
			if len(jar.AppendCookieHeader(out[:0], uOther, now)) != 0 {
				t.Fatalf("leaked cookie to unrelated origin %s", uOther.Host)
			}
		}
	})
}
