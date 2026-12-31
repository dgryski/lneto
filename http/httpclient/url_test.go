package httpclient

import (
	"errors"
	"runtime"
	"testing"
)

func TestParseURL(t *testing.T) {
	tests := []struct {
		name     string
		raw      string
		want     URL
		wantDial string
		wantTgt  string
		wantErr  error
	}{
		{
			name:     "http bare host",
			raw:      "http://example.com",
			want:     URL{Scheme: "http", Host: "example.com", Hostname: "example.com", Path: "/"},
			wantDial: "example.com:80",
			wantTgt:  "/",
		},
		{
			name:     "https uppercase scheme with port query and fragment",
			raw:      "HTTPS://Example.COM:8443/api/v1?k=1&b=%20#frag",
			want:     URL{Scheme: "https", Host: "Example.COM:8443", Hostname: "Example.COM", Port: "8443", Path: "/api/v1", Query: "k=1&b=%20"},
			wantDial: "Example.COM:8443",
			wantTgt:  "/api/v1?k=1&b=%20",
		},
		{
			name:     "http bare query without path",
			raw:      "http://example.com?a=1",
			want:     URL{Scheme: "http", Host: "example.com", Hostname: "example.com", Path: "/", Query: "a=1"},
			wantDial: "example.com:80",
			wantTgt:  "/?a=1",
		},
		{
			name:     "ipv6 literal default port",
			raw:      "https://[2001:db8::1]/x",
			want:     URL{Scheme: "https", Host: "[2001:db8::1]", Hostname: "2001:db8::1", Path: "/x"},
			wantDial: "[2001:db8::1]:443",
			wantTgt:  "/x",
		},
		{
			name:     "ipv6 literal explicit port",
			raw:      "http://[::1]:8080/health",
			want:     URL{Scheme: "http", Host: "[::1]:8080", Hostname: "::1", Port: "8080", Path: "/health"},
			wantDial: "[::1]:8080",
			wantTgt:  "/health",
		},
		{name: "empty", raw: "", wantErr: ErrBadURL},
		{name: "relative path", raw: "/only/path", wantErr: ErrBadURL},
		{name: "file scheme rejected", raw: "file:///etc/passwd", wantErr: ErrBadURL},
		{name: "javascript scheme rejected", raw: "javascript:alert(1)", wantErr: ErrBadURL},
		{name: "ftp scheme rejected", raw: "ftp://example.com/", wantErr: ErrBadURL},
		{name: "userinfo rejected", raw: "http://user:pass@example.com/", wantErr: ErrBadURL},
		{name: "userinfo host confusion rejected", raw: "https://good.com@evil.com/", wantErr: ErrBadURL},
		{name: "backslash in authority rejected", raw: "http://evil.com\\@good.com/", wantErr: ErrBadURL},
		{name: "CRLF in URL rejected", raw: "http://example.com/\r\nX: 1", wantErr: ErrBadURL},
		{name: "CRLF in fragment rejected", raw: "http://example.com/#\r\nX: 1", wantErr: ErrBadURL},
		{name: "space in URL rejected", raw: "http://example.com/a b", wantErr: ErrBadURL},
		{name: "non-ASCII rejected", raw: "http://example.com/\x80", wantErr: ErrBadURL},
		{name: "bad percent escape in path", raw: "http://example.com/%2g", wantErr: ErrBadURL},
		{name: "bad percent escape in query", raw: "http://example.com/?a=%ZZ", wantErr: ErrBadURL},
		{name: "bad percent escape in fragment", raw: "http://example.com/#%", wantErr: ErrBadURL},
		{name: "IPv6 zone ID rejected", raw: "http://[fe80::1%25eth0]/", wantErr: ErrBadURL},
		{name: "port zero rejected", raw: "http://example.com:0/", wantErr: ErrBadURL},
		{name: "port overflow rejected", raw: "http://example.com:70000/", wantErr: ErrBadURL},
		{name: "empty host rejected", raw: "http:///path", wantErr: ErrBadURL},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ParseURL(tc.raw)
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("err = %v, want %v", err, tc.wantErr)
			}
			if tc.wantErr != nil {
				return
			}
			if got != tc.want {
				t.Fatalf("got %+v, want %+v", got, tc.want)
			}
			if dial := string(got.AppendDialAddr(nil)); dial != tc.wantDial {
				t.Fatalf("dial = %q, want %q", dial, tc.wantDial)
			}
			if tgt := string(got.AppendTarget(nil)); tgt != tc.wantTgt {
				t.Fatalf("target = %q, want %q", tgt, tc.wantTgt)
			}
		})
	}
}

func TestURLSameOrigin(t *testing.T) {
	u1, _ := ParseURL("https://Example.COM/a")
	u2, _ := ParseURL("https://example.com:443/b?x=1")
	u3, _ := ParseURL("http://example.com/a")
	u4, _ := ParseURL("https://example.com:8443/a")
	u5, _ := ParseURL("https://other.com/a")
	if !u1.SameOrigin(u2) {
		t.Fatal("expected same origin for default port and case-folded host")
	}
	if u1.SameOrigin(u3) || u1.SameOrigin(u4) || u1.SameOrigin(u5) {
		t.Fatal("expected different origins")
	}
}

func TestResolveURL(t *testing.T) {
	base, err := ParseURL("https://example.com/a/b/c?old=1")
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name    string
		ref     string
		want    string
		wantErr error
	}{
		{"empty keeps base", "", "https://example.com/a/b/c?old=1", nil},
		{"fragment only keeps base", "#top", "https://example.com/a/b/c?old=1", nil},
		{"query only", "?new=2", "https://example.com/a/b/c?new=2", nil},
		{"relative sibling", "d", "https://example.com/a/b/d", nil},
		{"relative dot", ".", "https://example.com/a/b/", nil},
		{"relative dot slash", "./d", "https://example.com/a/b/d", nil},
		{"relative parent", "..", "https://example.com/a/", nil},
		{"relative parent sibling", "../g", "https://example.com/a/g", nil},
		{"RFC 3986 5.4.1 dot walk", "d/./../../g", "https://example.com/a/g", nil},
		{"parent past root clamped", "../../../../x", "https://example.com/x", nil},
		{"root relative", "/root/./../end?q=1#f", "https://example.com/end?q=1", nil},
		{"scheme relative", "//other.com:8443/p/../q", "https://other.com:8443/q", nil},
		{"absolute http", "http://other.com/x/./y", "http://other.com/x/y", nil},
		{"non-http scheme rejected", "javascript:alert(1)", "", ErrBadURL},
		{"opaque http rejected", "http:opaque", "", ErrBadURL},
		{"colon in first relative segment rejected", "0:bar", "", ErrBadURL},
		{"scheme relative userinfo rejected", "//user@evil.com/", "", ErrBadURL},
		{"absolute userinfo rejected", "https://user@evil.com/", "", ErrBadURL},
		{"bad percent escape rejected", "bad%2g", "", ErrBadURL},
		{"CRLF rejected", "/a\r\nX: 1", "", ErrBadURL},
	}
	var dst [256]byte
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ResolveURL(dst[:], base, tc.ref)
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("err = %v, want %v", err, tc.wantErr)
			}
			if tc.wantErr != nil {
				return
			}
			if s := string(got.AppendString(nil)); s != tc.want {
				t.Fatalf("got %q, want %q", s, tc.want)
			}
		})
	}

	// Small buffer returns ErrBufferTooSmall.
	var tiny [8]byte
	if _, err := ResolveURL(tiny[:], base, "/longer/path"); !errors.Is(err, ErrBufferTooSmall) {
		t.Fatalf("tiny dst err = %v, want %v", err, ErrBufferTooSmall)
	}

	// Aliased dst is rejected without mutating base, while ping-pong dst works.
	var ping, pong [128]byte
	hop1, err := ResolveURL(ping[:], base, "/dir/sub?k=1")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ResolveURL(ping[:], hop1, "../next"); !errors.Is(err, ErrBadURL) {
		t.Fatalf("aliased dst err = %v, want %v", err, ErrBadURL)
	}
	if s := string(hop1.AppendString(nil)); s != "https://example.com/dir/sub?k=1" {
		t.Fatalf("aliased error mutated hop1: %q", s)
	}
	hop2, err := ResolveURL(pong[:], hop1, "../next")
	if err != nil {
		t.Fatalf("ping-pong ResolveURL: %v", err)
	}
	if s := string(hop2.AppendString(nil)); s != "https://example.com/next" {
		t.Fatalf("hop2 = %q", s)
	}
}

func TestURLZeroAlloc(t *testing.T) {
	if runtime.Compiler == "tinygo" {
		t.Skip("testing.AllocsPerRun is not reliable under tinygo")
	}
	base, _ := ParseURL("https://example.com/a/b/c?x=1")
	var dst [128]byte
	var out [128]byte
	allocs := testing.AllocsPerRun(100, func() {
		u, err := ParseURL("https://example.com:8443/path/to/res?a=1#frag")
		if err != nil {
			t.Fatal(err)
		}
		r, err := ResolveURL(dst[:], base, "../other?k=v")
		if err != nil {
			t.Fatal(err)
		}
		_ = u.AppendDialAddr(out[:0])
		_ = r.AppendTarget(out[:0])
		_ = r.AppendString(out[:0])
	})
	if allocs != 0 {
		t.Fatalf("allocs = %v, want 0", allocs)
	}
}
