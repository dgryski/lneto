//go:build !tinygo

package httpclient

import (
	"net/url"
	"strings"
	"testing"
)

const (
	// FuzzURLParse ctrl bit fields.
	// Next knob starts at bit 0.

	// FuzzURLResolve ctrl bit fields.
	urlResSplitShift, urlResSplitMask = 0, 0x1ff
	// Next knob starts at bit 9.
)

func FuzzURLParse(f *testing.F) {
	for _, s := range []string{
		"http://example.com",
		"https://example.com:8443/a/b?c=1#frag",
		"http://[::1]:8080/path",
		"http://user@example.com/",
		"ftp://example.com/",
		"http://example.com/\r\n",
	} {
		f.Add(uint64(0), []byte(s))
	}
	f.Fuzz(func(t *testing.T, _ uint64, data []byte) {
		if len(data) > 512 {
			return
		}
		raw := string(data)
		u, err := ParseURL(raw)
		if err != nil {
			return
		}
		std, serr := url.Parse(raw)
		if serr != nil {
			t.Fatalf("ParseURL accepted %q (%+v), net/url rejected: %v", raw, u, serr)
		}
		if !strings.EqualFold(u.Scheme, std.Scheme) {
			t.Fatalf("scheme mismatch on %q: got %q std %q", raw, u.Scheme, std.Scheme)
		}
		if u.Host != std.Host {
			t.Fatalf("host mismatch on %q: got %q std %q", raw, u.Host, std.Host)
		}
		if std.User != nil {
			t.Fatalf("ParseURL accepted userinfo on %q", raw)
		}
		gotPath, uerr := url.PathUnescape(u.Path)
		if uerr != nil {
			t.Fatalf("ParseURL produced unescapably bad path %q from %q: %v", u.Path, raw, uerr)
		}
		stdPath := std.Path
		if stdPath == "" {
			stdPath = "/"
		}
		if gotPath != stdPath {
			t.Fatalf("path mismatch on %q: got %q (raw %q) std %q", raw, gotPath, u.Path, stdPath)
		}
		if u.Query != std.RawQuery {
			t.Fatalf("query mismatch on %q: got %q std %q", raw, u.Query, std.RawQuery)
		}
		if !validHost(u.Host) {
			t.Fatalf("ParseURL produced invalid host %q from %q", u.Host, raw)
		}
		tgt := string(u.AppendTarget(nil))
		if !validTarget("GET", tgt) {
			t.Fatalf("ParseURL produced invalid Request.Target %q from %q", tgt, raw)
		}
	})
}

func FuzzURLResolve(f *testing.F) {
	addSeed := func(base, ref string) {
		f.Add(uint64(len(base))<<urlResSplitShift, []byte(base+ref))
	}
	addSeed("https://example.com/a/b/c?x=1", "../d?y=2")
	addSeed("https://example.com/a/b/", "c/./../d")
	addSeed("http://example.com/a", "//other.com/x/../y")
	addSeed("http://example.com/a", "?only=query")
	addSeed("http://example.com/a", "#frag")
	addSeed("http://example.com/a", "javascript:alert(1)")
	addSeed("http://example.com/a//b", "../c")
	f.Fuzz(func(t *testing.T, ctrl uint64, data []byte) {
		if len(data) > 512 {
			return
		}
		split := min(int((ctrl>>urlResSplitShift)&urlResSplitMask), len(data))
		baseRaw, ref := string(data[:split]), string(data[split:])
		base, err := ParseURL(baseRaw)
		if err != nil {
			return
		}
		var dst [1024]byte
		got, err := ResolveURL(dst[:], base, ref)
		if err != nil {
			return
		}
		stdBase, serr := url.Parse(baseRaw)
		if serr != nil {
			t.Fatalf("net/url failed on valid base %q: %v", baseRaw, serr)
		}
		stdRef, rerr := stdBase.Parse(ref)
		if rerr != nil {
			t.Fatalf("ResolveURL accepted (%q, %q) -> %+v, net/url rejected: %v", baseRaw, ref, got, rerr)
		}
		if stdRef.User != nil {
			t.Fatalf("ResolveURL accepted userinfo in (%q, %q)", baseRaw, ref)
		}
		if !strings.EqualFold(got.Scheme, stdRef.Scheme) || got.Host != stdRef.Host || got.Query != stdRef.RawQuery {
			t.Fatalf("mismatch (%q, %q): got %+v std=%q", baseRaw, ref, got, stdRef.String())
		}
		gotPath, uerr := url.PathUnescape(got.Path)
		if uerr != nil {
			t.Fatalf("ResolveURL bad path %q for (%q, %q): %v", got.Path, baseRaw, ref, uerr)
		}
		stdPath := stdRef.Path
		if stdPath == "" {
			stdPath = "/"
		}
		if gotPath != stdPath {
			// RFC 3986 5.2.2 preserves base.Path verbatim when ref has no path, while net/url normalizes it.
			emptyRefPath := ref == "" || ref[0] == '?' || ref[0] == '#'
			if !emptyRefPath || gotPath != mustUnescape(base.Path) {
				t.Fatalf("path mismatch (%q, %q): got %q (raw %q) std %q", baseRaw, ref, gotPath, got.Path, stdPath)
			}
		}
		if !validTarget("GET", string(got.AppendTarget(nil))) {
			t.Fatalf("ResolveURL produced invalid target for (%q, %q)", baseRaw, ref)
		}
	})
}

func mustUnescape(p string) string {
	s, err := url.PathUnescape(p)
	if err != nil {
		return p
	}
	return s
}
