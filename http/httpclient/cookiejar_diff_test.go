//go:build !tinygo

package httpclient

import (
	"bytes"
	"net/http"
	"testing"

	"github.com/soypat/lneto/internal"
)

// FuzzSetCookieParse ctrl bit fields (none allocated yet).
// Next knob starts at bit 0.

func FuzzSetCookieParse(f *testing.F) {
	for _, s := range []string{
		"a=b",
		"sid=xyz; Path=/; Domain=example.com; Max-Age=60; Secure; HttpOnly; SameSite=Lax",
		"k=v; Expires=Wed, 09 Jun 2021 10:18:14 GMT",
		"bad name=1",
		"a=b\r\nX: 1",
		"a= \"x\"",
		"a=b; Secure =1",
		"a=b; HttpOnly =1",
		"a=b; Secure=\"",
		"a=b; Secure=\x01",
	} {
		f.Add(uint64(0), []byte(s))
	}
	f.Fuzz(func(t *testing.T, _ uint64, raw []byte) {
		if len(raw) > 512 {
			return
		}
		sc, ok := ParseSetCookie(raw)
		if !ok {
			return
		}
		std, err := http.ParseSetCookie(string(raw))
		if err != nil {
			t.Fatalf("ParseSetCookie accepted %q (%+v), net/http rejected: %v", raw, sc, err)
		}
		if sc.Name != std.Name {
			t.Fatalf("name mismatch on %q: got %q std %q", raw, sc.Name, std.Name)
		}
		if sc.Secure != std.Secure && !stdSkipsFlagAttr(raw, "Secure") {
			t.Fatalf("Secure mismatch on %q: got %v std %v", raw, sc.Secure, std.Secure)
		}
		if sc.HttpOnly != std.HttpOnly && !stdSkipsFlagAttr(raw, "HttpOnly") {
			t.Fatalf("HttpOnly mismatch on %q: got %v std %v", raw, sc.HttpOnly, std.HttpOnly)
		}
	})
}

// stdSkipsFlagAttr reports cases where net/http skips Secure or HttpOnly that
// RFC 6265 5.2 accepts: OWS before '=' or quotes/backslash/tab in the value.
func stdSkipsFlagAttr(raw []byte, flag string) bool {
	_, rest, ok := bytes.Cut(raw, []byte{';'})
	if !ok {
		return false
	}
	flagBytes := []byte(flag)
	for part := range bytes.SplitSeq(rest, []byte{';'}) {
		part = trimOWS(part)
		name, val, hasEq := bytes.Cut(part, []byte{'='})
		if !hasEq {
			continue
		}
		trimmed := trimOWS(name)
		if !internal.BytesEqualFoldASCII(trimmed, flagBytes) {
			continue
		}
		if len(trimmed) != len(name) {
			return true
		}
		for _, c := range val {
			if c < 0x20 || c >= 0x7f || c == '"' || c == '\\' {
				return true
			}
		}
	}
	return false
}
