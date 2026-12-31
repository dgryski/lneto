//go:build !tinygo

// Request injection and chunked round-trip tests against net/http and httphi
// (excluded under tinygo because net/http.ReadRequest is not supported there).
package httpclient

import (
	"bufio"
	"bytes"
	"io"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/soypat/lneto/http/httpraw"
	"github.com/soypat/lneto/internal"
)

const (
	// FuzzClientRequest ctrl bit fields.
	reqMethodShift, reqMethodMask = 0, 0xf
	reqHostShift, reqHostMask     = 4, 0x3f
	reqTargetShift, reqTargetMask = 10, 0x3f
	reqFieldsShift, reqFieldsMask = 16, 0x7
	reqKeyLenShift, reqKeyLenMask = 19, 0xf
	reqCloseShift, reqCloseMask   = 23, 0x1
	// Bits 24..27 size the Upgrade value, 0 for none.
	reqUpgradeShift, reqUpgradeMask = 24, 0xf
	// Bits 28..29 index reqBodyModes. The body is the data left after the fields.
	reqBodyShift, reqBodyMask = 28, 0x3
	// Next knob starts at bit 30.
)

const (
	reqBodyNone = iota
	reqBodyFixed
	reqBodyChunked
)

var reqBodyModes = [4]int{reqBodyNone, reqBodyFixed, reqBodyChunked, reqBodyFixed}

func packReqCtrl(mLen, hLen, tLen, nFields, kLenMinus1, closeBit uint64) uint64 {
	return (mLen&reqMethodMask)<<reqMethodShift |
		(hLen&reqHostMask)<<reqHostShift |
		(tLen&reqTargetMask)<<reqTargetShift |
		(nFields&reqFieldsMask)<<reqFieldsShift |
		(kLenMinus1&reqKeyLenMask)<<reqKeyLenShift |
		(closeBit&reqCloseMask)<<reqCloseShift
}

func runClientRequestOracle(t *testing.T, ctrl uint64, data []byte) (accepted bool) {
	t.Helper()
	if len(data) > 4<<10 || len(data) == 0 {
		return false
	}
	mLen := min(int((ctrl>>reqMethodShift)&reqMethodMask), len(data))
	method := string(data[:mLen])
	rest := data[mLen:]
	hLen := min(int((ctrl>>reqHostShift)&reqHostMask), len(rest))
	host := string(rest[:hLen])
	rest = rest[hLen:]
	tLen := min(int((ctrl>>reqTargetShift)&reqTargetMask), len(rest))
	target := string(rest[:tLen])
	rest = rest[tLen:]
	uLen := min(int((ctrl>>reqUpgradeShift)&reqUpgradeMask), len(rest))
	upgrade := string(rest[:uLen])
	rest = rest[uLen:]

	nFields := int((ctrl >> reqFieldsShift) & reqFieldsMask)
	kLen := 1 + int((ctrl>>reqKeyLenShift)&reqKeyLenMask)
	closeFlag := (ctrl>>reqCloseShift)&reqCloseMask != 0

	var rw requestWriter
	rw.configure(make([]byte, 4096), nil, internal.Logger{})
	type kv struct{ k, v string }
	var staged []kv
	for i := 0; i < nFields && len(rest) > 0; i++ {
		kl := min(kLen, len(rest))
		k := string(rest[:kl])
		rest = rest[kl:]
		vl := min(kLen, len(rest))
		v := string(rest[:vl])
		rest = rest[vl:]
		if err := rw.stageHeader(k, v, 0); err == nil {
			staged = append(staged, kv{k, v})
		}
	}

	req := Request{
		Method:  method,
		Host:    host,
		Target:  target,
		Close:   closeFlag,
		Upgrade: upgrade,
	}
	var body []byte
	switch bodyMode := reqBodyModes[(ctrl>>reqBodyShift)&reqBodyMask]; {
	case bodyMode == reqBodyChunked:
		body = rest
		req.Body, req.ContentLength = bytes.NewReader(body), -1
	case bodyMode == reqBodyFixed && len(rest) > 0:
		body = rest
		req.Body, req.ContentLength = bytes.NewReader(body), int64(len(body))
	}

	var wire bytes.Buffer
	err := rw.writeRequest(&wire, &req)
	if err != nil {
		if wire.Len() != 0 {
			t.Fatalf("wrote %d bytes despite error %v", wire.Len(), err)
		}
		return false
	}

	br := bufio.NewReader(bytes.NewReader(wire.Bytes()))
	parsed, perr := http.ReadRequest(br)
	if perr != nil {
		t.Fatalf("http.ReadRequest rejected accepted request %q: %v", wire.String(), perr)
	}
	if parsed.Method != method {
		t.Fatalf("method mismatch: got %q want %q", parsed.Method, method)
	}
	if parsed.Host != host {
		t.Fatalf("host mismatch: got %q want %q", parsed.Host, host)
	}
	if parsed.RequestURI != target {
		t.Fatalf("target mismatch: got %q want %q", parsed.RequestURI, target)
	}
	for _, f := range staged {
		gotVals := parsed.Header.Values(f.k)
		want := strings.Trim(f.v, " \t")
		if !slices.Contains(gotVals, want) {
			t.Fatalf("field %q=%q (trimmed %q) missing from parsed headers %v in %q", f.k, f.v, want, parsed.Header, wire.String())
		}
	}
	if parsed.Close != closeFlag {
		t.Fatalf("close mismatch: got %v want %v in %q", parsed.Close, closeFlag, wire.String())
	}
	if got := parsed.Header.Get("Upgrade"); got != upgrade {
		t.Fatalf("upgrade mismatch: got %q want %q in %q", got, upgrade, wire.String())
	}
	chunked := len(parsed.TransferEncoding) == 1 && parsed.TransferEncoding[0] == "chunked"
	if chunked != (req.ContentLength == -1) || (!chunked && parsed.ContentLength != int64(len(body))) {
		t.Fatalf("framing mismatch: chunked=%v length=%d want body of %d in %q", chunked, parsed.ContentLength, len(body), wire.String())
	}
	gotBody, berr := io.ReadAll(parsed.Body)
	if berr != nil || !bytes.Equal(gotBody, body) {
		t.Fatalf("body mismatch: got %q err=%v want %q in %q", gotBody, berr, body, wire.String())
	}
	if _, err2 := http.ReadRequest(br); err2 != io.EOF {
		t.Fatalf("second request parsed from single writeRequest (%q): err=%v", wire.String(), err2)
	}
	return true
}

// TestClientRequestFuzzSeedsValid verifies that the valid FuzzClientRequest
// seeds actually pass writeRequest and reach net/http.ReadRequest.
func TestClientRequestFuzzSeedsValid(t *testing.T) {
	if !runClientRequestOracle(t, packReqCtrl(3, 11, 5, 1, 5, 0), []byte("GETexample.com/pathX-Testvalues")) {
		t.Fatal("seed 0 was rejected")
	}
	if !runClientRequestOracle(t, packReqCtrl(4, 5, 6, 2, 2, 1), []byte("POST[::1]/a?b=1X-A111X-B222")) {
		t.Fatal("seed 1 was rejected")
	}
	if runClientRequestOracle(t, packReqCtrl(3, 11, 12, 0, 0, 0), []byte("GETexample.com/a\r\nX-Inj: 1")) {
		t.Fatal("injection seed was accepted")
	}
	for i, seed := range reqBodySeeds {
		if runClientRequestOracle(t, seed.ctrl, []byte(seed.data)) != seed.accepted {
			t.Fatalf("body seed %d: accepted = %v, want %v", i, !seed.accepted, seed.accepted)
		}
	}
}

// reqBodySeeds cover the Upgrade and body knobs.
var reqBodySeeds = []struct {
	ctrl     uint64
	data     string
	accepted bool
}{
	{packReqCtrl(3, 1, 3, 0, 0, 0) | 9<<reqUpgradeShift, "GETh/wswebsocket", true},
	{packReqCtrl(3, 1, 3, 0, 0, 0) | 9<<reqUpgradeShift, "GETh/wsweb\r\nX: 1", false},
	{packReqCtrl(4, 1, 2, 1, 2, 0) | reqBodyFixed<<reqBodyShift, "POSTh/uX-A111fixed body", true},
	{packReqCtrl(3, 1, 2, 0, 0, 1) | reqBodyChunked<<reqBodyShift, "PUTh/uchunked\r\n0\r\n\r\nbody", true},
	{packReqCtrl(4, 1, 2, 0, 0, 0) | reqBodyChunked<<reqBodyShift, "POSTh/u", true},
}

// FuzzClientRequest checks that every accepted request parses back with
// net/http.ReadRequest to one request with identical fields.
func FuzzClientRequest(f *testing.F) {
	f.Add(packReqCtrl(3, 11, 5, 1, 5, 0), []byte("GETexample.com/pathX-Testvalues"))
	f.Add(packReqCtrl(4, 5, 6, 2, 2, 1), []byte("POST[::1]/a?b=1X-A111X-B222"))
	f.Add(packReqCtrl(3, 11, 12, 0, 0, 0), []byte("GETexample.com/a\r\nX-Inj: 1"))
	for _, seed := range reqBodySeeds {
		f.Add(seed.ctrl, []byte(seed.data))
	}
	f.Fuzz(func(t *testing.T, ctrl uint64, data []byte) {
		runClientRequestOracle(t, ctrl, data)
	})
}

// TestChunkedRequestBodyRoundTrip checks chunked request bodies against both
// net/http.ReadRequest and httpraw.HeaderV1 + httpraw.ChunkedReader.
func TestChunkedRequestBodyRoundTrip(t *testing.T) {
	payloads := []string{
		"",
		"a",
		"hello chunked world",
		strings.Repeat("0123456789abcdef", 64),
	}
	for _, payload := range payloads {
		var rw requestWriter
		rw.configure(make([]byte, 128), nil, internal.Logger{})
		var wire bytes.Buffer
		err := rw.writeRequest(&wire, &Request{
			Method:        "POST",
			Host:          "example.com",
			Target:        "/upload",
			Body:          strings.NewReader(payload),
			ContentLength: -1,
		})
		if err != nil {
			t.Fatalf("len=%d writeRequest: %v", len(payload), err)
		}

		// Parse back with net/http.ReadRequest.
		req, err := http.ReadRequest(bufio.NewReader(bytes.NewReader(wire.Bytes())))
		if err != nil {
			t.Fatalf("len=%d http.ReadRequest: %v", len(payload), err)
		}
		gotStd, err := io.ReadAll(req.Body)
		if err != nil || string(gotStd) != payload {
			t.Fatalf("len=%d std body=%q err=%v", len(payload), gotStd, err)
		}

		// Parse back with httpraw.HeaderV1 + httpraw.ChunkedReader.
		var hdr httpraw.HeaderV1
		hdr.Reset(make([]byte, 0, wire.Len()+64), 16)
		if err := hdr.ParseBytes(false, wire.Bytes()); err != nil {
			t.Fatalf("len=%d httpraw ParseBytes: %v", len(payload), err)
		}
		surplus, err := hdr.Body()
		if err != nil {
			t.Fatalf("len=%d httpraw Body: %v", len(payload), err)
		}
		var cr httpraw.ChunkedReader
		if err := cr.Configure(httpraw.DefaultChunkedConfig(), nil); err != nil {
			t.Fatal(err)
		}
		cr.Reset(nil, surplus)
		gotRaw, err := io.ReadAll(&cr)
		if err != nil || string(gotRaw) != payload {
			t.Fatalf("len=%d httpraw chunked=%q err=%v", len(payload), gotRaw, err)
		}
	}
}

func TestValidIPv6MatchesNetip(t *testing.T) {
	cases := []string{
		"::", "::1", "1::", "1::1", "fe80::1", "2001:db8::8a2e:370:7334",
		"1:2:3:4:5:6:7:8", "::ffff:192.0.2.128", "64:ff9b::192.0.2.33",
		"1:2:3:4:5:6:192.0.2.1", "0:0:0:0:0:0:0:0", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
		"", ":", ":::", "1::2::3", "1:2:3:4:5:6:7", "1:2:3:4:5:6:7:8:9",
		"::1:2:3:4:5:6:7:8", "1:2:3:4:5:6:7:8::", ":1:2:3:4:5:6:7:8",
		"1:2:3:4:5:6:7:8:", "12345::1", "fe80::1%eth0", "::...",
		"::ffff:256.0.0.1", "::ffff:01.0.0.1", "::ffff:1.2.3", "::ffff:1.2.3.4.5",
		"1:2:3:4:5:6:7:1.2.3.4", "1:2:3:4:5:6::1.2.3.4", "::1.2.3.4.",
		"192.0.2.1", "g::1", "1::g",
	}
	for _, s := range cases {
		addr, err := netip.ParseAddr(s)
		want := err == nil && addr.Is6() && addr.Zone() == ""
		if got := validIPv6(s); got != want {
			t.Errorf("validIPv6(%q) = %v, want %v (netip err=%v)", s, got, want, err)
		}
	}
}
