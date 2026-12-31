package httpclient

import (
	"bytes"
	"errors"
	"io"
	"strings"
	"testing"

	"github.com/soypat/lneto/http/httpraw"
)

// TestResponseCorpusValid checks valid and edge-case HTTP/1.x responses
// from Go, Zephyr, llhttp, h11, curl, picohttpparser, hyper, CPython, Node, and Undici.
func TestResponseCorpusValid(t *testing.T) {
	tests := []struct {
		name       string
		method     string
		upgrade    string
		wire       string
		wantStatus int
		wantBody   string
		wantReuse  bool
		checkHdr   map[string]string
	}{
		// Go net/http response_test.go respTests.
		{
			name:       "go: HTTP/1.0 close-delimited with Connection close",
			method:     "GET",
			wire:       "HTTP/1.0 200 OK\r\nConnection: close\r\n\r\nBody here\n",
			wantStatus: 200,
			wantBody:   "Body here\n",
			wantReuse:  false,
		},
		{
			name:       "go: HTTP/1.1 close-delimited without CL or Connection",
			method:     "GET",
			wire:       "HTTP/1.1 200 OK\r\n\r\nBody here\n",
			wantStatus: 200,
			wantBody:   "Body here\n",
			wantReuse:  false,
		},
		{
			name:       "go: HTTP/1.1 204 with trailing bytes ignored and poisons reuse",
			method:     "GET",
			wire:       "HTTP/1.1 204 No Content\r\n\r\nBody should not be read!\n",
			wantStatus: 204,
			wantBody:   "",
			wantReuse:  false,
		},
		{
			name:       "go: HTTP/1.0 with Content-Length and Connection close",
			method:     "GET",
			wire:       "HTTP/1.0 200 OK\r\nContent-Length: 10\r\nConnection: close\r\n\r\nBody here\n",
			wantStatus: 200,
			wantBody:   "Body here\n",
			wantReuse:  false,
		},
		{
			name:       "go: chunked leading-zero hex sizes",
			method:     "GET",
			wire:       "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0a\r\nBody here\n\r\n09\r\ncontinued\r\n0\r\n\r\n",
			wantStatus: 200,
			wantBody:   "Body here\ncontinued",
			wantReuse:  true,
		},
		{
			name:       "go: Trailer header without chunked encoding",
			method:     "GET",
			wire:       "HTTP/1.0 200 OK\r\nTrailer: Content-MD5, Content-Sources\r\nContent-Length: 10\r\nConnection: close\r\n\r\nBody here\n",
			wantStatus: 200,
			wantBody:   "Body here\n",
			wantReuse:  false,
		},
		{
			name:       "go: HEAD response with Transfer-Encoding chunked",
			method:     "HEAD",
			wire:       "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n",
			wantStatus: 200,
			wantBody:   "",
			wantReuse:  true,
		},
		{
			name:       "go: HEAD response HTTP/1.0 with Content-Length 256",
			method:     "HEAD",
			wire:       "HTTP/1.0 200 OK\r\nContent-Length: 256\r\n\r\n",
			wantStatus: 200,
			wantBody:   "",
			wantReuse:  false,
		},
		{
			name:       "go: HEAD response HTTP/1.1 with Content-Length 256",
			method:     "HEAD",
			wire:       "HTTP/1.1 200 OK\r\nContent-Length: 256\r\n\r\n",
			wantStatus: 200,
			wantBody:   "",
			wantReuse:  true,
		},
		{
			name:       "go: HEAD response HTTP/1.0 no CL or TE",
			method:     "HEAD",
			wire:       "HTTP/1.0 200 OK\r\n\r\n",
			wantStatus: 200,
			wantBody:   "",
			wantReuse:  false,
		},
		{
			name:       "go: explicit Content-Length 0",
			method:     "GET",
			wire:       "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n",
			wantStatus: 200,
			wantBody:   "",
			wantReuse:  true,
		},
		{
			name:       "go: empty reason-phrase with trailing space",
			method:     "GET",
			wire:       "HTTP/1.0 303 \r\n\r\n",
			wantStatus: 303,
			wantBody:   "",
			wantReuse:  false,
		},
		{
			name:       "go: empty reason-phrase without trailing space",
			method:     "GET",
			wire:       "HTTP/1.0 303\r\n\r\n",
			wantStatus: 303,
			wantBody:   "",
			wantReuse:  false,
		},
		{
			name:       "go: 206 multipart/byteranges with bare LF headers",
			method:     "GET",
			wire:       "HTTP/1.1 206 Partial Content\nConnection: close\nContent-Type: multipart/byteranges; boundary=18a75608c8f47cef\n\nsome body",
			wantStatus: 206,
			wantBody:   "some body",
			wantReuse:  false,
		},
		{
			name:       "go: 206 Partial Content with Content-Length",
			method:     "GET",
			wire:       "HTTP/1.1 206 Partial Content\r\nContent-Type: text/plain; charset=utf-8\r\nAccept-Ranges: bytes\r\nContent-Range: bytes 0-5/1862\r\nContent-Length: 6\r\n\r\nfoobar",
			wantStatus: 206,
			wantBody:   "foobar",
			wantReuse:  true,
		},
		{
			name:       "go: Connection keep-alive and close on one line (issue 8840)",
			method:     "HEAD",
			wire:       "HTTP/1.1 200 OK\r\nContent-Length: 256\r\nConnection: keep-alive, close\r\n\r\n",
			wantStatus: 200,
			wantBody:   "",
			wantReuse:  false,
		},
		{
			name:       "go: Connection keep-alive and close on two lines (issue 8840)",
			method:     "HEAD",
			wire:       "HTTP/1.1 200 OK\r\nContent-Length: 256\r\nConnection: keep-alive\r\nConnection: close\r\n\r\n",
			wantStatus: 200,
			wantBody:   "",
			wantReuse:  false,
		},
		{
			name:       "go: binary gzip payload with Content-Length",
			method:     "GET",
			wire:       "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: 23\r\nConnection: keep-alive\r\nKeep-Alive: timeout=7200\r\n\r\n\x1f\x8b\b\x00\x00\x00\x00\x00\x00\x00s\xf3\xf7\a\x00\xab'\xd4\x1a\x03\x00\x00\x00",
			wantStatus: 200,
			wantBody:   "\x1f\x8b\b\x00\x00\x00\x00\x00\x00\x00s\xf3\xf7\a\x00\xab'\xd4\x1a\x03\x00\x00\x00",
			wantReuse:  true,
		},
		{
			name:       "go: status 000, 001, 404, 999 accepted",
			method:     "GET",
			wire:       "HTTP/1.1 999 Done\r\nContent-Length: 0\r\n\r\n",
			wantStatus: 999,
			wantBody:   "",
			wantReuse:  true,
		},
		{
			name:       "go: HTTP/1.2 treated as HTTP/1.1 (RFC 9110 6.2)",
			method:     "GET",
			wire:       "HTTP/1.2 200 OK\r\nContent-Length: 2\r\n\r\nhi",
			wantStatus: 200,
			wantBody:   "hi",
			wantReuse:  true,
		},
		{
			name:       "go: duplicate equal Content-Length on 200",
			method:     "GET",
			wire:       "HTTP/1.1 200 OK\r\nContent-Length: 7\r\nContent-Length: 7\r\n\r\nGophers",
			wantStatus: 200,
			wantBody:   "Gophers",
			wantReuse:  true,
		},
		{
			name:       "rfc9110: Content-Length with leading zeros and equal comma list",
			method:     "GET",
			wire:       "HTTP/1.1 200 OK\r\nContent-Length: 0005, 5\r\n\r\nhello",
			wantStatus: 200,
			wantBody:   "hello",
			wantReuse:  true,
		},
		{
			name:       "rfc9112: reason-phrase with HTAB and empty header value",
			method:     "GET",
			wire:       "HTTP/1.1 200 O\tK\r\nX-Empty:\r\nX-Spaces:   \t \r\nContent-Length: 0\r\n\r\n",
			wantStatus: 200,
			wantBody:   "",
			wantReuse:  true,
			checkHdr:   map[string]string{"X-Empty": "", "X-Spaces": ""},
		},
		{
			name:       "rfc9112: chunked quoted extension escapes and trailing data poisons reuse",
			method:     "GET",
			wire:       "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4;a=\"x\\\"y\\\\z\";b=tok\r\nbody\r\n0\r\nX-T: 1\r\n\r\nJUNK",
			wantStatus: 200,
			wantBody:   "body",
			wantReuse:  false,
		},
		{
			name:       "go: duplicate equal Content-Length 0 with OWS on 300",
			method:     "GET",
			wire:       "HTTP/1.1 300 OK\r\nContent-Length: 0\r\nContent-Length: 0 \r\n\r\n",
			wantStatus: 300,
			wantBody:   "",
			wantReuse:  true,
		},
		{
			name:       "go: duplicate equal Content-Length on 204",
			method:     "GET",
			wire:       "HTTP/1.1 204 OK\r\nContent-Length: 3\r\nContent-Length: 3\r\n\r\n",
			wantStatus: 204,
			wantBody:   "",
			wantReuse:  true,
		},
		{
			name:       "go: duplicate equal Content-Length on 304",
			method:     "GET",
			wire:       "HTTP/1.1 304 OK\r\nContent-Length: 961\r\nContent-Length: 961\r\n\r\n",
			wantStatus: 304,
			wantBody:   "",
			wantReuse:  true,
		},
		{
			name:       "go: 304 with Transfer-Encoding chunked has no body",
			method:     "GET",
			wire:       "HTTP/1.1 304 Not Modified\r\nTransfer-Encoding: chunked\r\n\r\n",
			wantStatus: 304,
			wantBody:   "",
			wantReuse:  true,
		},
		{
			name:       "go: chunked extensions quoted, flag, and token",
			method:     "GET",
			wire:       "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n7;ext=\"some quoted string\"\r\nhello, \r\n17;someext\r\nworld! 0123456789abcdef\r\n0;someextension=sometoken\r\n\r\n",
			wantStatus: 200,
			wantBody:   "hello, world! 0123456789abcdef",
			wantReuse:  true,
		},
		// Zephyr test_peer.c cases.
		{
			name:       "zephyr: multiple interim 103 and 102 before 200",
			method:     "GET",
			wire:       "HTTP/1.1 103 Early Hints\r\nLink: </style.css>\r\n\r\nHTTP/1.1 102 Processing\r\nX-Step: 2\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 4\r\nX-Final: yes\r\n\r\ndone",
			wantStatus: 200,
			wantBody:   "done",
			wantReuse:  true,
			checkHdr:   map[string]string{"X-Final": "yes"},
		},
		{
			name:       "zephyr: 426 Upgrade Required declining Upgrade keeps reuse",
			method:     "GET",
			upgrade:    "websocket",
			wire:       "HTTP/1.1 426 Upgrade Required\r\nUpgrade: h2c\r\nConnection: Upgrade\r\nContent-Length: 2\r\n\r\nno",
			wantStatus: 426,
			wantBody:   "no",
			wantReuse:  true,
		},
		{
			name:       "zephyr: obs-fold multiline response header",
			method:     "GET",
			wire:       "HTTP/1.1 200 OK\r\nX-Folded: first\r\n   second\r\n\tthird\r\nX-After: plain\r\nContent-Length: 0\r\n\r\n",
			wantStatus: 200,
			wantBody:   "",
			wantReuse:  true,
			checkHdr:   map[string]string{"X-After": "plain"},
		},
		{
			name:       "zephyr: chunked trailers with OWS and reusable conn",
			method:     "GET",
			wire:       "HTTP/1.1 200 OK\r\nTransfer-Encoding: Chunked\r\nTrailer: X-Checksum\r\n\r\n5\r\nhello\r\n0\r\nX-Checksum: abc123\r\nX-Other:  spaced \r\n\r\n",
			wantStatus: 200,
			wantBody:   "hello",
			wantReuse:  true,
		},
		{
			name:       "zephyr: trailing pipelined response poisons reuse",
			method:     "GET",
			wire:       "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nokHTTP/1.1 200 OK\r\n",
			wantStatus: 200,
			wantBody:   "ok",
			wantReuse:  false,
		},
		{
			name:       "zephyr: HTTP/1.0 with Connection keep-alive is reusable",
			method:     "GET",
			wire:       "HTTP/1.0 200 OK\r\nConnection: keep-alive\r\nContent-Length: 3\r\n\r\nold",
			wantStatus: 200,
			wantBody:   "old",
			wantReuse:  true,
		},
		{
			name:       "zephyr: 101 Switching Protocols with immediate upgraded frame",
			method:     "GET",
			upgrade:    "websocket",
			wire:       "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\nfirst frame",
			wantStatus: 101,
			wantBody:   "first frame",
			wantReuse:  false,
			checkHdr:   map[string]string{"Upgrade": "websocket"},
		},
		{
			name:       "rfc9110: 100 Continue with Connection close disables reuse on 200",
			method:     "GET",
			wire:       "HTTP/1.1 100 Continue\r\nConnection: close\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
			wantStatus: 200,
			wantBody:   "ok",
			wantReuse:  false,
		},
		{
			name:       "rfc9110: 100 Continue followed by 101 Switching Protocols",
			method:     "GET",
			upgrade:    "websocket",
			wire:       "HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\nraw",
			wantStatus: 101,
			wantBody:   "raw",
			wantReuse:  false,
		},
		{
			name:       "rfc9110: Transfer-Encoding chunked with trailing HTAB OWS",
			method:     "GET",
			wire:       "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\t\r\n\r\n2\r\nok\r\n0000\r\n\r\n",
			wantStatus: 200,
			wantBody:   "ok",
			wantReuse:  true,
		},
		// Node.js llhttp test/response/*.md cases.
		{
			name:       "llhttp: simple response with HTAB and SP OWS",
			method:     "GET",
			wire:       "HTTP/1.1 200 OK\r\nHeader1: Value1\r\nHeader2:\t Value2\r\nContent-Length: 0\r\n\r\n",
			wantStatus: 200,
			wantBody:   "",
			wantReuse:  true,
			checkHdr:   map[string]string{"Header1": "Value1", "Header2": "Value2"},
		},
		{
			name:   "llhttp: Google 301 with dollar in header name and padded CL",
			method: "GET",
			wire: "HTTP/1.1 301 Moved Permanently\r\n" +
				"Location: http://www.google.com/\r\n" +
				"Content-Type: text/html; charset=UTF-8\r\n" +
				"Date: Sun, 26 Apr 2009 11:11:49 GMT\r\n" +
				"Expires: Tue, 26 May 2009 11:11:49 GMT\r\n" +
				"X-$PrototypeBI-Version: 1.6.0.3\r\n" +
				"Cache-Control: public, max-age=2592000\r\n" +
				"Server: gws\r\n" +
				"Content-Length:  215  \r\n\r\n" +
				"<HTML><HEAD><meta http-equiv=content-type content=text/html;charset=utf-8>\n" +
				"<TITLE>301 Moved</TITLE></HEAD><BODY>\n" +
				"<H1>301 Moved</H1>\n" +
				"The document has moved\n" +
				"<A HREF=\"http://www.google.com/\">here</A>.\r\n" +
				"</BODY></HTML>\r\n",
			wantStatus: 301,
			wantBody: "<HTML><HEAD><meta http-equiv=content-type content=text/html;charset=utf-8>\n" +
				"<TITLE>301 Moved</TITLE></HEAD><BODY>\n" +
				"<H1>301 Moved</H1>\n" +
				"The document has moved\n" +
				"<A HREF=\"http://www.google.com/\">here</A>.\r\n" +
				"</BODY></HTML>\r\n",
			wantReuse: true,
			checkHdr:  map[string]string{"X-$PrototypeBI-Version": "1.6.0.3"},
		},
		{
			name:   "llhttp: amazon.com 301 long headers and 1-byte LF chunk",
			method: "GET",
			wire: "HTTP/1.1 301 MovedPermanently\r\n" +
				"Date: Wed, 15 May 2013 17:06:33 GMT\r\n" +
				"Server: Server\r\n" +
				"x-amz-id-1: 0GPHKXSJQ826RK7GZEB2\r\n" +
				"p3p: policyref=\"http://www.amazon.com/w3c/p3p.xml\",CP=\"CAO DSP LAW CUR ADM IVAo IVDo CONo OTPo OUR DELi PUBi OTRi BUS PHY ONL UNI PUR FIN COM NAV INT DEM CNT STA HEA PRE LOC GOV OTC \"\r\n" +
				"x-amz-id-2: STN69VZxIFSz9YJLbz1GDbxpbjG6Qjmmq5E3DxRhOUw+Et0p4hr7c/Q8qNcx4oAD\r\n" +
				"Location: http://www.amazon.com/Dan-Brown/e/B000AP9DSU/ref=s9_pop_gw_al1?_encoding=UTF8&refinementId=618073011&pf_rd_m=ATVPDKIKX0DER&pf_rd_s=center-2&pf_rd_r=0SHYY5BZXN3KR20BNFAY&pf_rd_t=101&pf_rd_p=1263340922&pf_rd_i=507846\r\n" +
				"Vary: Accept-Encoding,User-Agent\r\n" +
				"Content-Type: text/html; charset=ISO-8859-1\r\n" +
				"Transfer-Encoding: chunked\r\n\r\n" +
				"1\r\n\n\r\n0\r\n\r\n",
			wantStatus: 301,
			wantBody:   "\n",
			wantReuse:  true,
		},
		{
			name:       "llhttp: no headers and no body 404",
			method:     "GET",
			wire:       "HTTP/1.1 404 Not Found\r\n\r\n",
			wantStatus: 404,
			wantBody:   "",
			wantReuse:  false,
		},
		{
			name:       "llhttp: no reason phrase HTTP/1.1 301",
			method:     "GET",
			wire:       "HTTP/1.1 301\r\n\r\n",
			wantStatus: 301,
			wantBody:   "",
			wantReuse:  false,
		},
		{
			name:       "llhttp: extra space between status code and reason",
			method:     "GET",
			wire:       "HTTP/1.1 200  OK\r\nContent-Length: 0\r\n\r\n",
			wantStatus: 200,
			wantBody:   "",
			wantReuse:  true,
		},
		{
			name:   "llhttp: underscore in header key (doubleclick)",
			method: "GET",
			wire: "HTTP/1.1 200 OK\r\n" +
				"Server: DCLK-AdSvr\r\n" +
				"Content-Type: text/xml\r\n" +
				"Content-Length: 0\r\n" +
				"DCLK_imp: v7;x;114750856;0-0;0;17820020;0/0;21603567/21621457/1;;~okv=;dcmt=text/xml;;~cs=o\r\n\r\n",
			wantStatus: 200,
			wantBody:   "",
			wantReuse:  true,
			checkHdr:   map[string]string{"DCLK_imp": "v7;x;114750856;0-0;0;17820020;0/0;21603567/21621457/1;;~okv=;dcmt=text/xml;;~cs=o"},
		},
		{
			name:   "llhttp: empty header value does not merge next header (bonjourmadame)",
			method: "GET",
			wire: "HTTP/1.0 301 Moved Permanently\r\n" +
				"Date: Thu, 03 Jun 2010 09:56:32 GMT\r\n" +
				"Server: Apache/2.2.3 (Red Hat)\r\n" +
				"Cache-Control: public\r\n" +
				"Pragma: \r\n" +
				"Location: http://www.bonjourmadame.fr/\r\n" +
				"Vary: Accept-Encoding\r\n" +
				"Content-Length: 0\r\n" +
				"Content-Type: text/html; charset=UTF-8\r\n" +
				"Connection: keep-alive\r\n\r\n",
			wantStatus: 301,
			wantBody:   "",
			wantReuse:  true,
			checkHdr:   map[string]string{"Pragma": "", "Location": "http://www.bonjourmadame.fr/"},
		},
		{
			name:   "llhttp: dot and underscore leading header names",
			method: "GET",
			wire: "HTTP/1.1 200 OK\r\n" +
				".et-Cookie: PlaxoCS=1274804622353690521; path=/; domain=.plaxo.com\r\n" +
				"_eep-Alive: timeout=45\r\n" +
				"_onnection: Keep-Alive\r\n" +
				"Transfer-Encoding: chunked\r\n" +
				"Connection: close\r\n\r\n" +
				"0\r\n\r\n",
			wantStatus: 200,
			wantBody:   "",
			wantReuse:  false,
			checkHdr:   map[string]string{".et-Cookie": "PlaxoCS=1274804622353690521; path=/; domain=.plaxo.com"},
		},
		{
			name:       "llhttp: non-ASCII obs-text in status reason phrase",
			method:     "GET",
			wire:       "HTTP/1.1 500 Ori\xc3\xabntatieprobleem\r\nDate: Fri, 5 Nov 2010 23:07:12 GMT+2\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
			wantStatus: 500,
			wantBody:   "",
			wantReuse:  false,
		},
		{
			name:       "llhttp: Content-Length-X prefix header ignored",
			method:     "GET",
			wire:       "HTTP/1.1 200 OK\r\nContent-Length-X: 0\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nOK\r\n0\r\n\r\n",
			wantStatus: 200,
			wantBody:   "OK",
			wantReuse:  true,
		},
		{
			name:       "llhttp: tabs surrounding Content-Length",
			method:     "GET",
			wire:       "HTTP/1.1 200 OK\r\nContent-Length:\t5\t\r\n\r\nhello",
			wantStatus: 200,
			wantBody:   "hello",
			wantReuse:  true,
		},
		{
			name:       "llhttp: mixed case conTENT-Length",
			method:     "GET",
			wire:       "HTTP/1.1 200 OK\r\nconTENT-Length: 5\r\n\r\nHELLO",
			wantStatus: 200,
			wantBody:   "HELLO",
			wantReuse:  true,
		},
		{
			name:       "llhttp: tabs surrounding chunked TE",
			method:     "GET",
			wire:       "HTTP/1.1 200 OK\r\nTransfer-Encoding:\tchunked\t\r\n\r\n5\r\nhello\r\n0\r\n\r\n",
			wantStatus: 200,
			wantBody:   "hello",
			wantReuse:  true,
		},
		{
			name:       "llhttp: chunk extensions multiple parameters and flags",
			method:     "GET",
			wire:       "HTTP/1.1 200 OK\r\nTransfer-encoding: chunked\r\n\r\n5;ilovew3;somuchlove=aretheseparametersfor\r\nhello\r\n6;blahblah;blah\r\n world\r\n0\r\n\r\n",
			wantStatus: 200,
			wantBody:   "hello world",
			wantReuse:  true,
		},
		{
			name:       "llhttp: chunk extensions quoted values with semicolons and escapes",
			method:     "GET",
			wire:       "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5;ilovew3=\"I \\\"love\\\"; \\\\extensions\\\\\";somuchlove=\"aretheseparametersfor\";blah;foo=bar\r\nhello\r\n6;blahblah;blah\r\n world\r\n0\r\n\r\n",
			wantStatus: 200,
			wantBody:   "hello world",
			wantReuse:  true,
		},
		{
			name:       "llhttp: lowercase and uppercase hex chunk sizes with 000 end",
			method:     "GET",
			wire:       "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\na\r\n0123456789\r\nA\r\nabcdefghij\r\n000\r\n\r\n",
			wantStatus: 200,
			wantBody:   "0123456789abcdefghij",
			wantReuse:  true,
		},
		{
			name:       "llhttp: HTTP/1.0 keep-alive without CL still reads to EOF",
			method:     "GET",
			wire:       "HTTP/1.0 200 OK\r\nConnection: keep-alive\r\n\r\nHTTP/1.0 200 OK",
			wantStatus: 200,
			wantBody:   "HTTP/1.0 200 OK",
			wantReuse:  false,
		},
		{
			name:       "llhttp: HTTP/1.0 keep-alive 204 ignores trailing data and poisons reuse",
			method:     "GET",
			wire:       "HTTP/1.0 204 No content\r\nConnection: keep-alive\r\n\r\nHTTP/1.0 200 OK",
			wantStatus: 204,
			wantBody:   "",
			wantReuse:  false,
		},
		{
			name:       "llhttp: HTTP/1.1 Connection close with CL stops at CL and poisons reuse",
			method:     "GET",
			wire:       "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\n2ad731e3-4dcd-4f70-b871-0ad284b29ffc",
			wantStatus: 200,
			wantBody:   "2ad73",
			wantReuse:  false,
		},
		{
			name:       "llhttp: HTTP 200 with Upgrade header and Content-Length",
			method:     "GET",
			upgrade:    "h2c",
			wire:       "HTTP/1.1 200 OK\r\nConnection: upgrade\r\nUpgrade: h2c\r\nContent-Length: 4\r\n\r\nbody",
			wantStatus: 200,
			wantBody:   "body",
			wantReuse:  true,
		},
		{
			name:       "llhttp: HTTP 200 with Upgrade header and chunked TE",
			method:     "GET",
			upgrade:    "h2c",
			wire:       "HTTP/1.1 200 OK\r\nConnection: upgrade\r\nUpgrade: h2c\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nbo\r\n2\r\ndy\r\n0\r\n\r\n",
			wantStatus: 200,
			wantBody:   "body",
			wantReuse:  true,
		},
		{
			name:       "llhttp: 100 Continue followed by 404 Not Found",
			method:     "GET",
			wire:       "HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 404 Not Found\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: 14\r\n\r\n404: Not Found",
			wantStatus: 404,
			wantBody:   "404: Not Found",
			wantReuse:  true,
		},
		{
			name:       "llhttp: 103 Early Hints followed by 200 OK",
			method:     "GET",
			wire:       "HTTP/1.1 103 Early Hints\r\nLink: </styles.css>; rel=preload; as=style\r\n\r\nHTTP/1.1 200 OK\r\nConnection: keep-alive\r\nContent-Length: 16\r\n\r\nresponse content",
			wantStatus: 200,
			wantBody:   "response content",
			wantReuse:  true,
		},
		// Python h11 test_io.py, test_headers.py, and test_connection.py cases.
		{
			name:       "h11: single-character words with trailing space in header value",
			method:     "GET",
			wire:       "HTTP/1.0 200 OK\r\nFoo: a a a a a \r\n\r\n",
			wantStatus: 200,
			wantBody:   "",
			wantReuse:  false,
			checkHdr:   map[string]string{"Foo": "a a a a a"},
		},
		{
			name:       "h11: empty and OWS-only header values",
			method:     "GET",
			wire:       "HTTP/1.0 200 OK\r\nFoo:\r\nBar: \t \t \r\n\r\n",
			wantStatus: 200,
			wantBody:   "",
			wantReuse:  false,
			checkHdr:   map[string]string{"Foo": "", "Bar": ""},
		},
		{
			name:       "h11: header ending with LF then CRLF",
			method:     "GET",
			wire:       "HTTP/1.1 200 OK\r\nSomeHeader: val\n\r\n",
			wantStatus: 200,
			wantBody:   "",
			wantReuse:  false,
			checkHdr:   map[string]string{"SomeHeader": "val"},
		},
		{
			name:       "h11: mixed CRLF and bare LF headers",
			method:     "GET",
			wire:       "HTTP/1.1 200 OK\r\nSomeHeader1: val1\nSomeHeader2: val2\n\r\n",
			wantStatus: 200,
			wantBody:   "",
			wantReuse:  false,
			checkHdr:   map[string]string{"SomeHeader1": "val1", "SomeHeader2": "val2"},
		},
		{
			name:       "h11: chunked mixed-case hex aA (170 bytes)",
			method:     "GET",
			wire:       "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\naA\r\n" + strings.Repeat("x", 0xaa) + "\r\n0\r\n\r\n",
			wantStatus: 200,
			wantBody:   strings.Repeat("x", 0xaa),
			wantReuse:  true,
		},
		{
			name:       "h11: chunk extensions with BWS after semicolon",
			method:     "GET",
			wire:       "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5; hello=there\r\nxxxxx\r\n0; random=\"junk\"; some=more; canbe=lonnnnngg\r\n\r\n",
			wantStatus: 200,
			wantBody:   "xxxxx",
			wantReuse:  true,
		},
		{
			name:       "h11: mixed-case cLOse token inside Connection comma list",
			method:     "GET",
			wire:       "HTTP/1.1 200 OK\r\nConnection: a, b, cLOse, foo\r\nContent-Length: 2\r\n\r\nok",
			wantStatus: 200,
			wantBody:   "ok",
			wantReuse:  false,
		},
		{
			name:       "h11: mixed-case Transfer-Encoding cHuNkEd",
			method:     "GET",
			wire:       "HTTP/1.1 200 OK\r\nTransfer-Encoding: cHuNkEd\r\n\r\n2\r\nok\r\n0\r\n\r\n",
			wantStatus: 200,
			wantBody:   "ok",
			wantReuse:  true,
		},
		{
			name:       "h11: Content-Length equal comma list with spaces around comma",
			method:     "GET",
			wire:       "HTTP/1.1 200 OK\r\nContent-Length: 0 , 0\r\n\r\n",
			wantStatus: 200,
			wantBody:   "",
			wantReuse:  true,
		},
		// curl/curl tests/data/test* cases.
		{
			name:       "curl: test1116 chunked trailer without Trailer header",
			method:     "GET",
			wire:       "HTTP/1.1 200 funky chunky!\r\nTransfer-Encoding: chunked\r\nConnection: mooo\r\n\r\n4\r\naaaa\r\n3\r\nbbb\r\n5;heresatest=moooo\r\ncccc\n\r\n0\r\nchunky-trailer: header data\r\nanother-header: yes\r\n\r\n",
			wantStatus: 200,
			wantBody:   "aaaabbbcccc\n",
			wantReuse:  true,
		},
		{
			name:       "curl: test1274 folded Connection close header disables reuse",
			method:     "GET",
			wire:       "HTTP/1.1 200 OK\r\nServer: test-server/\r\n fake\r\n folded\r\nTabs: tab-instead/\t\r\n\tonly\r\n\t mixed\r\nContent-Length: 6\r\nConnection:                                              \r\n   close\r\n\r\n-foo-\n",
			wantStatus: 200,
			wantBody:   "-foo-\n",
			wantReuse:  false,
		},
		{
			name:       "curl: test1816 ignore Location in 103 Early Hints",
			method:     "GET",
			wire:       "HTTP/1.1 103 Early Hints\r\nLocation: tricky-thing\r\n\r\nHTTP/1.1 301 OK\r\nContent-Length: 6\r\nLocation: over-there\r\n\r\n12345\n",
			wantStatus: 301,
			wantBody:   "12345\n",
			wantReuse:  true,
			checkHdr:   map[string]string{"Location": "over-there"},
		},
		{
			name:       "curl: test3052 colon inside status reason phrase",
			method:     "GET",
			wire:       "HTTP/1.1 503 Error: try later\r\nContent-Length: 6\r\nConnection: close\r\n\r\nhello\n",
			wantStatus: 503,
			wantBody:   "hello\n",
			wantReuse:  false,
		},
		// h2o/picohttpparser test.c cases.
		{
			name:       "picohttpparser: pipe and tilde tchar header name",
			method:     "GET",
			wire:       "HTTP/1.1 200 OK\r\n\x7c\x7e: 1\r\nContent-Length: 0\r\n\r\n",
			wantStatus: 200,
			wantBody:   "",
			wantReuse:  true,
			checkHdr:   map[string]string{"|~": "1"},
		},
		{
			name:       "picohttpparser: MSB obs-text and UTF-8 bytes in header value",
			method:     "GET",
			wire:       "HTTP/1.1 200 OK\r\nh: c\xa2y\r\nUser-Agent: \xe3\x81\xb2\xe3/1.0\r\nContent-Length: 0\r\n\r\n",
			wantStatus: 200,
			wantBody:   "",
			wantReuse:  true,
			checkHdr:   map[string]string{"h": "c\xa2y", "User-Agent": "\xe3\x81\xb2\xe3/1.0"},
		},
		{
			name:       "picohttpparser: leading and trailing SP/HTAB trimmed in header value",
			method:     "GET",
			wire:       "HTTP/1.1 200 OK\r\nbar: \t b\t \t\r\nContent-Length: 0\r\n\r\n",
			wantStatus: 200,
			wantBody:   "",
			wantReuse:  true,
			checkHdr:   map[string]string{"bar": "b"},
		},
		{
			name:       "picohttpparser: BWS before semicolon in chunk extension (RFC 9112 7.1.1)",
			method:     "GET",
			wire:       "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n6 ; comment\r\nhello \r\n5\r\nworld\r\n0\r\n\r\n",
			wantStatus: 200,
			wantBody:   "hello world",
			wantReuse:  true,
		},
		// hyperium/hyper src/proto/h1/ and tests/client.rs cases.
		{
			name:       "hyper: HTAB inside header value preserved",
			method:     "GET",
			wire:       "HTTP/1.1 200 OK\r\nserver: hello\tworld\r\nContent-Length: 0\r\n\r\n",
			wantStatus: 200,
			wantBody:   "",
			wantReuse:  true,
			checkHdr:   map[string]string{"server": "hello\tworld"},
		},
		{
			name:       "hyper: duplicate comma-list Content-Length with trailing bytes poisons reuse",
			method:     "GET",
			wire:       "HTTP/1.1 200 OK\r\nContent-Length: 3,3\r\nContent-Length: 3,3\r\n\r\nabc\r\n",
			wantStatus: 200,
			wantBody:   "abc",
			wantReuse:  false,
		},
		{
			name:       "hyper: Connection close then keep-alive disables reuse",
			method:     "GET",
			wire:       "HTTP/1.1 200 OK\r\ncontent-length: 0\r\nconnection: close\r\nconnection: keep-alive\r\n\r\n",
			wantStatus: 200,
			wantBody:   "",
			wantReuse:  false,
		},
		{
			name:       "hyper: HTTP/1.0 keep-alive inside comma list enables reuse",
			method:     "GET",
			wire:       "HTTP/1.0 200 OK\r\ncontent-length: 0\r\nconnection: foo, keep-alive, bar\r\n\r\n",
			wantStatus: 200,
			wantBody:   "",
			wantReuse:  true,
		},
		{
			name:       "hyper: HTTP/1.0 keep-alive plus unrelated Connection header keeps reuse",
			method:     "GET",
			wire:       "HTTP/1.0 200 OK\r\ncontent-length: 0\r\nconnection: keep-alive\r\nconnection: foo\r\n\r\n",
			wantStatus: 200,
			wantBody:   "",
			wantReuse:  true,
		},
		{
			name:       "hyper: HTTP/1.0 keep-alive and close disables reuse",
			method:     "GET",
			wire:       "HTTP/1.0 200 OK\r\ncontent-length: 0\r\nconnection: keep-alive\r\nconnection: close\r\n\r\n",
			wantStatus: 200,
			wantBody:   "",
			wantReuse:  false,
		},
		{
			name:       "hyper: pathological chunked trailers with framing header names",
			method:     "GET",
			wire:       "HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\ntrailer: chunky-trailer1\r\n\r\n5\r\nhello\r\n0\r\nchunky-trailer1: header data1\r\nsneaky-trailer: not in trailer header\r\ntransfer-encoding: chunked\r\ncontent-length: 5\r\ntrailer: foo\r\n\r\n",
			wantStatus: 200,
			wantBody:   "hello",
			wantReuse:  true,
		},
		{
			name:       "hyper: BWS before and after semicolon in chunk extension",
			method:     "GET",
			wire:       "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3   ; extension=123\r\nabc\r\n0\r\n\r\n",
			wantStatus: 200,
			wantBody:   "abc",
			wantReuse:  true,
		},
		// python/cpython Lib/test/test_httplib.py cases.
		{
			name:       "cpython: all RFC 9110 tchar symbols in header name",
			method:     "GET",
			wire:       "HTTP/1.1 200 OK\r\n!#$%&'*+-.^_`|~: value\r\nContent-Length: 0\r\n\r\n",
			wantStatus: 200,
			wantBody:   "",
			wantReuse:  true,
			checkHdr:   map[string]string{"!#$%&'*+-.^_`|~": "value"},
		},
		{
			name:       "cpython: redundant CL with tabs and comma list",
			method:     "GET",
			wire:       "HTTP/1.1 200 OK\r\nContent-Length: 6\r\nContent-Length: 6,\t 6\t\r\n\r\nbody\r\n",
			wantStatus: 200,
			wantBody:   "body\r\n",
			wantReuse:  true,
		},
		{
			name:       "cpython: header without space after colon",
			method:     "GET",
			wire:       "HTTP/1.0 200 OK\r\nX-Dummy:1\r\n\r\n",
			wantStatus: 200,
			wantBody:   "",
			wantReuse:  false,
			checkHdr:   map[string]string{"X-Dummy": "1"},
		},
		{
			name:       "cpython: three consecutive 100 Continue before 200",
			method:     "GET",
			wire:       "HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello",
			wantStatus: 200,
			wantBody:   "hello",
			wantReuse:  true,
		},
		// narfindustries/http-garden TROPHIES.md valid behavior cases.
		{
			name:       "http-garden: leading-zero Content-Length 010 is decimal 10 not octal 8",
			method:     "GET",
			wire:       "HTTP/1.1 200 OK\r\nContent-Length: 010\r\n\r\n0123456789",
			wantStatus: 200,
			wantBody:   "0123456789",
			wantReuse:  true,
		},
		{
			name:       "http-garden: obs-text 0x85 and 0xa0 not stripped as OWS",
			method:     "GET",
			wire:       "HTTP/1.1 200 OK\r\nUser: \x85admin\xa0\r\nContent-Length: 0\r\n\r\n",
			wantStatus: 200,
			wantBody:   "",
			wantReuse:  true,
			checkHdr:   map[string]string{"User": "\x85admin\xa0"},
		},
		{
			name:       "http-garden: chunked trailer without space after colon",
			method:     "GET",
			wire:       "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\nX:HTTP/1.1 200 OK\r\n\r\n",
			wantStatus: 200,
			wantBody:   "",
			wantReuse:  true,
		},
		// nodejs/node and nodejs/undici cases.
		{
			name:       "undici: 204 with CL and forged pipelined response poisons reuse",
			method:     "GET",
			wire:       "HTTP/1.1 204 X\r\ncontent-length: 44\r\n\r\nHTTP/1.1 200 OK\r\ncontent-length: 6\r\n\r\nFORGED",
			wantStatus: 204,
			wantBody:   "",
			wantReuse:  false,
		},
		{
			name:       "undici: 304 with CL and forged pipelined response poisons reuse",
			method:     "GET",
			wire:       "HTTP/1.1 304 X\r\ncontent-length: 44\r\n\r\nHTTP/1.1 200 OK\r\ncontent-length: 6\r\n\r\nFORGED",
			wantStatus: 304,
			wantBody:   "",
			wantReuse:  false,
		},
		{
			name:       "undici: 204 with TE chunked and forged pipelined response poisons reuse",
			method:     "GET",
			wire:       "HTTP/1.1 204 X\r\ntransfer-encoding: chunked\r\n\r\nHTTP/1.1 200 OK\r\ncontent-length: 6\r\n\r\nFORGED",
			wantStatus: 204,
			wantBody:   "",
			wantReuse:  false,
		},
		{
			name:       "undici: 304 with TE chunked and forged pipelined response poisons reuse",
			method:     "GET",
			wire:       "HTTP/1.1 304 X\r\ntransfer-encoding: chunked\r\n\r\nHTTP/1.1 200 OK\r\ncontent-length: 6\r\n\r\nFORGED",
			wantStatus: 304,
			wantBody:   "",
			wantReuse:  false,
		},
		{
			name:       "undici: trailing bytes beyond CL=1 poison reuse (issue 810)",
			method:     "GET",
			wire:       "HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\n11111\r\n",
			wantStatus: 200,
			wantBody:   "1",
			wantReuse:  false,
		},
		{
			name:       "node: trailing garbage after 302 Content-Length 0 poisons reuse",
			method:     "GET",
			wire:       "HTTP/1.1 302 Object Moved\r\nContent-Length: 0\r\n\r\nhi world",
			wantStatus: 302,
			wantBody:   "",
			wantReuse:  false,
		},
		{
			name:       "undici: chunked two bare LF payload chunks (issue 268)",
			method:     "GET",
			wire:       "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1\r\n\n\r\n1\r\n\n\r\n0\r\n\r\n",
			wantStatus: 200,
			wantBody:   "\n\n",
			wantReuse:  true,
		},
		{
			name:       "node: 101 without reason phrase and raw upgrade head",
			method:     "GET",
			upgrade:    "websocket",
			wire:       "HTTP/1.1 101\r\nhello: world\r\nconnection: upgrade\r\nupgrade: websocket\r\n\r\nnurtzo",
			wantStatus: 101,
			wantBody:   "nurtzo",
			wantReuse:  false,
			checkHdr:   map[string]string{"hello": "world", "upgrade": "websocket"},
		},
		{
			name:       "node: 200 advertising Upgrade keeps normal framing and reuse",
			method:     "GET",
			wire:       "HTTP/1.1 200 OK\r\nConnection: upgrade, keep-alive\r\nUpgrade: h2c\r\nContent-Length: 11\r\n\r\nhello world",
			wantStatus: 200,
			wantBody:   "hello world",
			wantReuse:  true,
		},
		{
			name:       "undici: HTTP/1.0 Connection x-keep-alive is not keep-alive",
			method:     "GET",
			wire:       "HTTP/1.0 200 OK\r\nContent-Length: 0\r\nConnection: x-keep-alive\r\n\r\n",
			wantStatus: 200,
			wantBody:   "",
			wantReuse:  false,
		},
		{
			name:       "undici: HTTP/1.0 Connection with uppercase KEEP-ALIVE and HTAB OWS",
			method:     "GET",
			wire:       "HTTP/1.0 200 OK\r\nContent-Length: 0\r\nConnection: x-token, \tKEEP-ALIVE\t \r\n\r\n",
			wantStatus: 200,
			wantBody:   "",
			wantReuse:  true,
		},
		{
			name:       "undici: __proto__ and constructor header and trailer names",
			method:     "GET",
			wire:       "HTTP/1.1 200 OK\r\n__proto__: pwned\r\nconstructor: built-in\r\ntransfer-encoding: chunked\r\n\r\n2\r\nOK\r\n0\r\n__proto__: trailer\r\nconstructor: built-in-trailer\r\n\r\n",
			wantStatus: 200,
			wantBody:   "OK",
			wantReuse:  true,
			checkHdr:   map[string]string{"__proto__": "pwned", "constructor": "built-in"},
		},
		{
			name:       "undici: 205 Reset Content with Content-Length 0",
			method:     "GET",
			wire:       "HTTP/1.1 205 Reset Content\r\ncontent-length: 0\r\n\r\n",
			wantStatus: 205,
			wantBody:   "",
			wantReuse:  true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			for _, seg := range []int{0, 1, 7} {
				var c Client
				if err := c.Configure(ClientConfig{
					HeaderBuf:   make([]byte, 1024),
					MaxFields:   32,
					MaxBodyLine: 256,
				}); err != nil {
					t.Fatal(err)
				}
				conn := &scriptConn{in: []byte(tc.wire), seg: seg}
				resp, err := c.Do(conn, &Request{
					Method:  tc.method,
					Host:    "example.com",
					Target:  "/",
					Upgrade: tc.upgrade,
				})
				if err != nil {
					t.Fatalf("seg=%d Do: %v", seg, err)
				}
				if resp.StatusCode != tc.wantStatus {
					t.Fatalf("seg=%d status = %d, want %d", seg, resp.StatusCode, tc.wantStatus)
				}
				for k, want := range tc.checkHdr {
					if got := string(resp.Header.GetFold(k)); got != want {
						t.Fatalf("seg=%d header %s = %q, want %q", seg, k, got, want)
					}
				}
				body, err := io.ReadAll(resp.Body)
				if err != nil {
					t.Fatalf("seg=%d body: %v", seg, err)
				}
				if string(body) != tc.wantBody {
					t.Fatalf("seg=%d body = %q, want %q", seg, body, tc.wantBody)
				}
				// Trailing bytes only poison reuse once buffered in HeaderBuf.
				if seg == 0 && resp.Body.Reusable() != tc.wantReuse {
					t.Fatalf("seg=%d Reusable() = %v, want %v", seg, resp.Body.Reusable(), tc.wantReuse)
				}
			}
		})
	}
}

// TestResponseCorpusMalformed checks malformed and hostile HTTP/1.x responses
// from Go, Zephyr, llhttp, h11, curl, picohttpparser, hyper, CPython, http-garden, Node, and Undici.
func TestResponseCorpusMalformed(t *testing.T) {
	tests := []struct {
		name      string
		method    string
		wire      string
		bufSize   int
		maxFields int
		maxLine   int
		maxTrail  int
		max1xx    int
		wantErr   error // error from Do or Body.Read
	}{
		// Go net/http response_test.go TestReadResponseErrors.
		{"go: empty EOF", "GET", "", 0, 0, 0, 0, 0, io.ErrUnexpectedEOF},
		{"go: truncated header EOF", "GET", "HTTP/1.1 301 Moved Permanently\r\nFoo: bar", 0, 0, 0, 0, 0, io.ErrUnexpectedEOF},
		{"go: bare version HTTP/1.1", "GET", "HTTP/1.1", 0, 0, 0, 0, 0, io.ErrUnexpectedEOF},
		{"go: bare version HTTP/2.0", "GET", "HTTP/2.0", 0, 0, 0, 0, 0, io.ErrUnexpectedEOF},
		{"go: status 20X", "GET", "HTTP/1.1 20X Unknown\r\nFoo: bar\r\n\r\n", 0, 0, 0, 0, 0, ErrBadStatusLine},
		{"go: status abcd", "GET", "HTTP/1.1 abcd Unknown\r\nFoo: bar\r\n\r\n", 0, 0, 0, 0, 0, ErrBadStatusLine},
		{"go: status non-ASCII", "GET", "HTTP/1.1 二百/两百 OK\r\nFoo: bar\r\n\r\n", 0, 0, 0, 0, 0, ErrBadStatusLine},
		{"go: status missing", "GET", "HTTP/1.1  Unknown\r\nFoo: bar\r\n\r\n", 0, 0, 0, 0, 0, ErrBadStatusLine},
		{"go: status hex c8", "GET", "HTTP/1.1 c8 OK\r\nFoo: bar\r\n\r\n", 0, 0, 0, 0, 0, ErrBadStatusLine},
		{"go: status 0x12d", "GET", "HTTP/1.1 0x12d Moved Permanently\r\nFoo: bar\r\n\r\n", 0, 0, 0, 0, 0, ErrBadStatusLine},
		{"go: status 2-digit 20", "GET", "HTTP/1.1 20 OK\r\nFoo: bar\r\n\r\n", 0, 0, 0, 0, 0, ErrBadStatusLine},
		{"go: status 2-digit 00", "GET", "HTTP/1.1 00 OK\r\nFoo: bar\r\n\r\n", 0, 0, 0, 0, 0, ErrBadStatusLine},
		{"go: status negative -10", "GET", "HTTP/1.1 -10 OK\r\nFoo: bar\r\n\r\n", 0, 0, 0, 0, 0, ErrBadStatusLine},
		{"go: status 4-digit 1000", "GET", "HTTP/1.1 1000 OK\r\nFoo: bar\r\n\r\n", 0, 0, 0, 0, 0, ErrBadStatusLine},
		{"go: status negative -1", "GET", "HTTP/1.1 -1 OK\r\nFoo: bar\r\n\r\n", 0, 0, 0, 0, 0, ErrBadStatusLine},
		{"go: status negative -200", "GET", "HTTP/1.1 -200 OK\r\nFoo: bar\r\n\r\n", 0, 0, 0, 0, 0, ErrBadStatusLine},
		{"go: version HTTP/2.0", "GET", "HTTP/2.0 200 OK\r\n\r\n", 0, 0, 0, 0, 0, ErrBadStatusLine},
		{"go: version HTTP/1.100000000002", "GET", "HTTP/1.100000000002 200 OK\r\n\r\n", 0, 0, 0, 0, 0, ErrBadStatusLine},
		{"go: version HTTP/1.-1", "GET", "HTTP/1.-1 200 OK\r\n\r\n", 0, 0, 0, 0, 0, ErrBadStatusLine},
		{"go: version HTTP/A.B", "GET", "HTTP/A.B 200 OK\r\n\r\n", 0, 0, 0, 0, 0, ErrBadStatusLine},
		{"go: version HTTP/1", "GET", "HTTP/1 200 OK\r\n\r\n", 0, 0, 0, 0, 0, ErrBadStatusLine},
		{"go: version lowercase http/1.1", "GET", "http/1.1 200 OK\r\n\r\n", 0, 0, 0, 0, 0, ErrBadStatusLine},
		{"go: conflicting CL 10 vs 7", "GET", "HTTP/1.1 200 OK\r\nContent-Length: 10\r\nContent-Length: 7\r\n\r\nGopher hey", 0, 0, 0, 0, 0, ErrBadFraming},
		{"go: conflicting CL 0 vs 7 on 201", "GET", "HTTP/1.1 201 OK\r\nContent-Length: 0\r\nContent-Length: 7\r\n\r\nGophers", 0, 0, 0, 0, 0, ErrBadFraming},
		{"go: empty CL twice", "GET", "HTTP/1.1 200 OK\r\nContent-Length:\r\nContent-Length:\r\n\r\n", 0, 0, 0, 0, 0, ErrBadFraming},
		{"go: empty CL and 0 on 206", "GET", "HTTP/1.1 206 OK\r\nContent-Length:\r\nContent-Length: 0 \r\nConnection: close\r\n\r\n", 0, 0, 0, 0, 0, ErrBadFraming},
		{"go: conflicting CL on 204", "GET", "HTTP/1.1 204 OK\r\nContent-Length: 7\r\nContent-Length: 8\r\n\r\n", 0, 0, 0, 0, 0, ErrBadFraming},
		{"go: conflicting CL on 304", "GET", "HTTP/1.1 304 OK\r\nContent-Length: 880\r\nContent-Length: 1\r\n\r\n", 0, 0, 0, 0, 0, ErrBadFraming},
		{"go: leading space first header (issue 22464)", "GET", "HTTP/1.1 200 OK\r\n Content-type: text/html\r\nFoo: bar\r\n\r\n", 0, 0, 0, 0, 0, ErrBadHeader},
		{"go: leading tab first header (issue 22464)", "GET", "HTTP/1.1 200 OK\r\n\tContent-type: text/html\r\nFoo: bar\r\n\r\n", 0, 0, 0, 0, 0, ErrBadHeader},
		{"go: two spaces before status (issue 19989, strict RFC 9112 4)", "GET", "HTTP/1.0  401 Unauthorized\r\nContent-Length: 0\r\n\r\n", 0, 0, 0, 0, 0, ErrBadStatusLine},
		// Go net/http transfer_test.go and transport_test.go.
		{"go: TE fugazi", "GET", "HTTP/1.1 200 OK\r\nTransfer-Encoding: fugazi\r\n\r\n", 0, 0, 0, 0, 0, ErrBadFraming},
		{"go: TE empty", "GET", "HTTP/1.1 200 OK\r\nTransfer-Encoding: \r\n\r\n", 0, 0, 0, 0, 0, ErrBadFraming},
		{"go: TE chunked, identity", "GET", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked, identity\r\n\r\n", 0, 0, 0, 0, 0, ErrBadFraming},
		{"go: TE chunked then identity", "GET", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: identity\r\n\r\n", 0, 0, 0, 0, 0, ErrBadFraming},
		{"go: TE multiple mixed values", "GET", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked, chunked\r\nTransfer-Encoding: identity\r\nTransfer-Encoding: chunked\r\n\r\n", 0, 0, 0, 0, 0, ErrBadFraming},
		{"go: 204 with invalid Content-Length", "GET", "HTTP/1.1 204 No Content\r\nContent-Length: abc\r\n\r\n", 0, 0, 0, 0, 0, ErrBadFraming},
		{"go: 304 with unsupported TE gzip", "GET", "HTTP/1.1 304 Not Modified\r\nTransfer-Encoding: gzip\r\n\r\n", 0, 0, 0, 0, 0, ErrBadFraming},
		{"go: TE vertical tab before chunked", "GET", "HTTP/1.1 200 OK\r\nTransfer-Encoding: \x0bchunked\r\n\r\n", 0, 0, 0, 0, 0, ErrBadHeader},
		{"go: CL signed +3 (issue 39017)", "GET", "HTTP/1.1 200 OK\r\nContent-Length: +3\r\n\r\nabc", 0, 0, 0, 0, 0, ErrBadFraming},
		{"go: CL negative -3", "GET", "HTTP/1.1 200 OK\r\nContent-Length: -3\r\n\r\nabc", 0, 0, 0, 0, 0, ErrBadFraming},
		{"go: CL int64 overflow", "GET", "HTTP/1.1 200 OK\r\nContent-Length: 9223372036854775808\r\n\r\n", 0, 0, 0, 0, 0, ErrBadFraming},
		{"go: CL space inside digits", "GET", "HTTP/1.1 200 OK\r\nContent-Length: 1 2\r\n\r\nabc", 0, 0, 0, 0, 0, ErrBadFraming},
		{"go: CL conflicting comma list", "GET", "HTTP/1.1 200 OK\r\nContent-Length: 5, 6\r\n\r\nhello", 0, 0, 0, 0, 0, ErrBadFraming},
		{"go: CL trailing comma", "GET", "HTTP/1.1 200 OK\r\nContent-Length: 5, \r\n\r\nhello", 0, 0, 0, 0, 0, ErrBadFraming},
		{"go: space before colon (RFC 9112 5.1)", "GET", "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nFoo : bar\r\n\r\n", 0, 0, 0, 0, 0, ErrBadHeader},
		// Go net/http internal/chunked_test.go.
		{"go: chunk bare LF in size", "GET", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1\na\r\n0\r\n\r\n", 0, 0, 0, 0, 0, ErrBadChunk},
		{"go: chunk extra CR in size", "GET", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1\r\r\na\r\n0\r\n\r\n", 0, 0, 0, 0, 0, ErrBadChunk},
		{"go: chunk bare LF after data", "GET", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1\r\na\n0\r\n\r\n", 0, 0, 0, 0, 0, ErrBadChunk},
		{"go: chunk bare LF in extension", "GET", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1;\na\r\n0\r\n\r\n", 0, 0, 0, 0, 0, ErrBadChunk},
		{"go: chunk 17-digit hex overflow", "GET", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n00000000000000001\r\na\r\n0\r\n\r\n", 0, 0, 0, 0, 0, ErrBadChunk},
		{"go: chunk trailing garbage after data", "GET", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n7\r\n1234567xx", 0, 0, 0, 0, 0, ErrBadChunk},
		// Zephyr test_peer.c malformed cases.
		{"zephyr: swapped status line", "GET", "HTTP/1.1 OK 200\r\nContent-Length: 0\r\n\r\n", 0, 0, 0, 0, 0, ErrBadStatusLine},
		{"zephyr: non-hex chunk zz", "GET", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n", 0, 0, 0, 0, 0, ErrBadChunk},
		{"zephyr: conflicting TE and CL", "GET", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 2\r\n\r\n2\r\nok\r\n0\r\n\r\n", 0, 0, 0, 0, 0, ErrBadFraming},
		{"zephyr: TE gzip, chunked", "GET", "HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip, chunked\r\n\r\n2\r\nok\r\n0\r\n\r\n", 0, 0, 0, 0, 0, ErrBadFraming},
		{"zephyr: TE gzip then chunked lines", "GET", "HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok\r\n0\r\n\r\n", 0, 0, 0, 0, 0, ErrBadFraming},
		{"zephyr: TE gzip alone", "GET", "HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\n\r\nok", 0, 0, 0, 0, 0, ErrBadFraming},
		{"zephyr: TE chunked twice", "GET", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok\r\n0\r\n\r\n", 0, 0, 0, 0, 0, ErrBadFraming},
		{"zephyr: HEAD with TE gzip, chunked", "HEAD", "HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip, chunked\r\n\r\n", 0, 0, 0, 0, 0, ErrBadFraming},
		{"zephyr: HTTP/1.0 with TE chunked", "GET", "HTTP/1.0 200 OK\r\nConnection: keep-alive\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok\r\n0\r\n\r\n", 0, 0, 0, 0, 0, ErrBadFraming},
		{"zephyr: HTTP/1.0 with TE bogus", "GET", "HTTP/1.0 200 OK\r\nTransfer-Encoding: bogus\r\n\r\nBody\n", 0, 0, 0, 0, 0, ErrBadFraming},
		{"zephyr: truncated body", "GET", "HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nshort", 0, 0, 0, 0, 0, io.ErrUnexpectedEOF},
		{"zephyr: truncated headers", "GET", "HTTP/1.1 200 OK\r\nContent-Le", 0, 0, 0, 0, 0, io.ErrUnexpectedEOF},
		{"zephyr: oversized header", "GET", "HTTP/1.1 200 OK\r\nX-Large: " + strings.Repeat("x", 160) + "\r\n\r\n", 128, 16, 128, 128, 5, ErrBufferTooSmall},
		// Node.js llhttp test/response/*.md and test/request/*.md malformed cases.
		{"llhttp: incomplete HTTP protocol HTP/1.1", "GET", "HTP/1.1 200 OK\r\n\r\n", 0, 0, 0, 0, 0, ErrBadStatusLine},
		{"llhttp: invalid protocol HTTPER/1.1", "GET", "HTTPER/1.1 200 OK\r\n\r\n", 0, 0, 0, 0, 0, ErrBadStatusLine},
		{"llhttp: non-HTTP protocol RTSP/1.1", "GET", "RTSP/1.1 200 OK\r\n\r\n", 0, 0, 0, 0, 0, ErrBadStatusLine},
		{"llhttp: non-HTTP protocol ICE/1.1", "GET", "ICE/1.1 200 OK\r\n\r\n", 0, 0, 0, 0, 0, ErrBadStatusLine},
		{"llhttp: HTTP/0.9 status line rejected", "GET", "HTTP/0.9 200 OK\r\n\r\n", 0, 0, 0, 0, 0, ErrBadStatusLine},
		{"llhttp: extra digit major version HTTP/01.1", "GET", "HTTP/01.1 200 OK\r\n\r\n", 0, 0, 0, 0, 0, ErrBadStatusLine},
		{"llhttp: extra digit major version HTTP/11.1", "GET", "HTTP/11.1 200 OK\r\n\r\n", 0, 0, 0, 0, 0, ErrBadStatusLine},
		{"llhttp: extra digit minor version HTTP/1.01", "GET", "HTTP/1.01 200 OK\r\n\r\n", 0, 0, 0, 0, 0, ErrBadStatusLine},
		{"llhttp: invalid HTTP version HTTP/5.6", "GET", "HTTP/5.6 200 OK\r\n\r\n", 0, 0, 0, 0, 0, ErrBadStatusLine},
		{"llhttp: tab after HTTP version", "GET", "HTTP/1.1\t200 OK\r\n\r\n", 0, 0, 0, 0, 0, ErrBadStatusLine},
		{"llhttp: CR before response and tab after version", "GET", "\rHTTP/1.1\t200 OK\r\n\r\n", 0, 0, 0, 0, 0, ErrBadStatusLine},
		{"llhttp: one-digit status code", "GET", "HTTP/1.1 2 OK\r\n\r\n", 0, 0, 0, 0, 0, ErrBadStatusLine},
		{"llhttp: extra space between version and status", "GET", "HTTP/1.1  200 OK\r\n\r\n", 0, 0, 0, 0, 0, ErrBadStatusLine},
		{"llhttp: bare CR after response line", "GET", "HTTP/1.1 200 OK\rContent-Length: 0\r\n\r\n", 0, 0, 0, 0, 0, ErrBadStatusLine},
		{"llhttp: double bare CR after response line", "GET", "HTTP/1.1 200 OK\r\rContent-Length: 4\r\n\r\nEvil", 0, 0, 0, 0, 0, ErrBadStatusLine},
		{"llhttp: headers separated by CR", "GET", "HTTP/1.1 200 OK\r\nFoo: 1\rBar: 2\r\n\r\n", 0, 0, 0, 0, 0, ErrBadHeader},
		{"llhttp: empty header separated by CR", "GET", "HTTP/1.1 200 OK\r\nx:\rTransfer-Encoding: chunked\r\n\r\n1\r\nA\r\n0\r\n\r\n", 0, 0, 0, 0, 0, ErrBadHeader},
		{"llhttp: bare CR before body instead of CRLF", "GET", "HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\rabc", 0, 0, 0, 0, 0, ErrBadHeader},
		{"llhttp: space in header name (IIS)", "GET", "HTTP/1.1 200 OK\r\nen-US Content-Type: text/xml\r\nContent-Length: 0\r\n\r\n", 0, 0, 0, 0, 0, ErrBadHeader},
		{"llhttp: invalid header token @", "GET", "HTTP/1.1 200 OK\r\nFo@: Failure\r\n\r\n", 0, 0, 0, 0, 0, ErrBadHeader},
		{"llhttp: invalid header token CTL 0x01", "GET", "HTTP/1.1 200 OK\r\nFoo\x01test: Bar\r\n\r\n", 0, 0, 0, 0, 0, ErrBadHeader},
		{"llhttp: corrupted header name CR and high bytes", "GET", "HTTP/1.1 200 OK\r\nX-Some-Header\r\x1b5\xd5eep-Alive\r\n\r\n", 0, 0, 0, 0, 0, ErrBadHeader},
		{"llhttp: illegal header field name line folding", "GET", "HTTP/1.1 200 OK\r\nname\r\n : value\r\n\r\n", 0, 0, 0, 0, 0, ErrBadHeader},
		{"llhttp: Content-Length with CR instead of dash", "GET", "HTTP/1.1 200 OK\r\nContent\rLength: 003\r\n\r\nabc", 0, 0, 0, 0, 0, ErrBadHeader},
		{"llhttp: Content-Length space before colon", "GET", "HTTP/1.1 200 OK\r\nContent-Length : 4\r\n\r\nabcd", 0, 0, 0, 0, 0, ErrBadHeader},
		{"llhttp: Content-Length 10^21 overflow", "GET", "HTTP/1.1 200 OK\r\nContent-Length: 1000000000000000000000\r\n\r\n", 0, 0, 0, 0, 0, ErrBadFraming},
		{"llhttp: empty TE with Content-Length", "GET", "HTTP/1.1 200 OK\r\nTransfer-Encoding:\r\nContent-Length: 5\r\n\r\nhello", 0, 0, 0, 0, 0, ErrBadFraming},
		{"llhttp: TE chunked, deflate", "GET", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked, deflate\r\n\r\nWorld", 0, 0, 0, 0, 0, ErrBadFraming},
		{"llhttp: TE chunked tab comma deflate", "GET", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\t, deflate\r\n\r\nWorld", 0, 0, 0, 0, 0, ErrBadFraming},
		{"llhttp: TE chunkedchunked", "GET", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunkedchunked\r\n\r\n2\r\nOK\r\n0\r\n\r\n", 0, 0, 0, 0, 0, ErrBadFraming},
		{"llhttp: TE pigeons", "GET", "HTTP/1.1 200 OK\r\nTransfer-Encoding: pigeons\r\n\r\n", 0, 0, 0, 0, 0, ErrBadFraming},
		{"llhttp: simultaneous CL and TE identity", "GET", "HTTP/1.1 200 OK\r\nContent-Length: 1\r\nTransfer-Encoding: identity\r\n\r\n", 0, 0, 0, 0, 0, ErrBadFraming},
		{"llhttp: obs-fold after Transfer-Encoding chunked", "GET", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n  abc\r\n\r\n5\r\nWorld\r\n0\r\n\r\n", 0, 0, 0, 0, 0, ErrBadFraming},
		{"llhttp: trailing spaces on chunk size", "GET", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n25  \r\nThis is the data in the first chunk\r\n\r\n0\r\n\r\n", 0, 0, 0, 0, 0, ErrBadChunk},
		{"llhttp: no semicolon before chunk extensions", "GET", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2 erfrferferf\r\naa\r\n0 rrrr\r\n\r\n", 0, 0, 0, 0, 0, ErrBadChunk},
		{"llhttp: no extension after semicolon", "GET", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2;\r\naa\r\n0\r\n\r\n", 0, 0, 0, 0, 0, ErrBadChunk},
		{"llhttp: unbalanced chunk extension quoting", "GET", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5;ilovew3=\"abc\";somuchlove=\"def; ghi\r\nhello\r\n0\r\n\r\n", 0, 0, 0, 0, 0, ErrBadChunk},
		{"llhttp: missing last-chunk", "GET", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nfoo\r\n\r\n", 0, 0, 0, 0, 0, ErrBadChunk},
		{"llhttp: bare LF in chunk parameters", "GET", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3 \n  \r\nfoo\r\n\r\n", 0, 0, 0, 0, 0, ErrBadChunk},
		{"llhttp: double CR before chunk extension", "GET", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\r;ABCD\r\n34\r\nE\r\n0\r\n\r\n", 0, 0, 0, 0, 0, ErrBadChunk},
		{"llhttp: chunk data not terminated by CRLF", "GET", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nABCDE0\r\n\r\n", 0, 0, 0, 0, 0, ErrBadChunk},
		// Additional strict-parser, curl, h11, and PortSwigger smuggling vectors.
		{"llhttp: bare CR in status text", "GET", "HTTP/1.1 200 O\rK\r\nContent-Length: 0\r\n\r\n", 0, 0, 0, 0, 0, ErrBadStatusLine},
		{"llhttp: bare CR in header value", "GET", "HTTP/1.1 200 OK\r\nX-A: a\rb\r\nContent-Length: 0\r\n\r\n", 0, 0, 0, 0, 0, ErrBadHeader},
		{"llhttp: bare CR in header name", "GET", "HTTP/1.1 200 OK\r\nX\r-A: b\r\nContent-Length: 0\r\n\r\n", 0, 0, 0, 0, 0, ErrBadHeader},
		{"llhttp: NUL in status text", "GET", "HTTP/1.1 200 O\x00K\r\nContent-Length: 0\r\n\r\n", 0, 0, 0, 0, 0, ErrBadStatusLine},
		{"llhttp: NUL in header name", "GET", "HTTP/1.1 200 OK\r\nX\x00A: 1\r\nContent-Length: 0\r\n\r\n", 0, 0, 0, 0, 0, ErrBadHeader},
		{"llhttp: NUL in header value", "GET", "HTTP/1.1 200 OK\r\nX-A: a\x00b\r\nContent-Length: 0\r\n\r\n", 0, 0, 0, 0, 0, ErrBadHeader},
		{"llhttp: DEL in header value", "GET", "HTTP/1.1 200 OK\r\nX-A: a\x7fb\r\nContent-Length: 0\r\n\r\n", 0, 0, 0, 0, 0, ErrBadHeader},
		{"llhttp: CTL 0x01 in status line", "GET", "HTTP/1.1 200 O\x01K\r\nContent-Length: 0\r\n\r\n", 0, 0, 0, 0, 0, ErrBadStatusLine},
		{"llhttp: leading CRLF before status", "GET", "\r\nHTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n", 0, 0, 0, 0, 0, ErrBadStatusLine},
		{"llhttp: leading LF before status", "GET", "\nHTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n", 0, 0, 0, 0, 0, ErrBadStatusLine},
		{"curl: HTTP/0.9 raw HTML reply", "GET", "<html>hello</html>\r\n", 0, 0, 0, 0, 0, ErrBadStatusLine},
		{"h11: header without colon", "GET", "HTTP/1.1 200 OK\r\nNoColon\r\n\r\n", 0, 0, 0, 0, 0, ErrBadHeader},
		{"h11: empty header name", "GET", "HTTP/1.1 200 OK\r\n: val\r\n\r\n", 0, 0, 0, 0, 0, ErrBadHeader},
		{"h11: non-token paren in header name", "GET", "HTTP/1.1 200 OK\r\nX(A): 1\r\n\r\n", 0, 0, 0, 0, 0, ErrBadHeader},
		{"h11: non-token slash in header name", "GET", "HTTP/1.1 200 OK\r\nX/A: 1\r\n\r\n", 0, 0, 0, 0, 0, ErrBadHeader},
		{"h11: duplicate Host in response", "GET", "HTTP/1.1 200 OK\r\nHost: a\r\nHost: b\r\n\r\n", 0, 0, 0, 0, 0, ErrBadHeader},
		{"h11: two spaces before colon", "GET", "HTTP/1.1 200 OK\r\nfoo  : line\r\n\r\n", 0, 0, 0, 0, 0, ErrBadHeader},
		{"h11: tab before colon", "GET", "HTTP/1.1 200 OK\r\nfoo\t: line\r\n\r\n", 0, 0, 0, 0, 0, ErrBadHeader},
		{"h11: 8-bit byte in header name", "GET", "HTTP/1.1 200 OK\r\nfoo\xffbar: baz\r\n\r\n", 0, 0, 0, 0, 0, ErrBadHeader},
		{"h11: 100-digit chunk size rejected", "GET", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n" + strings.Repeat("9", 100) + "\r\nxxx", 0, 0, 0, 0, 0, ErrBadChunk},
		{"h11: NUL in chunk size", "GET", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n10\x00\r\nxxx", 0, 0, 0, 0, 0, ErrBadChunk},
		{"h11: trailing spaces and tab after chunk size without semicolon", "GET", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5   \t \r\n01234\r\n0\r\n\r\n", 0, 0, 0, 0, 0, ErrBadChunk},
		{"h11: bad chunk terminator __", "GET", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nxxx__1a\r\n", 0, 0, 0, 0, 0, ErrBadChunk},
		{"h11: bad chunk terminator CR_", "GET", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nxxx\r_1a\r\n", 0, 0, 0, 0, 0, ErrBadChunk},
		{"h11: bad chunk terminator _LF", "GET", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nxxx_\n1a\r\n", 0, 0, 0, 0, 0, ErrBadChunk},
		{"h11: NUL garbage after status reason", "GET", "HTTP/1.0 200 OK\x00xxxx\r\n\r\n", 0, 0, 0, 0, 0, ErrBadStatusLine},
		{"h11: Content-Length trailing letter 1x", "GET", "HTTP/1.1 200 OK\r\nContent-Length: 1x\r\n\r\n", 0, 0, 0, 0, 0, ErrBadFraming},
		{"h11: Content-Length three-item mismatch comma list", "GET", "HTTP/1.1 200 OK\r\nContent-Length: 1 , 1,2\r\n\r\n", 0, 0, 0, 0, 0, ErrBadFraming},
		{"h11: Content-Length three headers with mismatch", "GET", "HTTP/1.1 200 OK\r\nContent-Length: 1\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\n", 0, 0, 0, 0, 0, ErrBadFraming},
		{"h11: Content-Length 21 digits overflow", "GET", "HTTP/1.1 200 OK\r\nContent-Length: " + strings.Repeat("1", 21) + "\r\n\r\n", 0, 0, 0, 0, 0, ErrBadFraming},
		{"h11: empty CRLF response", "GET", "\r\n", 0, 0, 0, 0, 0, ErrBadStatusLine},
		{"h11: empty CRLF CRLF response", "GET", "\r\n\r\n", 0, 0, 0, 0, 0, ErrBadStatusLine},
		{"h11: gibberish response", "GET", "gibberish\r\n\r\n", 0, 0, 0, 0, 0, ErrBadStatusLine},
		{"h11: TLS ServerHello instead of HTTP", "GET", "\x16\x03\x03\x00\x31", 0, 0, 0, 0, 0, io.ErrUnexpectedEOF},
		{"h11: incomplete chunked read", "GET", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n8\r\n012345", 0, 0, 0, 0, 0, io.ErrUnexpectedEOF},
		// curl/curl tests/data/test* malformed cases.
		{"curl: test1144 HEAD receives body without headers", "HEAD", "No headers at all, only data\r\n\r\nLet's get\n", 0, 0, 0, 0, 0, ErrBadStatusLine},
		{"curl: test1266 single-byte HTTP/0.9 response", "GET", "o\n", 0, 0, 0, 0, 0, ErrBadStatusLine},
		{"curl: test1267 invalid HTTP/1 response start HTTPr", "GET", "HTTPr\n", 0, 0, 0, 0, 0, ErrBadStatusLine},
		{"curl: test1416 17-digit chunk size overflow", "GET", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n12345678123456789\r\naaaa\r\n0\r\n\r\n", 0, 0, 0, 0, 0, ErrBadChunk},
		{"curl: test1417 chunked without CRs rejected", "GET", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\naaaa\n0\nchunky-trailer: header data\n\n", 0, 0, 0, 0, 0, ErrBadChunk},
		{"curl: test1432 100-digit response status code", "GET", "HTTP/1.1 " + strings.Repeat("0123456789", 10) + " OK\r\nContent-Length: 0\r\n\r\n", 0, 0, 0, 0, 0, ErrBadStatusLine},
		{"curl: test1433 100-digit HTTP minor version", "GET", "HTTP/1." + strings.Repeat("0123456789", 10) + " 200 OK\r\nContent-Length: 0\r\n\r\n", 0, 0, 0, 0, 0, ErrBadStatusLine},
		{"curl: test1482 double chunked in one TE header", "GET", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked, chunked\r\n\r\n4\r\naaaa\r\n0\r\n\r\n", 0, 0, 0, 0, 0, ErrBadFraming},
		{"curl: test1493 identity then chunked in TE header", "GET", "HTTP/1.1 200 OK\r\nTransfer-Encoding: identity, chunked\r\n\r\n4\r\naaaa\r\n0\r\n\r\n", 0, 0, 0, 0, 0, ErrBadFraming},
		{"curl: test1546 TE chunked, gzip wrong order", "GET", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked, gzip\r\n\r\n0\r\n\r\n", 0, 0, 0, 0, 0, ErrBadFraming},
		{"curl: test1665 headers with no final CRLF separator", "GET", "HTTP/1.1 200 OK\r\nContent-Length: 6\r\nConnection: close\r\n", 0, 0, 0, 0, 0, io.ErrUnexpectedEOF},
		{"curl: test1677 CL 0 with TE chunked", "GET", "HTTP/1.1 200 OK\r\ncontent-length: 0\r\ntransfer-encoding: chunked\r\n\r\n0\r\n\r\n", 0, 0, 0, 0, 0, ErrBadFraming},
		{"curl: test1722 TE chunked, another", "GET", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked, another\r\n\r\n0\r\n\r\n", 0, 0, 0, 0, 0, ErrBadFraming},
		{"curl: test1723 TE chunked, chunked, another", "GET", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked, chunked, another\r\n\r\n0\r\n\r\n", 0, 0, 0, 0, 0, ErrBadFraming},
		{"curl: test2105 spurious CR in header value", "GET", "HTTP/1.1 200 OK\r\nServer: test-server/\rfake\r\nContent-Length: 0\r\n\r\n", 0, 0, 0, 0, 0, ErrBadHeader},
		{"curl: test2106 NUL in chunked trailer", "GET", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\n-foo-\r\n0\r\nchunky-trailer: he\x00llo\r\n\r\n", 0, 0, 0, 0, 0, ErrBadChunk},
		{"curl: test2111 bare CR and NUL in header terminator", "GET", "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\rX-Bad: he\x00llo\r\nbody\r\n", 0, 0, 0, 0, 0, ErrBadHeader},
		{"curl: test2119 TE identity prefix token identityx", "GET", "HTTP/1.1 200 OK\r\nContent-Length: 6\r\nTransfer-Encoding: identityx\r\n\r\n-foo-\n", 0, 0, 0, 0, 0, ErrBadFraming},
		{"curl: test262 binary zero in status line", "GET", "HTTP/1.1 200 OK\x00\r\nContent-Length: 6\r\n\r\nhello\n", 0, 0, 0, 0, 0, ErrBadStatusLine},
		{"curl: test768 letters after Content-Length digits", "GET", "HTTP/1.1 200 OK\r\nContent-Length: 6badness\r\nContent-Length: 44\r\n\r\n-foo-\n", 0, 0, 0, 0, 0, ErrBadFraming},
		// h2o/picohttpparser test.c malformed cases.
		{"picohttpparser: invalid open brace in header name", "GET", "HTTP/1.1 200 OK\r\n\x7b: 1\r\n\r\n", 0, 0, 0, 0, 0, ErrBadHeader},
		{"picohttpparser: invalid version HTTP/1.", "GET", "HTTP/1. 200 OK\r\n\r\n", 0, 0, 0, 0, 0, ErrBadStatusLine},
		{"picohttpparser: invalid version HTTP/1.2z", "GET", "HTTP/1.2z 200 OK\r\n\r\n", 0, 0, 0, 0, 0, ErrBadStatusLine},
		{"picohttpparser: garbage right after status 200X", "GET", "HTTP/1.1 200X\r\n\r\n", 0, 0, 0, 0, 0, ErrBadStatusLine},
		{"picohttpparser: garbage right after status 200X OK", "GET", "HTTP/1.1 200X OK\r\n\r\n", 0, 0, 0, 0, 0, ErrBadStatusLine},
		{"picohttpparser: chunk size 1x", "GET", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1x\r\na\r\n0\r\n\r\n", 0, 0, 0, 0, 0, ErrBadChunk},
		{"picohttpparser: chunk size CR X LF", "GET", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n6\rX\nhello \r\n0\r\n\r\n", 0, 0, 0, 0, 0, ErrBadChunk},
		{"picohttpparser: chunk 17-f u64 overflow", "GET", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n6\r\nhello \r\nfffffffffffffffff\r\nabcdefg", 0, 0, 0, 0, 0, ErrBadChunk},
		// hyperium/hyper src/proto/h1/ and tests/client.rs malformed cases.
		{"hyper: invalid protocol HEAT/1.1", "GET", "HEAT/1.1 200 OK\r\n\r\n", 0, 0, 0, 0, 0, ErrBadStatusLine},
		{"hyper: 1-digit status code 1", "GET", "HTTP/1.1 1 OK\r\n\r\n", 0, 0, 0, 0, 0, ErrBadStatusLine},
		{"hyper: space before colon in Access-Control header", "GET", "HTTP/1.1 200 OK\r\nAccess-Control-Allow-Credentials : true\r\n\r\n", 0, 0, 0, 0, 0, ErrBadHeader},
		{"hyper: unknown TE yolo rejected", "GET", "HTTP/1.1 200 OK\r\ntransfer-encoding: yolo\r\n\r\nhallo", 0, 0, 0, 0, 0, ErrBadFraming},
		{"hyper: chunk empty extension after multiple semicolons", "GET", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1;;;  ;\r\na\r\n0\r\n\r\n", 0, 0, 0, 0, 0, ErrBadChunk},
		{"hyper: chunk extension with bare LF newline", "GET", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1;reject\nnewlines\r\na\r\n0\r\n\r\n", 0, 0, 0, 0, 0, ErrBadChunk},
		{"hyper: chunk u64 overflow f0000000000000003", "GET", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nf0000000000000003\r\n", 0, 0, 0, 0, 0, ErrBadChunk},
		{"hyper: chunk missing zero digit before CRLF CRLF", "GET", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1\r\nZ\r\n\r\n\r\n", 0, 0, 0, 0, 0, ErrBadChunk},
		{"hyper: chunk trailer missing LF after CR", "GET", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\nbad\r\r\n", 0, 0, 0, 0, 0, ErrBadChunk},
		{"hyper: chunk trailer bare LF smuggled request", "GET", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\nGET /smuggled HTTP/1.1\r\nHost: a\r\n\r\n", 0, 0, 0, 0, 0, ErrBadChunk},
		{"hyper: chunk trailer bare LF in name", "GET", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\nX\n: value\r\n\r\n", 0, 0, 0, 0, 0, ErrBadChunk},
		{"hyper: chunk trailer bare LF in value", "GET", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\nX: val\nue\r\n\r\n", 0, 0, 0, 0, 0, ErrBadChunk},
		{"hyper: chunk trailer double bare LF smuggle", "GET", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\nX: value\n\nGET /smuggled HTTP/1.1\r\nHost: a\r\n\r\n", 0, 0, 0, 0, 0, ErrBadChunk},
		{"hyper: chunk trailer CRLF then bare LF end", "GET", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\nX: value\r\n\n", 0, 0, 0, 0, 0, ErrBadChunk},
		{"hyper: chunk trailer second field bare LF", "GET", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\nX: value\r\nY: value\n\r\n", 0, 0, 0, 0, 0, ErrBadChunk},
		// python/cpython Lib/test/test_httplib.py malformed cases.
		{"cpython: decimal status code 400.100", "GET", "HTTP/1.1 400.100 Not Ok\r\n\r\nText", 0, 0, 0, 0, 0, ErrBadStatusLine},
		{"cpython: Content-Length Python underscore 5_0", "GET", "HTTP/1.1 200 OK\r\nContent-Length: 5_0\r\n\r\nHello\r\n", 0, 0, 0, 0, 0, ErrBadFraming},
		{"cpython: chunk size negative -5", "GET", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n-5\r\nHELLO\r\n0\r\n\r\n", 0, 0, 0, 0, 0, ErrBadChunk},
		{"cpython: chunk size hex prefix 0x5", "GET", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0x5\r\nHELLO\r\n0\r\n\r\n", 0, 0, 0, 0, 0, ErrBadChunk},
		{"cpython: chunk size Python underscore 1_f", "GET", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1_f\r\nHELLO\r\n0\r\n\r\n", 0, 0, 0, 0, 0, ErrBadChunk},
		{"cpython: chunk size leading space", "GET", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n 5\r\nHELLO\r\n0\r\n\r\n", 0, 0, 0, 0, 0, ErrBadChunk},
		{"cpython: 100 Continue followed by EOF", "GET", "HTTP/1.1 100 Continue\r\n\r\n", 0, 0, 0, 0, 0, io.ErrUnexpectedEOF},
		{"cpython: Content-Length 2^64 overflow", "GET", "HTTP/1.1 200 OK\r\nContent-Length: 18446744073709551616\r\n\r\nText", 0, 0, 0, 0, 0, ErrBadFraming},
		// narfindustries/http-garden TROPHIES.md framing and smuggling anomalies.
		{"http-garden: chunk size underscore 0_2e", "GET", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0_2e\r\n\r\n0\r\n\r\n", 0, 0, 0, 0, 0, ErrBadChunk},
		{"http-garden: chunk size -0x0", "GET", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n-0x0\r\n\r\n", 0, 0, 0, 0, 0, ErrBadChunk},
		{"http-garden: empty chunk-size line", "GET", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n\r\n\r\n", 0, 0, 0, 0, 0, ErrBadChunk},
		{"http-garden: chunk size trailing non-hex bytes", "GET", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1these-bytes-never-get-validated\r\nZ\r\n0\r\n\r\n", 0, 0, 0, 0, 0, ErrBadChunk},
		{"http-garden: double CR after chunk extension", "GET", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4;a=b\r\rXXXX\r\n0\r\n\r\n", 0, 0, 0, 0, 0, ErrBadChunk},
		{"http-garden: bare CR inside chunk size", "GET", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1\r0\n", 0, 0, 0, 0, 0, ErrBadChunk},
		{"http-garden: invalid chunk followed by smuggled response", "GET", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nINVALID!!!\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK", 0, 0, 0, 0, 0, ErrBadChunk},
		{"http-garden: zero chunk bare LF then CRLF (RFC 9112 errata 7633)", "GET", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\n\r\n", 0, 0, 0, 0, 0, ErrBadChunk},
		{"http-garden: extra CRLF before terminator chunk", "GET", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1\r\nX\r\n\r\n0\r\n\r\n", 0, 0, 0, 0, 0, ErrBadChunk},
		{"http-garden: many leading spaces before zero chunk", "GET", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n           0\r\n\r\n", 0, 0, 0, 0, 0, ErrBadChunk},
		{"http-garden: TE padded with 0xa0 non-ASCII NBSP", "GET", "HTTP/1.1 200 OK\r\nTransfer-Encoding: \xa0chunked\xa0\r\n\r\n0\r\n\r\n", 0, 0, 0, 0, 0, ErrBadFraming},
		{"http-garden: TE padded with 0xff", "GET", "HTTP/1.1 200 OK\r\nTransfer-Encoding: \xffchunked\xff\r\n\r\n1\r\nZ\r\n0\r\n\r\n", 0, 0, 0, 0, 0, ErrBadFraming},
		{"http-garden: TE leading empty comma element", "GET", "HTTP/1.1 200 OK\r\nTransfer-Encoding: ,chunked\r\n\r\n0\r\n\r\n", 0, 0, 0, 0, 0, ErrBadFraming},
		{"http-garden: Content-Length +1_0", "GET", "HTTP/1.1 200 OK\r\nContent-Length: +1_0\r\n\r\n0123456789", 0, 0, 0, 0, 0, ErrBadFraming},
		{"http-garden: Content-Length hex 0x10", "GET", "HTTP/1.1 200 OK\r\nContent-Length: 0x10\r\n\r\nZ", 0, 0, 0, 0, 0, ErrBadFraming},
		{"http-garden: Content-Length 1Z", "GET", "HTTP/1.1 200 OK\r\nContent-Length: 1Z\r\n\r\nZ", 0, 0, 0, 0, 0, ErrBadFraming},
		{"http-garden: non-ASCII 0xef in header name", "GET", "HTTP/1.1 200 OK\r\n\xefoo: bar\r\n\r\n", 0, 0, 0, 0, 0, ErrBadHeader},
		{"http-garden: 0x85 NEL in Content-Length header name", "GET", "HTTP/1.1 200 OK\r\nContent-Length\x85: 10\r\n\r\n0123456789", 0, 0, 0, 0, 0, ErrBadHeader},
		{"http-garden: bare colon header line", "GET", "HTTP/1.1 200 OK\r\n:\r\nI: am chopped off\r\n\r\n", 0, 0, 0, 0, 0, ErrBadHeader},
		{"http-garden: folded header name across CRLF", "GET", "HTTP/1.1 200 OK\r\nTransfer-\r\nEncoding: chunked\r\n\r\n0\r\n\r\n", 0, 0, 0, 0, 0, ErrBadHeader},
		{"http-garden: LF inside header name", "GET", "HTTP/1.1 200 OK\r\nTe\nst: test\r\n\r\n", 0, 0, 0, 0, 0, ErrBadHeader},
		{"http-garden: false header terminator CR Z", "GET", "HTTP/1.1 200 OK\r\nX-A: a\r\n\rZHTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n", 0, 0, 0, 0, 0, ErrBadHeader},
		{"http-garden: multi-digit minor version HTTP/1.32", "GET", "HTTP/1.32 200 OK\r\nContent-Length: 0\r\n\r\n", 0, 0, 0, 0, 0, ErrBadStatusLine},
		{"http-garden: double CR inside HTTP version", "GET", "HTTP/\r\r1.1 200 OK\r\nContent-Length: 0\r\n\r\n", 0, 0, 0, 0, 0, ErrBadStatusLine},
		{"http-garden: uint32 overflow HTTP version", "GET", "HTTP/4294967295.255 200 OK\r\nContent-Length: 0\r\n\r\n", 0, 0, 0, 0, 0, ErrBadStatusLine},
		{"http-garden: bare LF separator in status line", "GET", "HTTP/1.1\n200 OK\r\nContent-Length: 0\r\n\r\n", 0, 0, 0, 0, 0, ErrBadStatusLine},
		// nodejs/node and nodejs/undici malformed cases.
		{"node: non-HTTP garbage response", "GET", "bad http = should trigger parse error\r\n\r\n", 0, 0, 0, 0, 0, ErrBadStatusLine},
		{"undici: truncated protocol HTT/1.1", "GET", "HTT/1.1 200 OK\r\n\r\n", 0, 0, 0, 0, 0, ErrBadStatusLine},
		{"undici: garbage with LF+CR", "GET", "asd\n\r213123\r\n\r\n", 0, 0, 0, 0, 0, ErrBadStatusLine},
		{"node: bare CR ending header before CL", "GET", "HTTP/1.1 200 OK\r\nFoo: Bar\rContent-Length: 1\r\n\r\n", 0, 0, 0, 0, 0, ErrBadHeader},
		{"node: BS control char 0x08 in header value", "GET", "HTTP/1.1 200 OK\r\nHello: foo\x08foo\r\nContent-Length: 0\r\n\r\n", 0, 0, 0, 0, 0, ErrBadHeader},
		{"undici: 103 Early Hints with Content-Length", "GET", "HTTP/1.1 103 Early Hints\r\nContent-Length: 1\r\n\r\na\r\n", 0, 0, 0, 0, 0, ErrBadFraming},
		{"undici: truncated chunked missing 0 chunk", "GET", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n3\r\nhel\r\n", 0, 0, 0, 0, 0, io.ErrUnexpectedEOF},
		{"undici: truncated chunked missing data CRLF", "GET", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n4\r\nbody", 0, 0, 0, 0, 0, io.ErrUnexpectedEOF},
		{"smuggle: 100 with Content-Length 0", "GET", "HTTP/1.1 100 Continue\r\nContent-Length: 0\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n", 0, 0, 0, 0, 0, ErrBadFraming},
		{"smuggle: 100 with Transfer-Encoding", "GET", "HTTP/1.1 100 Continue\r\nTransfer-Encoding: chunked\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n", 0, 0, 0, 0, 0, ErrBadFraming},
		{"smuggle: 101 with Content-Length", "GET", "HTTP/1.1 101 Switching Protocols\r\nContent-Length: 0\r\n\r\n", 0, 0, 0, 0, 0, ErrBadFraming},
		{"smuggle: 101 with Transfer-Encoding", "GET", "HTTP/1.1 101 Switching Protocols\r\nTransfer-Encoding: chunked\r\n\r\n", 0, 0, 0, 0, 0, ErrBadFraming},
		{"smuggle: HTTP/1.0 100", "GET", "HTTP/1.0 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n", 0, 0, 0, 0, 0, ErrBadStatusLine},
		{"smuggle: HTTP/1.0 101", "GET", "HTTP/1.0 101 Switching Protocols\r\n\r\n", 0, 0, 0, 0, 0, ErrBadStatusLine},
		{"smuggle: 100 flood exceeds Max1xx", "GET", strings.Repeat("HTTP/1.1 100 Continue\r\n\r\n", 4) + "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n", 512, 16, 128, 128, 3, ErrTooMany1xx},
		{"smuggle: chunk trailing space without semicolon", "GET", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4 \r\nbody\r\n0\r\n\r\n", 0, 0, 0, 0, 0, ErrBadChunk},
		{"smuggle: chunk unclosed quoted extension", "GET", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4;a=\"unclosed\r\nbody\r\n0\r\n\r\n", 0, 0, 0, 0, 0, ErrBadChunk},
		{"smuggle: chunk NUL in extension", "GET", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1;a=\x00\r\na\r\n0\r\n\r\n", 0, 0, 0, 0, 0, ErrBadChunk},
		{"smuggle: chunk signed size +4", "GET", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n+4\r\nbody\r\n0\r\n\r\n", 0, 0, 0, 0, 0, ErrBadChunk},
		{"smuggle: chunk obs-fold in trailer", "GET", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\nX-A: 1\r\n folded\r\n\r\n", 0, 0, 0, 0, 0, ErrBadChunk},
		{"smuggle: chunk NUL in trailer", "GET", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\nX-A: a\x00b\r\n\r\n", 0, 0, 0, 0, 0, ErrBadChunk},
		{"smuggle: chunk bare LF ending trailers", "GET", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\n", 0, 0, 0, 0, 0, ErrBadChunk},
		{"smuggle: chunk missing final CRLF", "GET", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n", 0, 0, 0, 0, 0, io.ErrUnexpectedEOF},
		{"smuggle: chunk uint64 max size truncated", "GET", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nffffffffffffffff\r\nshort", 0, 0, 0, 0, 0, io.ErrUnexpectedEOF},
		{"limit: chunk line exceeds MaxBodyLine", "GET", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1;ext=" + strings.Repeat("a", 40) + "\r\nx\r\n0\r\n\r\n", 512, 16, 32, 64, 5, httpraw.ErrChunkLineTooLong},
		{"limit: trailer line exceeds MaxBodyLine", "GET", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\nX-T: " + strings.Repeat("a", 40) + "\r\n\r\n", 512, 16, 32, 128, 5, httpraw.ErrChunkLineTooLong},
		{"limit: total trailers exceed MaxTrailers", "GET", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\nA: 1\r\nB: 2\r\nC: 3\r\nD: 4\r\n\r\n", 512, 16, 64, 16, 5, httpraw.ErrTrailerTooLarge},
		{"limit: too many response fields", "GET", "HTTP/1.1 200 OK\r\nA: 1\r\nB: 2\r\nC: 3\r\nD: 4\r\n\r\n", 512, 3, 64, 64, 5, ErrTooManyFields},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			bufSize := tc.bufSize
			if bufSize == 0 {
				bufSize = 512
			}
			maxFields := tc.maxFields
			if maxFields == 0 {
				maxFields = 32
			}
			maxLine := tc.maxLine
			if maxLine == 0 {
				maxLine = 128
			}
			for _, seg := range []int{0, 1, 7} {
				var c Client
				if err := c.Configure(ClientConfig{
					HeaderBuf:   make([]byte, bufSize),
					MaxFields:   maxFields,
					MaxBodyLine: maxLine,
					MaxTrailers: tc.maxTrail,
					Max1xx:      tc.max1xx,
				}); err != nil {
					t.Fatal(err)
				}
				conn := &scriptConn{in: []byte(tc.wire), seg: seg}
				resp, err := c.Do(conn, &Request{Method: tc.method, Host: "example.com", Target: "/"})
				if err == nil {
					_, err = io.ReadAll(resp.Body)
				}
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("seg=%d err = %v, want %v", seg, err, tc.wantErr)
				}
				if resp != nil && resp.Body.Reusable() {
					t.Fatalf("seg=%d Reusable() = true after error %v", seg, err)
				}
			}
		})
	}
}

// TestCorpusChunkedPrefixTruncations checks every strict prefix of a chunked
// response with trailers fails with io.ErrUnexpectedEOF (Go TestIncompleteChunk).
func TestCorpusChunkedPrefixTruncations(t *testing.T) {
	const full = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n" +
		"4\r\nabcd\r\n" +
		"5\r\nabc\r\n\r\n" +
		"0\r\n" +
		"X-Trailer: ok\r\n" +
		"\r\n"
	for i := range len(full) {
		var c Client
		if err := c.Configure(ClientConfig{
			HeaderBuf:   make([]byte, 512),
			MaxFields:   16,
			MaxBodyLine: 128,
		}); err != nil {
			t.Fatal(err)
		}
		resp, err := c.Do(&scriptConn{in: []byte(full[:i])}, &Request{Method: "GET", Host: "example.com", Target: "/"})
		if err == nil {
			_, err = io.ReadAll(resp.Body)
		}
		if !errors.Is(err, io.ErrUnexpectedEOF) {
			t.Fatalf("prefix %d (%q): err = %v, want io.ErrUnexpectedEOF", i, full[:i], err)
		}
		if resp != nil && resp.Body.Reusable() {
			t.Fatalf("prefix %d: Reusable() = true on truncated response", i)
		}
	}
}

// TestCorpusChunkedOverheadVsByteAtATime checks Go's chunked overhead DoS test
// alongside legitimate 1-byte-per-chunk streaming.
func TestCorpusChunkedOverheadVsByteAtATime(t *testing.T) {
	t.Run("byte at a time streaming succeeds", func(t *testing.T) {
		const n = 2048
		var wire bytes.Buffer
		wire.WriteString("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n")
		for range n {
			wire.WriteString("1\r\nX\r\n")
		}
		wire.WriteString("0\r\n\r\n")
		var c Client
		if err := c.Configure(ClientConfig{
			HeaderBuf:   make([]byte, 256),
			MaxFields:   16,
			MaxBodyLine: 128,
		}); err != nil {
			t.Fatal(err)
		}
		resp, err := c.Do(&scriptConn{in: wire.Bytes()}, &Request{Method: "GET", Host: "example.com", Target: "/"})
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(resp.Body)
		if err != nil || len(body) != n {
			t.Fatalf("len=%d err=%v, want %d nil", len(body), err, n)
		}
		if !resp.Body.Reusable() {
			t.Fatal("expected reusable")
		}
	})

	t.Run("excessive chunk extension overhead rejected", func(t *testing.T) {
		var wire bytes.Buffer
		wire.WriteString("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n")
		chunk := "1;" + strings.Repeat("a", 100) + "\r\nX\r\n"
		for range 300 {
			wire.WriteString(chunk)
		}
		wire.WriteString("0\r\n\r\n")
		var c Client
		if err := c.Configure(ClientConfig{
			HeaderBuf:   make([]byte, 256),
			MaxFields:   16,
			MaxBodyLine: 256,
		}); err != nil {
			t.Fatal(err)
		}
		resp, err := c.Do(&scriptConn{in: wire.Bytes()}, &Request{Method: "GET", Host: "example.com", Target: "/"})
		if err != nil {
			t.Fatal(err)
		}
		_, err = io.ReadAll(resp.Body)
		if !errors.Is(err, httpraw.ErrChunkOverhead) {
			t.Fatalf("err = %v, want ErrChunkOverhead", err)
		}
		if resp.Body.Reusable() {
			t.Fatal("expected non-reusable after ErrChunkOverhead")
		}
	})
}

// TestCorpusHeaderValueBytes checks every non-CR/LF byte 0x00..0xFF in response
// headers and chunked trailers (Node.js llhttp header-value-relaxed.c).
func TestCorpusHeaderValueBytes(t *testing.T) {
	check := func(t *testing.T, name, prefix, suffix string, wantErr error) {
		t.Helper()
		for b := range 256 {
			if b == '\r' || b == '\n' {
				continue
			}
			invalid := (b < 0x20 && b != '\t') || b == 0x7f
			wire := prefix + "a" + string(byte(b)) + "b" + suffix
			var c Client
			if err := c.Configure(ClientConfig{
				HeaderBuf:   make([]byte, 256),
				MaxFields:   16,
				MaxBodyLine: 128,
			}); err != nil {
				t.Fatal(err)
			}
			resp, err := c.Do(&scriptConn{in: []byte(wire)}, &Request{Method: "GET", Host: "example.com", Target: "/"})
			if err == nil {
				_, err = io.ReadAll(resp.Body)
			}
			if invalid {
				if !errors.Is(err, wantErr) {
					t.Fatalf("%s byte 0x%02x: err = %v, want %v", name, b, err, wantErr)
				}
				if resp != nil && resp.Body.Reusable() {
					t.Fatalf("%s byte 0x%02x: Reusable() = true after error", name, b)
				}
			} else {
				if err != nil {
					t.Fatalf("%s byte 0x%02x: unexpected err = %v", name, b, err)
				}
				if !resp.Body.Reusable() {
					t.Fatalf("%s byte 0x%02x: expected Reusable() = true", name, b)
				}
			}
		}
	}

	check(t, "header", "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nX: ", "\r\n\r\n", ErrBadHeader)
	check(t, "trailer", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\nX: ", "\r\n\r\n", ErrBadChunk)
}
