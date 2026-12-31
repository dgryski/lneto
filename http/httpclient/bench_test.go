package httpclient

import (
	"bytes"
	"io"
	"strings"
	"testing"
)

type benchConn struct {
	in  []byte
	pos int
}

func (b *benchConn) Read(p []byte) (int, error) {
	if b.pos >= len(b.in) {
		return 0, io.EOF
	}
	n := copy(p, b.in[b.pos:])
	b.pos += n
	return n, nil
}

func (b *benchConn) Write(p []byte) (int, error) { return len(p), nil }

func (b *benchConn) reset() { b.pos = 0 }

func BenchmarkClientGETContentLength(b *testing.B) {
	wire := []byte("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nConnection: keep-alive\r\nContent-Length: 64\r\n\r\n" + strings.Repeat("a", 64))
	var c Client
	if err := c.Configure(ClientConfig{
		HeaderBuf:   make([]byte, 512),
		MaxFields:   16,
		MaxBodyLine: 128,
	}); err != nil {
		b.Fatal(err)
	}
	conn := benchConn{in: wire}
	req := Request{Method: "GET", Host: "example.com", Target: "/hello"}
	var dst [128]byte
	b.ReportAllocs()
	b.SetBytes(int64(len(wire)))
	for b.Loop() {
		conn.reset()
		resp, err := c.Do(&conn, &req)
		if err != nil {
			b.Fatal(err)
		}
		for {
			_, rerr := resp.Body.Read(dst[:])
			if rerr == io.EOF {
				break
			}
			if rerr != nil {
				b.Fatal(rerr)
			}
		}
	}
}

func BenchmarkClientGETChunked(b *testing.B) {
	wire := []byte("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n" +
		"40\r\n" + strings.Repeat("a", 64) + "\r\n" +
		"40\r\n" + strings.Repeat("b", 64) + "\r\n" +
		"0\r\nX-Trailer: checksum=1234567890abcdef\r\n\r\n")
	var c Client
	if err := c.Configure(ClientConfig{
		HeaderBuf:   make([]byte, 512),
		MaxFields:   16,
		MaxBodyLine: 128,
	}); err != nil {
		b.Fatal(err)
	}
	conn := benchConn{in: wire}
	req := Request{Method: "GET", Host: "example.com", Target: "/chunked"}
	var dst [128]byte
	b.ReportAllocs()
	b.SetBytes(int64(len(wire)))
	for b.Loop() {
		conn.reset()
		resp, err := c.Do(&conn, &req)
		if err != nil {
			b.Fatal(err)
		}
		for {
			_, rerr := resp.Body.Read(dst[:])
			if rerr == io.EOF {
				break
			}
			if rerr != nil {
				b.Fatal(rerr)
			}
		}
	}
}

func BenchmarkClientPOSTFixed(b *testing.B) {
	payload := []byte(strings.Repeat("p", 128))
	wire := []byte("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
	var c Client
	if err := c.Configure(ClientConfig{
		HeaderBuf:   make([]byte, 512),
		MaxFields:   16,
		MaxBodyLine: 128,
	}); err != nil {
		b.Fatal(err)
	}
	conn := benchConn{in: wire}
	var bodyReader bytes.Reader
	req := Request{
		Method:        "POST",
		Host:          "example.com",
		Target:        "/upload",
		Body:          &bodyReader,
		ContentLength: int64(len(payload)),
	}
	var dst [16]byte
	b.ReportAllocs()
	b.SetBytes(int64(len(payload)))
	for b.Loop() {
		conn.reset()
		bodyReader.Reset(payload)
		if err := c.StageHeader("Content-Type", "application/octet-stream"); err != nil {
			b.Fatal(err)
		}
		resp, err := c.Do(&conn, &req)
		if err != nil {
			b.Fatal(err)
		}
		for {
			_, rerr := resp.Body.Read(dst[:])
			if rerr == io.EOF {
				break
			}
			if rerr != nil {
				b.Fatal(rerr)
			}
		}
	}
}

func BenchmarkClientPOSTChunked(b *testing.B) {
	payload := []byte(strings.Repeat("p", 512))
	wire := []byte("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
	var c Client
	if err := c.Configure(ClientConfig{
		HeaderBuf:   make([]byte, 512),
		MaxFields:   16,
		MaxBodyLine: 128,
	}); err != nil {
		b.Fatal(err)
	}
	conn := benchConn{in: wire}
	var bodyReader bytes.Reader
	req := Request{
		Method:        "POST",
		Host:          "example.com",
		Target:        "/upload",
		Body:          &bodyReader,
		ContentLength: -1,
	}
	var dst [16]byte
	b.ReportAllocs()
	b.SetBytes(int64(len(payload)))
	for b.Loop() {
		conn.reset()
		bodyReader.Reset(payload)
		resp, err := c.Do(&conn, &req)
		if err != nil {
			b.Fatal(err)
		}
		for {
			_, rerr := resp.Body.Read(dst[:])
			if rerr == io.EOF {
				break
			}
			if rerr != nil {
				b.Fatal(rerr)
			}
		}
	}
}
