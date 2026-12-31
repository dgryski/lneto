# httpclient

Heapless HTTP/1.1 client over any `io.ReadWriter`, built on [`httpraw`](../httpraw).

## Why

`net/http` allocates per request and adds 230 to 275 KB of flash on microcontrollers.
`httpclient` runs with caller-owned buffers and zero heap allocations per request after `Configure`:

- Works over any `io.ReadWriter` (`net.Dial`, `tls.Dial`, an `lneto` TCP stack, or `net.Pipe`).
- No `time.Sleep`, no `time.Now`, no goroutines, and no external dependencies.
- Validates every request before writing any byte and enforces strict RFC 9112 6.3 response framing.
- Exposes `WriteRequest` and `ReadResponseHeader` alongside `Do` so single-goroutine stacks can drive transport I/O between send and receive.

## Deadlines and TLS

`Client` takes no clock. Always set deadlines on the underlying `net.Conn` so a slow or trickling peer cannot hold the client open indefinitely.

Dialing and TLS stay outside this package. When using `crypto/tls`, keep certificate verification enabled by default (`tls.Dial("tcp", "host:443", nil)`).

## Connections and buffers

- Read `resp.Body` to `io.EOF` before the next request. Reuse the connection only if `resp.Body.Reusable()` then reports true, and close it otherwise.
- On `io.ErrNoProgress` from `Do` or `ReadResponseHeader`, resume with `ReadResponseHeader(conn, req.Method, req.Close)` when data arrives. On `io.ErrNoProgress` from `resp.Body.Read`, retry that read. Calling `Do` again sends another request.
- Close the connection on other errors. In particular, `ErrRequestNoProgress` from `WriteRequest` or `Do` means the request write or upload source stalled. The client cannot resume the send.
- The client reuses `resp`, `resp.Header`, `resp.Body` and borrowed header slices. Finish using them before starting another request write, response header read or configuration. A request that fails validation leaves the previous response valid.
- Between a successful `WriteRequest` and the next response, a read on the old body returns `lneto.ErrBadState`. Once the next response arrives, a saved body pointer reads from that response.
- `HeaderBuf` holds the request header, then the response header and any body bytes that arrived with it. It is also the copy buffer for request bodies, so a chunked upload sends chunks of up to `len(HeaderBuf)-13` bytes in one write each.
- A request body with a `ContentLength` is read one byte past that length to catch a longer body, so `Body` must return `io.EOF` there.
- Set `Backoff` to retry transport reads and writes that return `(0, nil)`. The request body source must make progress on each read.
- Set `Request.Upgrade` to request a protocol switch. Unsolicited `101 Switching Protocols` responses and `101` responses without an `Upgrade` field are rejected. On a valid `101`, `resp.Body` delivers any upgraded stream bytes already buffered followed by the connection stream, and `resp.Body.Reusable()` is always false.

## URLs, redirects, and cookies

The package also provides opt-in, caller-buffered building blocks that are dead-code eliminated when callers only use `Client`:

- `ParseURL` and `ResolveURL` parse and resolve `http` and `https` URLs without `net/url` or heap allocations. Userinfo, non-HTTP schemes, control bytes, and invalid percent escapes are rejected. `ResolveURL` writes into a caller `dst` buffer that must not alias `base`.
- `NextRedirect` computes one RFC 9110 15.4 redirect step into a caller `dst` buffer. HTTPS-to-HTTP downgrades are refused unless `RedirectConfig.AllowDowngrade` is set, and `StripAuth` marks cross-origin hops where `Authorization`, `Proxy-Authorization`, and `Cookie` headers must be dropped.
- `ParseSetCookie` and `CookieJar` store cookies in a fixed caller `Buf` with zero per-request allocations after `Configure` and a caller-supplied Unix timestamp. Cookies default to host-only unless `IsPublicSuffix` or `AllowSubdomains` is configured, and `__Secure-`, `__Host-`, and `Secure` rules are enforced per RFC 6265bis.
- `Session` composes `Client`, `URL`, `NextRedirect`, an optional `CookieJar`, and a caller `Dial` function with bounded `URLBuf` memory, same-origin keep-alive reuse, single-header `Cookie` merging, and an optional `CheckRedirect` policy hook.

## Example

```go
conn, err := tls.Dial("tcp", "example.com:443", nil)
if err != nil {
	log.Fatal(err)
}
defer conn.Close()

var hbuf [2048]byte
var c httpclient.Client
if err := c.Configure(httpclient.ClientConfig{
	HeaderBuf:   hbuf[:],
	MaxFields:   32,
	MaxBodyLine: 512,
}); err != nil {
	log.Fatal(err)
}

resp, err := c.Do(conn, &httpclient.Request{
	Method: "GET",
	Host:   "example.com",
	Target: "/",
	Close:  true,
})
if err != nil {
	log.Fatal(err)
}
body, err := io.ReadAll(resp.Body)
```

Runnable examples over `net.Pipe` with [`httphi`](../httphi): [`example_test.go`](./example_test.go).
