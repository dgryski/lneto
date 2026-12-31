package httpclient_test

import (
	"crypto/tls"
	"fmt"
	"io"
	"log"
	"net"
	"strings"

	"github.com/soypat/lneto/http/httpclient"
	"github.com/soypat/lneto/http/httphi"
)

// ExampleClient sends a GET request and a POST request over a single connection
// to an [httphi.Router] over [net.Pipe].
func ExampleClient() {
	var mux httphi.MuxSlice
	mux.Handle("GET /hello", func(ex *httphi.Exchange) {
		ex.RespondString(200, "text/plain", "hello world")
	})

	var router httphi.Router
	if err := router.Configure(&mux, httphi.DefaultRouterConfig(2, 1024, mux.MaxPathValues())); err != nil {
		log.Fatal(err)
	}
	defer router.Shutdown()

	serverSide, clientSide := net.Pipe()
	defer clientSide.Close()
	if err := router.Handle(serverSide); err != nil {
		log.Fatal(err)
	}

	var hbuf [512]byte
	var client httpclient.Client
	if err := client.Configure(httpclient.ClientConfig{
		HeaderBuf:   hbuf[:],
		MaxFields:   16,
		MaxBodyLine: 128,
	}); err != nil {
		log.Fatal(err)
	}

	if err := client.StageHeader("Accept", "text/plain"); err != nil {
		log.Fatal(err)
	}
	resp, err := client.Do(clientSide, &httpclient.Request{
		Method: "GET",
		Host:   "localhost",
		Target: "/hello",
		Close:  true,
	})
	if err != nil {
		log.Fatal(err)
	}
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(resp.StatusCode, string(body), resp.Body.Reusable())
	// Output:
	// 200 hello world false
}

// ExampleClient_tls shows a verified HTTPS GET over [tls.Dial].
func ExampleClient_tls() {
	conn, err := tls.Dial("tcp", "example.com:443", nil)
	if err != nil {
		log.Fatal(err)
	}
	defer conn.Close()

	var hbuf [2048]byte
	var client httpclient.Client
	if err := client.Configure(httpclient.ClientConfig{
		HeaderBuf:   hbuf[:],
		MaxFields:   32,
		MaxBodyLine: 512,
	}); err != nil {
		log.Fatal(err)
	}
	resp, err := client.Do(conn, &httpclient.Request{
		Method:        "POST",
		Host:          "example.com",
		Target:        "/echo",
		Body:          strings.NewReader("hello"),
		ContentLength: 5,
		Close:         true,
	})
	if err != nil {
		log.Fatal(err)
	}
	// Drain with a caller buffer, io.Copy would allocate one.
	var buf [256]byte
	for {
		if _, err := resp.Body.Read(buf[:]); err != nil {
			break
		}
	}
}

// ExampleSession follows a 302 redirect and sends a stored cookie using
// [Session] and [CookieJar] over [net.Pipe].
func ExampleSession() {
	var mux httphi.MuxSlice
	mux.Handle("GET /start", func(ex *httphi.Exchange) {
		ex.StageHeader("Location", "/final")
		ex.StageHeader("Set-Cookie", "sid=42; Path=/")
		ex.RespondString(302, "text/plain", "moved")
	})
	mux.Handle("GET /final", func(ex *httphi.Exchange) {
		ex.RespondString(200, "text/plain", string(ex.RequestHeader("Cookie")))
	})

	var router httphi.Router
	if err := router.Configure(&mux, httphi.DefaultRouterConfig(2, 1024, mux.MaxPathValues())); err != nil {
		log.Fatal(err)
	}
	defer router.Shutdown()

	var jar httpclient.CookieJar
	var jarBuf [256]byte
	if err := jar.Configure(httpclient.CookieJarConfig{
		Buf:        jarBuf[:],
		MaxCookies: 4,
	}); err != nil {
		log.Fatal(err)
	}

	var hbuf [512]byte
	var ubuf [256]byte
	var session httpclient.Session
	if err := session.Configure(httpclient.SessionConfig{
		Client: httpclient.ClientConfig{
			HeaderBuf:   hbuf[:],
			MaxFields:   16,
			MaxBodyLine: 128,
		},
		Redirect: httpclient.RedirectConfig{MaxRedirects: 5},
		URLBuf:   ubuf[:],
		Jar:      &jar,
		Dial: func(scheme, addr string) (io.ReadWriteCloser, error) {
			serverSide, clientSide := net.Pipe()
			if err := router.Handle(serverSide); err != nil {
				serverSide.Close()
				clientSide.Close()
				return nil, err
			}
			return clientSide, nil
		},
	}); err != nil {
		log.Fatal(err)
	}
	defer session.Close()

	resp, err := session.Do(&httpclient.SessionRequest{
		Method: "GET",
		URL:    "http://localhost/start",
	})
	if err != nil {
		log.Fatal(err)
	}
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(resp.StatusCode, session.LastURL().Path, string(body))
	// Output:
	// 200 /final sid=42
}
