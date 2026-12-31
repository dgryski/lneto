package httpclient

import (
	"github.com/soypat/lneto/http/httpraw"
	"github.com/soypat/lneto/internal"
)

const defaultMaxRedirectBodyDrain = 4096

// RedirectConfig configures redirect handling. Zero MaxRedirects disables redirects.
type RedirectConfig struct {
	MaxRedirects   int                            // max redirects to follow (0 disables)
	MaxBodyDrain   int                            // max 3xx bytes to drain for reuse (0 defaults to 4096)
	AllowDowngrade bool                           // allow https to http redirects
	CheckRedirect  func(next URL, hops int) error // optional policy check (e.g. host allow-list)
}

// RedirectResult describes the next hop computed by [NextRedirect].
// Fields in URL and Request borrow dst, which must not alias base.
type RedirectResult struct {
	Follow         bool
	URL            URL
	Request        Request
	SameOrigin     bool
	DropBodyHeader bool
	StripAuth      bool
}

// NextRedirect computes the next redirect hop per RFC 9110 15.4 without allocating.
// Non-redirect statuses and missing or empty Location return Follow=false.
func NextRedirect(dst []byte, base URL, req *Request, statusCode int, hdr *httpraw.HeaderV1, cfg RedirectConfig) (RedirectResult, error) {
	if req == nil || hdr == nil {
		return RedirectResult{}, ErrBadRequest
	}
	switch statusCode {
	case 301, 302, 303, 307, 308:
	default:
		return RedirectResult{}, nil
	}
	var loc []byte
	var locCount int
	for i := range hdr.Len() {
		k, v := hdr.Pair(i)
		if internal.BytesEqualFoldASCII(k, []byte("Location")) {
			loc = v
			locCount++
		}
	}
	if locCount == 0 || (locCount == 1 && len(loc) == 0) {
		return RedirectResult{}, nil
	}
	if locCount > 1 {
		return RedirectResult{}, ErrBadRedirect // Ambiguous multiple Location fields.
	}

	nextURL, err := ResolveURL(dst, base, bytesToString(loc))
	if err != nil {
		if err == ErrBufferTooSmall {
			return RedirectResult{}, ErrBufferTooSmall
		}
		return RedirectResult{}, ErrBadRedirect
	}
	if base.Scheme == "https" && nextURL.Scheme == "http" && !cfg.AllowDowngrade {
		return RedirectResult{}, ErrHTTPSDowngrade
	}

	target := nextURL.Path
	if nextURL.Query != "" {
		// ResolveURL lays out Host, Path, '?', and Query contiguously in dst.
		pathStart := len(nextURL.Host)
		targetEnd := pathStart + len(nextURL.Path) + 1 + len(nextURL.Query)
		target = bytesToString(dst[pathStart:targetEnd])
	}

	nextReq := *req
	nextReq.Host = nextURL.Host
	nextReq.Target = target
	var dropBody bool
	switch statusCode {
	case 301, 302:
		if req.Method == "POST" {
			nextReq.Method = "GET"
			dropBody = true
		}
	case 303:
		if req.Method != "GET" && req.Method != "HEAD" {
			nextReq.Method = "GET"
			dropBody = true
		}
	case 307, 308:
		// Preserve method and body (RFC 9110 15.4.8, 15.4.9).
	}
	if dropBody {
		nextReq.Body = nil
		nextReq.ContentLength = 0
	}

	sameOrigin := base.SameOrigin(nextURL)
	return RedirectResult{
		Follow:         true,
		URL:            nextURL,
		Request:        nextReq,
		SameOrigin:     sameOrigin,
		DropBodyHeader: dropBody,
		StripAuth:      !sameOrigin,
	}, nil
}

// IsSensitiveRedirectHeader reports whether key carries credentials stripped on
// cross-origin redirects.
func IsSensitiveRedirectHeader(key string) bool {
	return internal.EqualFoldASCII(key, "Authorization") ||
		internal.EqualFoldASCII(key, "Proxy-Authorization") ||
		internal.EqualFoldASCII(key, "Cookie")
}

// IsBodyHeader reports whether key describes request content dropped when a
// redirect rewrites a request to GET.
func IsBodyHeader(key string) bool {
	return internal.EqualFoldASCII(key, "Content-Type") ||
		internal.EqualFoldASCII(key, "Content-Encoding") ||
		internal.EqualFoldASCII(key, "Content-Language") ||
		internal.EqualFoldASCII(key, "Content-Location")
}
