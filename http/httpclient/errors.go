package httpclient

import (
	"errors"

	"github.com/soypat/lneto/http/httpraw"
)

var (
	// ErrBufferTooSmall signals the configured header buffer cannot hold the request or response header.
	ErrBufferTooSmall = httpraw.ErrBufferExhausted
	// ErrTooManyFields signals the response carried more header fields than MaxFields.
	ErrTooManyFields = httpraw.ErrHeaderTooMany
	// ErrBadChunk signals malformed HTTP/1.1 chunked framing.
	ErrBadChunk = httpraw.ErrBadChunk
	// ErrBadStatusLine signals a malformed or unsupported HTTP status line.
	ErrBadStatusLine = errors.New("httpclient: invalid status line")
	// ErrBadHeader signals a malformed response header field line.
	ErrBadHeader = errors.New("httpclient: invalid header field")
	// ErrBadFraming signals invalid or conflicting Content-Length / Transfer-Encoding fields.
	ErrBadFraming = errors.New("httpclient: invalid message framing")
	// ErrBadRequest signals an invalid request method, target, host, header, or body configuration.
	ErrBadRequest = errors.New("httpclient: invalid request")
	// ErrBadURL signals a malformed or unsupported HTTP/HTTPS URL.
	ErrBadURL = errors.New("httpclient: invalid URL")
	// ErrBadRedirect signals an invalid or ambiguous redirect Location header.
	ErrBadRedirect = errors.New("httpclient: invalid redirect")
	// ErrHTTPSDowngrade signals a redirect from https to http when downgrades are disallowed.
	ErrHTTPSDowngrade = errors.New("httpclient: redirect from https to http refused")
	// ErrTooManyRedirects signals the redirect limit MaxRedirects was exceeded.
	ErrTooManyRedirects = errors.New("httpclient: too many redirects")
	// ErrCannotReplayBody signals a redirect requires replaying a request body without GetBody.
	ErrCannotReplayBody = errors.New("httpclient: cannot replay request body on redirect")
	// ErrRequestNoProgress signals a stalled request write or upload source. Close the connection.
	ErrRequestNoProgress = errors.New("httpclient: no progress sending request")
	// ErrTooMany1xx signals the server sent more interim 1xx responses than Max1xx.
	ErrTooMany1xx = errors.New("httpclient: too many 1xx responses")
	// ErrBodyTooLong signals a request body reader produced more bytes than ContentLength.
	ErrBodyTooLong = errors.New("httpclient: request body exceeds Content-Length")
	// ErrBodyTooShort signals a request body reader ended before ContentLength bytes.
	ErrBodyTooShort = errors.New("httpclient: request body shorter than Content-Length")
)
