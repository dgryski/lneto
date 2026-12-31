package httpclient

import (
	"strings"
	"unsafe"

	"github.com/soypat/lneto/internal"
)

// URL holds a parsed HTTP or HTTPS URL as slices of its backing input or buffer.
type URL struct {
	Scheme   string // "http" or "https"
	Host     string // host[:port] without userinfo, valid for Request.Host
	Hostname string // host without port, IPv6 brackets removed
	Port     string // explicit port or ""
	Path     string // origin-form path starting with "/"
	Query    string // query string without leading "?"
}

// EffectivePort returns the explicit port or the scheme default ("80" or "443").
func (u URL) EffectivePort() string {
	if u.Port != "" {
		return u.Port
	}
	if u.Scheme == "https" {
		return "443"
	}
	return "80"
}

// SameOrigin reports whether u and other share scheme, hostname, and effective port (RFC 6454).
func (u URL) SameOrigin(other URL) bool {
	return u.Scheme == other.Scheme &&
		internal.EqualFoldASCII(u.Hostname, other.Hostname) &&
		u.EffectivePort() == other.EffectivePort()
}

// AppendTarget appends the origin-form request target (path[?query]) to dst.
func (u URL) AppendTarget(dst []byte) []byte {
	if u.Path == "" {
		dst = append(dst, '/')
	} else {
		dst = append(dst, u.Path...)
	}
	if u.Query != "" {
		dst = append(dst, '?')
		dst = append(dst, u.Query...)
	}
	return dst
}

// AppendDialAddr appends host:port (bracketing IPv6 literals) to dst.
func (u URL) AppendDialAddr(dst []byte) []byte {
	if strings.IndexByte(u.Hostname, ':') >= 0 {
		dst = append(dst, '[')
		dst = append(dst, u.Hostname...)
		dst = append(dst, ']')
	} else {
		dst = append(dst, u.Hostname...)
	}
	dst = append(dst, ':')
	return append(dst, u.EffectivePort()...)
}

// AppendString appends the serialized URL without fragment to dst.
func (u URL) AppendString(dst []byte) []byte {
	dst = append(dst, u.Scheme...)
	dst = append(dst, "://"...)
	dst = append(dst, u.Host...)
	return u.AppendTarget(dst)
}

// ParseURL parses an absolute http or https URL without allocating (RFC 3986, RFC 9110 4.2).
// Userinfo, non-HTTP schemes, control/non-ASCII bytes, and backslashes in authority are rejected.
func ParseURL(raw string) (URL, error) {
	if len(raw) == 0 || hasInvalidURLByte(raw) {
		return URL{}, ErrBadURL
	}
	// Strip fragment after checking the full string for control, non-ASCII, and %XX escapes.
	if hash := strings.IndexByte(raw, '#'); hash >= 0 {
		if !validPercentEncoding(raw[hash+1:]) {
			return URL{}, ErrBadURL
		}
		raw = raw[:hash]
	}
	sep := strings.Index(raw, "://")
	if sep <= 0 {
		return URL{}, ErrBadURL
	}
	schemeRaw := raw[:sep]
	var scheme string
	if internal.EqualFoldASCII(schemeRaw, "http") {
		scheme = "http"
	} else if internal.EqualFoldASCII(schemeRaw, "https") {
		scheme = "https"
	} else {
		return URL{}, ErrBadURL
	}
	rest := raw[sep+3:]
	authEnd := strings.IndexAny(rest, "/?")
	var auth, tail string
	if authEnd < 0 {
		auth = rest
	} else {
		auth, tail = rest[:authEnd], rest[authEnd:]
	}
	if len(auth) == 0 || strings.IndexAny(auth, "@\\") >= 0 || !validHost(auth) {
		return URL{}, ErrBadURL
	}
	hostname, port := splitHostPort(auth)
	pathPart, queryPart, hasQuery := strings.Cut(tail, "?")
	if !validPercentEncoding(pathPart) || (hasQuery && !validPercentEncoding(queryPart)) {
		return URL{}, ErrBadURL
	}
	if pathPart == "" {
		pathPart = "/"
	}
	return URL{
		Scheme:   scheme,
		Host:     auth,
		Hostname: hostname,
		Port:     port,
		Path:     pathPart,
		Query:    queryPart,
	}, nil
}

// ResolveURL resolves ref against base into dst without allocating (RFC 3986 5.2).
// Returned fields borrow dst, which must not alias base or ref and may change on error.
func ResolveURL(dst []byte, base URL, ref string) (URL, error) {
	if (base.Scheme != "http" && base.Scheme != "https") || !validHost(base.Host) {
		return URL{}, ErrBadURL
	}
	if aliasesBuffer(dst, base.Host) || aliasesBuffer(dst, base.Path) ||
		aliasesBuffer(dst, base.Query) || aliasesBuffer(dst, ref) {
		return URL{}, ErrBadURL
	}
	if hasInvalidURLByte(ref) {
		return URL{}, ErrBadURL
	}
	if hash := strings.IndexByte(ref, '#'); hash >= 0 {
		if !validPercentEncoding(ref[hash+1:]) {
			return URL{}, ErrBadURL
		}
		ref = ref[:hash]
	}
	if len(ref) == 0 {
		return copyResolvedURL(dst, base.Scheme, base.Host, base.Path, base.Query, false)
	}
	if strings.HasPrefix(ref, "//") {
		rest := ref[2:]
		authEnd := strings.IndexAny(rest, "/?")
		var auth, tail string
		if authEnd < 0 {
			auth = rest
		} else {
			auth, tail = rest[:authEnd], rest[authEnd:]
		}
		if len(auth) == 0 || strings.IndexAny(auth, "@\\") >= 0 || !validHost(auth) {
			return URL{}, ErrBadURL
		}
		pathPart, queryPart, hasQuery := strings.Cut(tail, "?")
		if !validPercentEncoding(pathPart) || (hasQuery && !validPercentEncoding(queryPart)) {
			return URL{}, ErrBadURL
		}
		return copyResolvedURL(dst, base.Scheme, auth, pathPart, queryPart, true)
	}
	if scheme, ok := parseSchemePrefix(ref); ok {
		if !strings.HasPrefix(ref[len(scheme):], "://") {
			return URL{}, ErrBadURL // Reject opaque/non-hierarchical references.
		}
		u, err := ParseURL(ref)
		if err != nil {
			return URL{}, err
		}
		return copyResolvedURL(dst, u.Scheme, u.Host, u.Path, u.Query, true)
	}
	if ref[0] == '?' {
		queryPart := ref[1:]
		if !validPercentEncoding(queryPart) {
			return URL{}, ErrBadURL
		}
		return copyResolvedURL(dst, base.Scheme, base.Host, base.Path, queryPart, false)
	}
	pathPart, queryPart, hasQuery := strings.Cut(ref, "?")
	if !validPercentEncoding(pathPart) || (hasQuery && !validPercentEncoding(queryPart)) {
		return URL{}, ErrBadURL
	}
	if pathPart[0] == '/' {
		return copyResolvedURL(dst, base.Scheme, base.Host, pathPart, queryPart, true)
	}
	// First segment of a relative path cannot contain ':' (RFC 3986 4.2 path-noscheme).
	firstSeg, _, _ := strings.Cut(pathPart, "/")
	if strings.IndexByte(firstSeg, ':') >= 0 {
		return URL{}, ErrBadURL
	}
	// Merge base directory with relative path (RFC 3986 5.2.3).
	baseDir := "/"
	if slash := strings.LastIndexByte(base.Path, '/'); slash >= 0 {
		baseDir = base.Path[:slash+1]
	}
	return copyMergedURL(dst, base.Scheme, base.Host, baseDir, pathPart, queryPart, true)
}

func copyResolvedURL(dst []byte, scheme, host, pathPart, queryPart string, normalize bool) (URL, error) {
	return copyMergedURL(dst, scheme, host, "", pathPart, queryPart, normalize)
}

func copyMergedURL(dst []byte, scheme, host, baseDir, pathPart, queryPart string, normalize bool) (URL, error) {
	off := 0
	if len(host) > len(dst) {
		return URL{}, ErrBufferTooSmall
	}
	off += copy(dst[off:], host)
	hostStr := bytesToString(dst[:off])

	pathStart := off
	var pathLen int
	var ok bool
	if normalize {
		pathLen, ok = removeDotSegments(dst[off:], baseDir, pathPart)
	} else {
		if pathPart == "" {
			pathPart = "/"
		}
		if len(pathPart) <= len(dst)-off {
			pathLen = copy(dst[off:], pathPart)
			ok = true
		}
	}
	if !ok {
		return URL{}, ErrBufferTooSmall
	}
	off += pathLen
	pathStr := bytesToString(dst[pathStart:off])

	var queryStr string
	if len(queryPart) > 0 {
		if 1+len(queryPart) > len(dst)-off {
			return URL{}, ErrBufferTooSmall
		}
		dst[off] = '?'
		off++
		qStart := off
		off += copy(dst[off:], queryPart)
		queryStr = bytesToString(dst[qStart:off])
	}
	hostname, port := splitHostPort(hostStr)
	return URL{
		Scheme:   scheme,
		Host:     hostStr,
		Hostname: hostname,
		Port:     port,
		Path:     pathStr,
		Query:    queryStr,
	}, nil
}

// removeDotSegments writes normalized baseDir+rel into dst per RFC 3986 5.2.4.
func removeDotSegments(dst []byte, baseDir, rel string) (int, bool) {
	if len(dst) == 0 {
		return 0, false
	}
	dst[0] = '/'
	out := 1
	total := len(baseDir) + len(rel)
	pos := 0
	charAt := func(i int) byte {
		if i < len(baseDir) {
			return baseDir[i]
		}
		return rel[i-len(baseDir)]
	}
	if total > 0 && charAt(0) == '/' {
		pos = 1
	}
	for pos < total {
		segStart := pos
		for pos < total && charAt(pos) != '/' {
			pos++
		}
		segLen := pos - segStart
		hasSlash := pos < total
		if hasSlash {
			pos++
		}
		if segLen == 1 && charAt(segStart) == '.' {
			continue
		}
		if segLen == 2 && charAt(segStart) == '.' && charAt(segStart+1) == '.' {
			if out > 1 {
				// Strip trailing '/' then back up to the preceding '/'.
				out--
				for out > 1 && dst[out-1] != '/' {
					out--
				}
			}
			continue
		}
		need := segLen
		if hasSlash {
			need++
		}
		if out+need > len(dst) {
			return 0, false
		}
		for i := segStart; i < segStart+segLen; i++ {
			dst[out] = charAt(i)
			out++
		}
		if hasSlash {
			dst[out] = '/'
			out++
		}
	}
	return out, true
}

func splitHostPort(host string) (hostname, port string) {
	if len(host) > 0 && host[0] == '[' {
		end := strings.IndexByte(host, ']')
		hostname = host[1:end]
		if end+1 < len(host) && host[end+1] == ':' {
			port = host[end+2:]
		}
		return hostname, port
	}
	if before, after, ok := strings.Cut(host, ":"); ok {
		return before, after
	}
	return host, ""
}

func parseSchemePrefix(s string) (string, bool) {
	if len(s) == 0 || !isASCIIAlpha(s[0]) {
		return "", false
	}
	for i := 1; i < len(s); i++ {
		c := s[i]
		if c == ':' {
			return s[:i], true
		}
		if !isASCIIAlpha(c) && (c < '0' || c > '9') && c != '+' && c != '-' && c != '.' {
			return "", false
		}
	}
	return "", false
}

func isASCIIAlpha(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

func hasInvalidURLByte(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] <= 0x20 || s[i] >= 0x7f {
			return true
		}
	}
	return false
}

func validPercentEncoding(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] == '%' {
			if i+2 >= len(s) || !isHex(s[i+1]) || !isHex(s[i+2]) {
				return false
			}
			i += 2
		}
	}
	return true
}

func bytesToString(b []byte) string {
	if len(b) == 0 {
		return ""
	}
	return unsafe.String(&b[0], len(b))
}

func aliasesBuffer(dst []byte, s string) bool {
	if len(dst) == 0 || len(s) == 0 {
		return false
	}
	d0 := uintptr(unsafe.Pointer(&dst[0]))
	d1 := d0 + uintptr(len(dst))
	s0 := uintptr(unsafe.Pointer(unsafe.StringData(s)))
	s1 := s0 + uintptr(len(s))
	return s0 < d1 && d0 < s1
}
