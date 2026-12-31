package httpclient

import (
	"bytes"
	"math"
	"strings"

	"github.com/soypat/lneto"
	"github.com/soypat/lneto/http/httpraw"
	"github.com/soypat/lneto/internal"
)

const defaultMaxCookieBytes = 4096

// SameSite represents the RFC 6265bis SameSite cookie attribute.
type SameSite uint8

const (
	SameSiteDefault SameSite = iota
	SameSiteLax
	SameSiteStrict
	SameSiteNone
)

// SetCookie holds a parsed Set-Cookie header line as slices of its source bytes.
type SetCookie struct {
	Name       string
	Value      string
	Domain     string
	Path       string
	Expires    int64 // Unix seconds when HasExpires is true
	MaxAge     int64 // seconds when HasMaxAge is true
	HasExpires bool
	HasMaxAge  bool
	Secure     bool
	HttpOnly   bool
	SameSite   SameSite
}

// ParseSetCookie parses one Set-Cookie header value without allocating (RFC 6265 5.2).
// Rejects control bytes, non-ASCII bytes, and invalid cookie names.
func ParseSetCookie(raw []byte) (SetCookie, bool) {
	if len(raw) == 0 {
		return SetCookie{}, false
	}
	for _, c := range raw {
		if (c < 0x20 && c != '\t') || c >= 0x7f {
			return SetCookie{}, false
		}
	}
	var head, rest []byte
	if before, after, ok := bytes.Cut(raw, []byte{';'}); ok {
		head, rest = before, after
	} else {
		head = raw
	}
	eq := bytes.IndexByte(head, '=')
	if eq <= 0 {
		return SetCookie{}, false
	}
	nameBytes := trimSpaces(head[:eq])
	rawVal := trimRightSpaces(head[eq+1:])
	valBytes := trimSpaces(rawVal)
	// Reject leading space before a quoted value so net/http and lneto agree.
	if len(rawVal) > len(valBytes) && len(valBytes) > 0 && valBytes[0] == '"' {
		return SetCookie{}, false
	}
	name := bytesToString(nameBytes)
	val := bytesToString(valBytes)
	if !httpraw.ValidFieldName(name) || !validCookieValue(val) {
		return SetCookie{}, false
	}
	sc := SetCookie{
		Name:  name,
		Value: val,
	}

	for len(rest) > 0 {
		var attr []byte
		if semi := bytes.IndexByte(rest, ';'); semi >= 0 {
			attr, rest = rest[:semi], rest[semi+1:]
		} else {
			attr, rest = rest, nil
		}
		attr = trimOWS(attr)
		if len(attr) == 0 {
			continue
		}
		var aName, aVal []byte
		if aEq := bytes.IndexByte(attr, '='); aEq >= 0 {
			aName = trimOWS(attr[:aEq])
			aVal = trimOWS(attr[aEq+1:])
		} else {
			aName = attr
		}
		switch len(aName) {
		case 4: // Path
			if internal.BytesEqualFoldASCII(aName, []byte("Path")) && len(aVal) > 0 && aVal[0] == '/' && !hasCookieCtl(aVal) {
				sc.Path = bytesToString(aVal)
			}
		case 6: // Domain, Secure
			if internal.BytesEqualFoldASCII(aName, []byte("Domain")) {
				if len(aVal) > 0 && aVal[0] == '.' {
					aVal = aVal[1:] // Strip single leading dot (RFC 6265 5.2.3).
				}
				if len(aVal) > 0 && !hasCookieCtl(aVal) {
					sc.Domain = bytesToString(aVal)
				}
			} else if internal.BytesEqualFoldASCII(aName, []byte("Secure")) {
				sc.Secure = true
			}
		case 7: // Max-Age, Expires
			if internal.BytesEqualFoldASCII(aName, []byte("Max-Age")) {
				if v, ok := parseCookieMaxAge(aVal); ok {
					sc.MaxAge = v
					sc.HasMaxAge = true
				}
			} else if internal.BytesEqualFoldASCII(aName, []byte("Expires")) {
				if ts, ok := parseCookieDate(aVal); ok {
					sc.Expires = ts
					sc.HasExpires = true
				}
			}
		case 8: // HttpOnly, SameSite
			if internal.BytesEqualFoldASCII(aName, []byte("HttpOnly")) {
				sc.HttpOnly = true
			} else if internal.BytesEqualFoldASCII(aName, []byte("SameSite")) {
				if internal.BytesEqualFoldASCII(aVal, []byte("Strict")) {
					sc.SameSite = SameSiteStrict
				} else if internal.BytesEqualFoldASCII(aVal, []byte("Lax")) {
					sc.SameSite = SameSiteLax
				} else if internal.BytesEqualFoldASCII(aVal, []byte("None")) {
					sc.SameSite = SameSiteNone
				}
			}
		}
	}
	return sc, true
}

func trimRightSpaces(b []byte) []byte {
	for len(b) > 0 && b[len(b)-1] == ' ' {
		b = b[:len(b)-1]
	}
	return b
}

func trimSpaces(b []byte) []byte {
	for len(b) > 0 && b[0] == ' ' {
		b = b[1:]
	}
	return trimRightSpaces(b)
}

func validCookieValue(s string) bool {
	if len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' {
		s = s[1 : len(s)-1]
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < 0x20 || c >= 0x7f || c == '"' || c == ';' || c == '\\' {
			return false
		}
	}
	return true
}

func hasCookieCtl(b []byte) bool {
	for _, c := range b {
		if c < 0x20 || c >= 0x7f {
			return true
		}
	}
	return false
}

func parseCookieMaxAge(b []byte) (int64, bool) {
	if len(b) == 0 {
		return 0, false
	}
	neg := false
	i := 0
	if b[0] == '-' {
		neg = true
		i = 1
		if i == len(b) {
			return 0, false
		}
	}
	var n uint64
	for ; i < len(b); i++ {
		if b[i] < '0' || b[i] > '9' {
			return 0, false
		}
		d := uint64(b[i] - '0')
		if n > (uint64(math.MaxInt64)-d)/10 {
			if neg {
				return math.MinInt64, true
			}
			return math.MaxInt64, true
		}
		n = n*10 + d
	}
	if neg {
		return -int64(n), true
	}
	return int64(n), true
}

// parseCookieDate parses an RFC 6265 5.1.1 / IMF-fixdate timestamp to Unix seconds
// without importing time or fmt.
func parseCookieDate(b []byte) (int64, bool) {
	var hour, minute, second int
	var day, month, year int
	var gotTime, gotDay, gotMonth, gotYear bool

	for i := 0; i < len(b); {
		for i < len(b) && isCookieDateDelim(b[i]) {
			i++
		}
		start := i
		for i < len(b) && !isCookieDateDelim(b[i]) {
			i++
		}
		tok := b[start:i]
		if len(tok) == 0 {
			continue
		}
		if !gotTime {
			if h, m, s, ok := parseHMS(tok); ok {
				hour, minute, second = h, m, s
				gotTime = true
				continue
			}
		}
		if !gotDay {
			if d, ok := parseLeadingDigits(tok, 1, 2); ok {
				day = d
				gotDay = true
				continue
			}
		}
		if !gotMonth {
			if m, ok := parseMonth(tok); ok {
				month = m
				gotMonth = true
				continue
			}
		}
		if !gotYear {
			if y, ok := parseLeadingDigits(tok, 2, 4); ok {
				year = y
				gotYear = true
				continue
			}
		}
	}
	if !gotTime || !gotDay || !gotMonth || !gotYear {
		return 0, false
	}
	if year >= 70 && year <= 99 {
		year += 1900
	} else if year >= 0 && year <= 69 {
		year += 2000
	}
	if year < 1601 || day < 1 || day > daysInMonth(year, month) ||
		hour > 23 || minute > 59 || second > 59 {
		return 0, false
	}
	days := daysFromCivil(year, month, day)
	return days*86400 + int64(hour)*3600 + int64(minute)*60 + int64(second), true
}

func isCookieDateDelim(c byte) bool {
	return c == 0x09 || (c >= 0x20 && c <= 0x2f) || (c >= 0x3b && c <= 0x40) ||
		(c >= 0x5b && c <= 0x60) || (c >= 0x7b && c <= 0x7e)
}

func parseHMS(b []byte) (h, m, s int, ok bool) {
	c1 := bytes.IndexByte(b, ':')
	if c1 < 1 || c1 > 2 {
		return 0, 0, 0, false
	}
	rest := b[c1+1:]
	c2 := bytes.IndexByte(rest, ':')
	if c2 < 1 || c2 > 2 {
		return 0, 0, 0, false
	}
	secPart := rest[c2+1:]
	if len(secPart) < 1 {
		return 0, 0, 0, false
	}
	secDigits := 0
	for secDigits < len(secPart) && secDigits < 2 && secPart[secDigits] >= '0' && secPart[secDigits] <= '9' {
		secDigits++
	}
	if secDigits == 0 || (secDigits < len(secPart) && secPart[secDigits] >= '0' && secPart[secDigits] <= '9') {
		return 0, 0, 0, false
	}
	h, ok1 := parseExactDigits(b[:c1])
	m, ok2 := parseExactDigits(rest[:c2])
	s, ok3 := parseExactDigits(secPart[:secDigits])
	return h, m, s, ok1 && ok2 && ok3
}

func parseLeadingDigits(b []byte, minLen, maxLen int) (int, bool) {
	n := 0
	for n < len(b) && b[n] >= '0' && b[n] <= '9' {
		n++
	}
	if n < minLen || n > maxLen {
		return 0, false
	}
	return parseExactDigits(b[:n])
}

func parseExactDigits(b []byte) (int, bool) {
	if len(b) == 0 {
		return 0, false
	}
	var v int
	for _, c := range b {
		if c < '0' || c > '9' {
			return 0, false
		}
		v = v*10 + int(c-'0')
	}
	return v, true
}

func parseMonth(b []byte) (int, bool) {
	if len(b) < 3 {
		return 0, false
	}
	p := b[:3]
	months := [12][3]byte{
		{'j', 'a', 'n'}, {'f', 'e', 'b'}, {'m', 'a', 'r'}, {'a', 'p', 'r'},
		{'m', 'a', 'y'}, {'j', 'u', 'n'}, {'j', 'u', 'l'}, {'a', 'u', 'g'},
		{'s', 'e', 'p'}, {'o', 'c', 't'}, {'n', 'o', 'v'}, {'d', 'e', 'c'},
	}
	for i := range months {
		if internal.BytesEqualFoldASCII(p, months[i][:]) {
			return i + 1, true
		}
	}
	return 0, false
}

func isLeapYear(y int) bool {
	return (y%4 == 0 && y%100 != 0) || y%400 == 0
}

func daysInMonth(y, m int) int {
	switch m {
	case 4, 6, 9, 11:
		return 30
	case 2:
		if isLeapYear(y) {
			return 29
		}
		return 28
	default:
		return 31
	}
}

// daysFromCivil returns days since 1970-01-01 (Howard Hinnant's civil calendar algorithm).
func daysFromCivil(y, m, d int) int64 {
	if m <= 2 {
		y--
	}
	era := y / 400
	if y < 0 {
		era = (y - 399) / 400
	}
	yoe := y - era*400
	mp := m + 9
	if m > 2 {
		mp = m - 3
	}
	doy := (153*mp+2)/5 + d - 1
	doe := yoe*365 + yoe/4 - yoe/100 + doy
	return int64(era)*146097 + int64(doe) - 719468
}

// CookieJarConfig configures a fixed-memory [CookieJar].
type CookieJarConfig struct {
	Buf             []byte                   // required caller-owned arena for cookie bytes
	MaxCookies      int                      // required (>0) max stored cookies
	MaxCookieBytes  int                      // optional (0 defaults to 4096) max bytes per cookie
	IsPublicSuffix  func(domain string) bool // optional PSL check, nil defaults to host-only
	AllowSubdomains bool                     // opt-in when IsPublicSuffix is nil, still rejects IP and single-label
}

type cookieSlot struct {
	off       int
	nameLen   uint16
	valLen    uint16
	domLen    uint16
	pathLen   uint16
	expires   int64
	created   uint64
	lastUsed  uint64
	hasExpiry bool
	hostOnly  bool
	secure    bool
	httpOnly  bool
	sameSite  SameSite
}

func (s cookieSlot) totalLen() int {
	return int(s.nameLen) + int(s.valLen) + int(s.domLen) + int(s.pathLen)
}

// CookieJar stores HTTP cookies in a fixed caller buffer with zero per-request
// heap allocations after [CookieJar.Configure].
type CookieJar struct {
	buf             []byte
	used            int
	slots           []cookieSlot
	matchIdx        []int
	count           int
	seq             uint64
	maxCookieBytes  int
	isPublicSuffix  func(domain string) bool
	allowSubdomains bool
	configured      bool
}

// Configure sets the backing arena and limits for jar.
func (j *CookieJar) Configure(cfg CookieJarConfig) error {
	if len(cfg.Buf) == 0 || cfg.MaxCookies <= 0 || cfg.MaxCookieBytes < 0 {
		return lneto.ErrInvalidConfig
	}
	maxBytes := cfg.MaxCookieBytes
	if maxBytes == 0 {
		maxBytes = defaultMaxCookieBytes
	}
	j.buf = cfg.Buf[:len(cfg.Buf):len(cfg.Buf)]
	j.used = 0
	j.count = 0
	j.seq = 0
	j.maxCookieBytes = maxBytes
	j.isPublicSuffix = cfg.IsPublicSuffix
	j.allowSubdomains = cfg.AllowSubdomains
	if cap(j.slots) < cfg.MaxCookies {
		j.slots = make([]cookieSlot, cfg.MaxCookies)
	} else {
		j.slots = j.slots[:cfg.MaxCookies]
	}
	if cap(j.matchIdx) < cfg.MaxCookies {
		j.matchIdx = make([]int, cfg.MaxCookies)
	} else {
		j.matchIdx = j.matchIdx[:cfg.MaxCookies]
	}
	j.configured = true
	return nil
}

// Reset removes all stored cookies while keeping configuration.
func (j *CookieJar) Reset() {
	j.used = 0
	j.count = 0
}

// Len returns the number of stored cookies.
func (j *CookieJar) Len() int { return j.count }

func (j *CookieJar) slotName(s cookieSlot) []byte {
	return j.buf[s.off : s.off+int(s.nameLen)]
}

func (j *CookieJar) slotValue(s cookieSlot) []byte {
	off := s.off + int(s.nameLen)
	return j.buf[off : off+int(s.valLen)]
}

func (j *CookieJar) slotDomain(s cookieSlot) []byte {
	off := s.off + int(s.nameLen) + int(s.valLen)
	return j.buf[off : off+int(s.domLen)]
}

func (j *CookieJar) slotPath(s cookieSlot) []byte {
	off := s.off + int(s.nameLen) + int(s.valLen) + int(s.domLen)
	return j.buf[off : off+int(s.pathLen)]
}

// SetCookies parses and stores every Set-Cookie header in hdr for request URL u.
// Pass nowUnix=0 when no wall clock is available (Max-Age <= 0 deletion still works).
func (j *CookieJar) SetCookies(u URL, hdr *httpraw.HeaderV1, nowUnix int64) {
	if !j.configured || hdr == nil {
		return
	}
	// Walk via Pair(i) so TinyGo does not box closure captures.
	for i := range hdr.Len() {
		k, v := hdr.Pair(i)
		if internal.BytesEqualFoldASCII(k, []byte("Set-Cookie")) {
			if sc, ok := ParseSetCookie(v); ok {
				j.SetCookie(u, sc, nowUnix)
			}
		}
	}
}

// SetCookie validates and stores one parsed SetCookie for request URL u (RFC 6265 / 6265bis).
func (j *CookieJar) SetCookie(u URL, sc SetCookie, nowUnix int64) bool {
	if !j.configured || (u.Scheme != "http" && u.Scheme != "https") || !validHost(u.Host) {
		return false
	}
	if !httpraw.ValidFieldName(sc.Name) || !validCookieValue(sc.Value) {
		return false
	}
	isHTTPS := u.Scheme == "https"
	// Insecure origins cannot set Secure cookies (RFC 6265bis 5.6).
	if sc.Secure && !isHTTPS {
		return false
	}
	// Enforce __Secure- and __Host- cookie prefixes (RFC 6265bis 4.1.3).
	if len(sc.Name) >= 9 && internal.EqualFoldASCII(sc.Name[:9], "__Secure-") {
		if !isHTTPS || !sc.Secure {
			return false
		}
	}
	if len(sc.Name) >= 7 && internal.EqualFoldASCII(sc.Name[:7], "__Host-") {
		if !isHTTPS || !sc.Secure || sc.Domain != "" || sc.Path != "/" {
			return false
		}
	}

	reqHost := u.Hostname
	hostOnly := true
	dom := reqHost
	if sc.Domain != "" {
		if isIPLiteral(reqHost) || isIPLiteral(sc.Domain) {
			if !internal.EqualFoldASCII(reqHost, sc.Domain) {
				return false // IP literals cannot scope cookies to other hosts (RFC 6265 5.1.3).
			}
			hostOnly = true
			dom = reqHost
		} else {
			if !domainMatches(reqHost, sc.Domain) {
				return false
			}
			if j.isPublicSuffix != nil && j.isPublicSuffix(sc.Domain) {
				if !internal.EqualFoldASCII(reqHost, sc.Domain) {
					return false // Public suffix rejected unless equal to request host (RFC 6265 5.3).
				}
				hostOnly = true
				dom = reqHost
			} else if internal.EqualFoldASCII(reqHost, sc.Domain) && j.isPublicSuffix == nil && !j.allowSubdomains {
				hostOnly = true
				dom = reqHost
			} else {
				if !validCookieDomain(sc.Domain) {
					return false
				}
				if j.isPublicSuffix == nil && !j.allowSubdomains {
					return false
				}
				hostOnly = false
				dom = sc.Domain
			}
		}
	}

	path := sc.Path
	if len(path) == 0 || path[0] != '/' {
		path = defaultCookiePath(u.Path)
	}

	// Max-Age takes precedence over Expires (RFC 6265 5.3).
	var hasExpiry bool
	var expires int64
	deleteNow := false
	if sc.HasMaxAge {
		if sc.MaxAge <= 0 {
			deleteNow = true
		} else if nowUnix > 0 {
			hasExpiry = true
			if sc.MaxAge > math.MaxInt64-nowUnix {
				expires = math.MaxInt64
			} else {
				expires = nowUnix + sc.MaxAge
			}
		}
	} else if sc.HasExpires {
		if nowUnix > 0 && sc.Expires <= nowUnix {
			deleteNow = true
		} else {
			hasExpiry = true
			expires = sc.Expires
		}
	}

	if nowUnix > 0 {
		j.pruneExpired(nowUnix)
	}
	existIdx := j.findSlot(sc.Name, dom, path)
	if existIdx >= 0 && j.slots[existIdx].secure && !isHTTPS {
		return false // HTTP cannot overwrite or delete a Secure cookie (RFC 6265bis 5.6).
	}
	if !isHTTPS && j.hasShadowedSecureCookie(sc.Name, reqHost, dom, hostOnly) {
		return false // HTTP cannot shadow a Secure cookie across subdomains (RFC 6265bis 5.6).
	}
	if deleteNow {
		if existIdx >= 0 {
			j.deleteAt(existIdx)
		}
		return true
	}

	need := len(sc.Name) + len(sc.Value) + len(dom) + len(path)
	if need > j.maxCookieBytes || need > len(j.buf) ||
		len(sc.Name) > math.MaxUint16 || len(sc.Value) > math.MaxUint16 ||
		len(dom) > math.MaxUint16 || len(path) > math.MaxUint16 {
		return false
	}

	var created uint64
	if existIdx >= 0 {
		created = j.slots[existIdx].created
		j.deleteAt(existIdx)
	}

	for j.count >= len(j.slots) || len(j.buf)-j.used < need {
		if j.count == 0 {
			return false
		}
		j.evictLRU()
	}

	j.seq++
	if created == 0 {
		created = j.seq
	}
	off := j.used
	p := off
	p += copy(j.buf[p:], sc.Name)
	p += copy(j.buf[p:], sc.Value)
	for i := 0; i < len(dom); i++ {
		c := dom[i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		j.buf[p] = c
		p++
	}
	p += copy(j.buf[p:], path)
	j.used = p

	j.slots[j.count] = cookieSlot{
		off:       off,
		nameLen:   uint16(len(sc.Name)),
		valLen:    uint16(len(sc.Value)),
		domLen:    uint16(len(dom)),
		pathLen:   uint16(len(path)),
		expires:   expires,
		created:   created,
		lastUsed:  j.seq,
		hasExpiry: hasExpiry,
		hostOnly:  hostOnly,
		secure:    sc.Secure,
		httpOnly:  sc.HttpOnly,
		sameSite:  sc.SameSite,
	}
	j.count++
	return true
}

// matchCookies collects matching cookie slot indices into j.matchIdx[:m],
// sorted by longest path first then oldest creation order (RFC 6265 5.4).
func (j *CookieJar) matchCookies(u URL, nowUnix int64) (m int, valLen int) {
	if !j.configured || j.count == 0 {
		return 0, 0
	}
	if nowUnix > 0 {
		j.pruneExpired(nowUnix)
	}
	isHTTPS := u.Scheme == "https"
	reqPath := u.Path
	if reqPath == "" {
		reqPath = "/"
	}
	for i := range j.count {
		s := j.slots[i]
		if s.secure && !isHTTPS {
			continue
		}
		dom := bytesToString(j.slotDomain(s))
		if s.hostOnly {
			if !internal.EqualFoldASCII(u.Hostname, dom) {
				continue
			}
		} else if !domainMatches(u.Hostname, dom) {
			continue
		}
		if !pathMatches(reqPath, bytesToString(j.slotPath(s))) {
			continue
		}
		j.matchIdx[m] = i
		m++
	}
	// Insertion sort by longest path first, then oldest created (RFC 6265 5.4).
	for i := 1; i < m; i++ {
		idx := j.matchIdx[i]
		si := j.slots[idx]
		k := i
		for k > 0 {
			prev := j.slots[j.matchIdx[k-1]]
			if prev.pathLen > si.pathLen || (prev.pathLen == si.pathLen && prev.created < si.created) {
				break
			}
			j.matchIdx[k] = j.matchIdx[k-1]
			k--
		}
		j.matchIdx[k] = idx
	}
	for i := range m {
		s := &j.slots[j.matchIdx[i]]
		j.seq++
		s.lastUsed = j.seq
		if i > 0 {
			valLen += 2 // "; "
		}
		valLen += int(s.nameLen) + 1 + int(s.valLen)
	}
	return m, valLen
}

func (j *CookieJar) writeMatched(dst []byte, m int) int {
	off := 0
	for i := range m {
		if i > 0 {
			dst[off] = ';'
			dst[off+1] = ' '
			off += 2
		}
		s := j.slots[j.matchIdx[i]]
		off += copy(dst[off:], j.slotName(s))
		dst[off] = '='
		off++
		off += copy(dst[off:], j.slotValue(s))
	}
	return off
}

// AppendCookieHeader appends matching cookies formatted as "k1=v1; k2=v2" to dst.
func (j *CookieJar) AppendCookieHeader(dst []byte, u URL, nowUnix int64) []byte {
	m, valLen := j.matchCookies(u, nowUnix)
	if m == 0 {
		return dst
	}
	start := len(dst)
	if cap(dst)-start >= valLen {
		dst = dst[:start+valLen]
	} else {
		grown := make([]byte, start+valLen)
		copy(grown, dst)
		dst = grown
	}
	j.writeMatched(dst[start:], m)
	return dst
}

// StageCookies stages matching cookies as a Cookie header on c without allocating.
// Does nothing and returns nil when no cookies match u.
func (j *CookieJar) StageCookies(c *Client, u URL, nowUnix int64) error {
	if c == nil || !c.configured {
		return lneto.ErrInvalidConfig
	}
	m, valLen := j.matchCookies(u, nowUnix)
	if m == 0 {
		return nil
	}
	dst, err := c.req.reserveStagedHeader("Cookie", valLen, c.liveResponseEnd())
	if err != nil {
		return err
	}
	j.writeMatched(dst, m)
	return nil
}

func (j *CookieJar) findSlot(name, dom, path string) int {
	for i := range j.count {
		s := j.slots[i]
		if bytesToString(j.slotName(s)) == name &&
			internal.EqualFoldASCII(bytesToString(j.slotDomain(s)), dom) &&
			bytesToString(j.slotPath(s)) == path {
			return i
		}
	}
	return -1
}

func (j *CookieJar) hasShadowedSecureCookie(name, reqHost, dom string, hostOnly bool) bool {
	for i := range j.count {
		s := j.slots[i]
		if !s.secure || bytesToString(j.slotName(s)) != name {
			continue
		}
		sDom := bytesToString(j.slotDomain(s))
		if (s.hostOnly && internal.EqualFoldASCII(reqHost, sDom)) ||
			(!s.hostOnly && domainMatches(reqHost, sDom)) ||
			(!hostOnly && domainMatches(sDom, dom)) {
			return true
		}
	}
	return false
}

func (j *CookieJar) deleteAt(idx int) {
	s := j.slots[idx]
	slen := s.totalLen()
	end := s.off + slen
	copy(j.buf[s.off:j.used-slen], j.buf[end:j.used])
	j.used -= slen
	for i := idx + 1; i < j.count; i++ {
		j.slots[i-1] = j.slots[i]
		if j.slots[i-1].off > s.off {
			j.slots[i-1].off -= slen
		}
	}
	for i := range idx {
		if j.slots[i].off > s.off {
			j.slots[i].off -= slen
		}
	}
	j.count--
}

func (j *CookieJar) pruneExpired(nowUnix int64) {
	for i := 0; i < j.count; {
		if j.slots[i].hasExpiry && j.slots[i].expires <= nowUnix {
			j.deleteAt(i)
			continue
		}
		i++
	}
}

func (j *CookieJar) evictLRU() {
	victim := 0
	for i := 1; i < j.count; i++ {
		if j.slots[i].lastUsed < j.slots[victim].lastUsed {
			victim = i
		}
	}
	j.deleteAt(victim)
}

func domainMatches(host, domain string) bool {
	if internal.EqualFoldASCII(host, domain) {
		return true
	}
	if len(host) <= len(domain) {
		return false
	}
	diff := len(host) - len(domain)
	return host[diff-1] == '.' && internal.EqualFoldASCII(host[diff:], domain)
}

func validCookieDomain(dom string) bool {
	if len(dom) == 0 || dom[0] == '.' || dom[len(dom)-1] == '.' {
		return false
	}
	// Require at least one dot to reject single-label TLDs like "com" or "localhost".
	return strings.IndexByte(dom, '.') > 0 && validHost(dom)
}

func isIPLiteral(host string) bool {
	return validIPv4(host) || validIPv6(host)
}

// defaultCookiePath computes RFC 6265 5.1.4 default-path.
func defaultCookiePath(reqPath string) string {
	if len(reqPath) == 0 || reqPath[0] != '/' {
		return "/"
	}
	slash := strings.LastIndexByte(reqPath, '/')
	if slash <= 0 {
		return "/"
	}
	return reqPath[:slash]
}

// pathMatches implements RFC 6265 5.1.4 path-match.
func pathMatches(reqPath, cookiePath string) bool {
	if reqPath == cookiePath {
		return true
	}
	if !strings.HasPrefix(reqPath, cookiePath) {
		return false
	}
	if cookiePath[len(cookiePath)-1] == '/' {
		return true
	}
	return reqPath[len(cookiePath)] == '/'
}
