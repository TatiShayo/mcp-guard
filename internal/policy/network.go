package policy

import (
	"net"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

var (
	schemeRe      = regexp.MustCompile(`(?i)\b[a-z][a-z0-9+.\-]*://`)
	embeddedURLRe = regexp.MustCompile("(?i)\\b[a-z][a-z0-9+.\\-]*://[^\\s\"'<>`|;]+")
	looseSchemeRe = regexp.MustCompile(`(?i)^(https?|wss?|ftp):/*`)
	// Key patterns run on keyName, so targetUrl and base_url look alike.
	urlKeyRe            = regexp.MustCompile(`^(url|uri|endpoint|host|hostname|href|link|webhook|callback|target|address|baseurl|server)(s|es)?$|[_-](url|uri|host|hostname|endpoint|href|link|webhook|callback|address|server)s?$`)
	nonNetworkAddressRe = regexp.MustCompile(`(^|[_-])(email|shipping|billing|postal|street|delivery|home)[_-]address(es)?$`)
	hostKeyRe           = regexp.MustCompile(`(^|[_-])(url|uri|host|hostname|endpoint)s?$`)
	cmdKeyRe            = regexp.MustCompile(`(?i)^(cmd|command|script|shell|args|argv|arguments|exec|program)$`)
	camelRe             = regexp.MustCompile(`([a-z0-9])([A-Z])`)
	metadataRe          = regexp.MustCompile(`(?i)\b(169\.254\.169\.254|100\.100\.100\.200|metadata\.google\.internal)\b`)
)

// keyName turns camelCase keys into lower snake_case.
func keyName(key string) string {
	return strings.ToLower(camelRe.ReplaceAllString(key, "${1}_${2}"))
}

var reservedPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"), // carrier-grade NAT, includes some cloud metadata
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("::/96"),
	netip.MustParsePrefix("64:ff9b:1::/48"), // local-use NAT64
	netip.MustParsePrefix("100::/64"),       // discard-only
	netip.MustParsePrefix("2001::/32"),      // Teredo
	netip.MustParsePrefix("2001:db8::/32"),  // documentation
	netip.MustParsePrefix("2002::/16"),
	netip.MustParsePrefix("fec0::/10"),
}

var nat64 = netip.MustParsePrefix("64:ff9b::/96")

// urlCandidates returns every reading of the URLs in s that a client might
// take. The narrow match stops at punctuation such as ";", but a client handed
// the whole token does not.
func urlCandidates(s string) []string {
	found := embeddedURLRe.FindAllString(s, -1)
	for _, token := range strings.Fields(s) {
		if at := schemeRe.FindStringIndex(token); at != nil {
			found = append(found, strings.TrimRight(token[at[0]:], "\"'`<>|;,)}"))
		}
	}
	return found
}

// wholeURL reports that s is one URL and nothing else.
func wholeURL(s string) bool {
	at := schemeRe.FindStringIndex(s)
	return at != nil && at[0] == 0 && !strings.ContainsAny(s, " \t\r\n")
}

// inspectNetwork blocks SSRF. Fields that are clearly destinations (a bare URL,
// url-like or command-like keys) may only reach public http(s) hosts. Free text
// is only checked for links to cloud metadata, so documents that mention
// localhost still pass.
func inspectNetwork(cfg PolicyConfig, s, key, where string) *Decision {
	trimmed := strings.TrimSpace(s)
	bare := strings.Trim(trimmed, "\"'`<>")
	name := keyName(key)
	urlKey := urlKeyRe.MatchString(name) && !nonNetworkAddressRe.MatchString(name)
	urls := urlCandidates(trimmed)
	// URL parsers drop tabs and newlines, so read the value that way too.
	if compact := strings.NewReplacer("\t", "", "\r", "", "\n", "").Replace(bare); urlKey && compact != bare && wholeURL(compact) {
		urls = append(urls, compact)
	}
	strict := wholeURL(bare) || urlKey || cmdKeyRe.MatchString(key)
	ssrf := func() *Decision {
		return block("MCP-008", "critical", fwAgency, "URL in %s reaches an internal address, carries credentials or uses an unapproved scheme", where)
	}

	if strict && metadataRe.MatchString(trimmed) {
		return ssrf()
	}
	for _, raw := range urls {
		if !strict {
			if u, err := url.Parse(raw); err == nil && isMetadataHost(u.Hostname()) {
				return ssrf()
			}
			continue
		}
		if isSSRFTarget(cfg, raw) {
			return ssrf()
		}
	}
	// {"url":"127.0.0.1/admin"}: a client will add the scheme itself.
	if len(urls) == 0 && urlKey && bare != "" && !strings.ContainsAny(bare, " \t\r\n") {
		host := schemelessHost(bare)
		if isInternalHost(host) || (hostKeyRe.MatchString(name) && resolvesInternal(cfg, host)) {
			return ssrf()
		}
	}
	return nil
}

// schemelessHost picks the host out of values such as "localhost:6379/0" or
// "http:/127.0.0.1/". A value that is only a path has none.
func schemelessHost(s string) string {
	s = looseSchemeRe.ReplaceAllString(strings.ReplaceAll(s, `\`, "/"), "")
	if strings.HasPrefix(s, "//") {
		s = strings.TrimLeft(s, "/")
	}
	if i := strings.IndexAny(s, "/?#"); i >= 0 {
		s = s[:i]
	}
	s = s[strings.LastIndexByte(s, '@')+1:]
	if unescaped, err := url.PathUnescape(s); err == nil {
		s = unescaped
	}
	if host, _, err := net.SplitHostPort(s); err == nil {
		return host
	}
	return strings.Trim(s, "[]")
}

// resolvesInternal does not fail closed: a schemeless value may be a filename.
func resolvesInternal(cfg PolicyConfig, host string) bool {
	if cfg.Resolver == nil || !strings.Contains(host, ".") {
		return false
	}
	if _, isIP := parseHostIP(host); isIP {
		return false
	}
	addrs, err := cfg.Resolver(host)
	return err == nil && slices.ContainsFunc(addrs, isInternalAddr)
}

func isSSRFTarget(cfg PolicyConfig, rawURL string) bool {
	if strings.ContainsRune(rawURL, '\\') {
		return true // parsers disagree on what a backslash means
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return true
	}
	if scheme := strings.ToLower(u.Scheme); scheme != "http" && scheme != "https" {
		return true
	}
	// "http://public.example;@10.0.0.1/" reads as two different hosts.
	if u.User != nil {
		return true
	}
	host := u.Hostname()
	if host == "" || isInternalHost(host) {
		return true
	}
	if _, isIP := parseHostIP(host); isIP || cfg.Resolver == nil {
		return false
	}
	addrs, err := cfg.Resolver(host)
	if err != nil || len(addrs) == 0 {
		return true // fail closed
	}
	for _, a := range addrs {
		if isInternalAddr(a) {
			return true
		}
	}
	return false
}

func canonicalHost(host string) string {
	host = strings.TrimRight(strings.ToLower(host), ".")
	if i := strings.IndexByte(host, '%'); i >= 0 {
		host = host[:i] // IPv6 zone
	}
	return host
}

func isInternalHost(host string) bool {
	host = canonicalHost(host)
	for _, r := range host {
		if r > 127 {
			return true // require punycode: full-width digits normalise to IPs
		}
	}
	if host == "localhost" || host == "metadata" || host == "instance-data" {
		return true
	}
	for _, suffix := range []string{".localhost", ".local", ".internal", ".home.arpa"} {
		if strings.HasSuffix(host, suffix) {
			return true
		}
	}
	if addr, ok := parseHostIP(host); ok {
		return !addr.IsValid() || isInternalAddr(addr)
	}
	return false
}

func isMetadataHost(host string) bool {
	host = canonicalHost(host)
	if metadataRe.MatchString(host) {
		return true
	}
	addr, ok := parseHostIP(host)
	return ok && addr.IsValid() && addr.Unmap().IsLinkLocalUnicast()
}

func isInternalAddr(a netip.Addr) bool {
	a = a.Unmap()
	if nat64.Contains(a) {
		b := a.As16()
		a = netip.AddrFrom4([4]byte{b[12], b[13], b[14], b[15]})
	}
	if a.IsLoopback() || a.IsPrivate() || a.IsLinkLocalUnicast() || a.IsMulticast() || a.IsUnspecified() || a.IsLinkLocalMulticast() {
		return true
	}
	for _, p := range reservedPrefixes {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// parseHostIP understands the legacy IPv4 spellings that libc and browsers
// accept (2130706433, 0x7f000001, 0177.0.0.1, 127.1). ok reports that the host
// is meant to be an address; an invalid addr then means it is malformed.
func parseHostIP(host string) (netip.Addr, bool) {
	host = canonicalHost(host)
	if addr, err := netip.ParseAddr(host); err == nil {
		return addr, true
	}
	parts := strings.Split(host, ".")
	if !isNumericLabel(parts[len(parts)-1]) {
		return netip.Addr{}, false
	}
	if len(parts) > 4 {
		return netip.Addr{}, true
	}
	var value uint64
	for i, part := range parts {
		n, err := strconv.ParseUint(part, 0, 64)
		if err != nil {
			return netip.Addr{}, true
		}
		if i < len(parts)-1 {
			if n > 255 {
				return netip.Addr{}, true
			}
			value |= n << (8 * (3 - i))
			continue
		}
		if n >= uint64(1)<<(8*(4-i)) {
			return netip.Addr{}, true
		}
		value |= n
	}
	return netip.AddrFrom4([4]byte{byte(value >> 24), byte(value >> 16), byte(value >> 8), byte(value)}), true
}

func isNumericLabel(s string) bool {
	if s == "" {
		return false
	}
	_, err := strconv.ParseUint(s, 0, 64)
	return err == nil || strings.Trim(s, "0123456789") == ""
}
