package provider

import "strings"

// normalizeHost lower-cases a name, trims blanks and trailing dots, and
// reports false for names that cannot be a DNS name (empty, empty labels,
// blanks or control characters inside, longer than 253 bytes).
func normalizeHost(s string) (string, bool) {
	s = strings.ToLower(strings.TrimSpace(s))
	s = strings.TrimRight(s, ".")
	if s == "" || len(s) > maxNameBytes {
		return "", false
	}
	for _, label := range strings.Split(s, ".") {
		if label == "" {
			return "", false
		}
	}
	for i := 0; i < len(s); i++ {
		if s[i] <= ' ' || s[i] == 0x7f {
			return "", false
		}
	}
	return s, true
}

// hostMatches reports whether name equals pattern or lies below it, label by
// label. "evilgoogle.com" and "google.com.attacker.example" do not match
// "google.com". name and pattern must already be normalised.
func hostMatches(name, pattern string) bool {
	nl := strings.Split(name, ".")
	pl := strings.Split(pattern, ".")
	if len(nl) < len(pl) {
		return false
	}
	off := len(nl) - len(pl)
	for i, p := range pl {
		if !labelMatches(nl[off+i], p) {
			return false
		}
	}
	return true
}

// labelMatches compares one label. A pattern label ending in "#" matches its
// prefix followed by one or more digits.
func labelMatches(label, p string) bool {
	if !strings.HasSuffix(p, "#") {
		return label == p
	}
	prefix := strings.TrimSuffix(p, "#")
	rest, ok := strings.CutPrefix(label, prefix)
	if !ok || rest == "" {
		return false
	}
	for i := 0; i < len(rest); i++ {
		if rest[i] < '0' || rest[i] > '9' {
			return false
		}
	}
	return true
}

// anyHostMatch reports whether name matches any of patterns.
func anyHostMatch(name string, patterns []string) bool {
	for _, p := range patterns {
		if hostMatches(name, p) {
			return true
		}
	}
	return false
}

// selectorMatches reports whether a DKIM selector equals one of exact or
// starts with one of prefixes. name must be lower case.
func selectorMatches(name string, exact, prefixes []string) bool {
	for _, e := range exact {
		if name == e {
			return true
		}
	}
	for _, p := range prefixes {
		if strings.HasPrefix(name, p) {
			return true
		}
	}
	return false
}

// reportDomain extracts the destination host of a DMARC or TLS-RPT reporting
// URI. It accepts mailto: and https: URIs, drops a DMARC "!size" suffix and
// returns false for anything else.
func reportDomain(uri string) (string, bool) {
	u := strings.ToLower(strings.TrimSpace(uri))
	var host string
	switch {
	case strings.HasPrefix(u, "mailto:"):
		addr := u[len("mailto:"):]
		if i := strings.IndexAny(addr, "?!,"); i >= 0 {
			addr = addr[:i]
		}
		at := strings.LastIndexByte(addr, '@')
		if at < 0 {
			return "", false
		}
		host = addr[at+1:]
	case strings.HasPrefix(u, "https://"):
		rest := u[len("https://"):]
		if i := strings.IndexAny(rest, "/?#!"); i >= 0 {
			rest = rest[:i]
		}
		if at := strings.LastIndexByte(rest, '@'); at >= 0 {
			rest = rest[at+1:]
		}
		if i := strings.IndexByte(rest, ':'); i >= 0 {
			rest = rest[:i]
		}
		host = rest
	default:
		return "", false
	}
	return normalizeHost(host)
}
