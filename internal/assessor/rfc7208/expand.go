package rfc7208

import (
	"strings"
)

// expandDomainMacros expands %% and %{d}/%{D} (with RFC 7208 transformers) in a domain-spec.
// currentDomain is the domain of the record being evaluated. Other macros need an SMTP client
// and return ok false so the caller does not query a literal percent-name.
func expandDomainMacros(spec, currentDomain string) (name string, ok bool) {
	var b strings.Builder
	for i := 0; i < len(spec); i++ {
		if spec[i] != '%' {
			b.WriteByte(spec[i])
			continue
		}
		if i+1 >= len(spec) {
			return "", false
		}
		switch spec[i+1] {
		case '%':
			b.WriteByte('%')
			i++
		case '{':
			end := strings.IndexByte(spec[i:], '}')
			if end < 0 {
				return "", false
			}
			expanded, good := expandDMacro(spec[i+2:i+end], currentDomain)
			if !good {
				return "", false
			}
			b.WriteString(expanded)
			i += end
		default:
			return "", false
		}
	}
	return strings.ToLower(b.String()), true
}

func expandDMacro(body, domain string) (string, bool) {
	if body == "" {
		return "", false
	}
	letter := body[0]
	upper := letter >= 'A' && letter <= 'Z'
	if letter != 'd' && letter != 'D' {
		return "", false
	}
	rest := body[1:]
	num := 0
	numSet := false
	i := 0
	for i < len(rest) && rest[i] >= '0' && rest[i] <= '9' {
		numSet = true
		num = num*10 + int(rest[i]-'0')
		if num > 128 {
			return "", false
		}
		i++
	}
	reverse := false
	if i < len(rest) && (rest[i] == 'r' || rest[i] == 'R') {
		reverse = true
		i++
	}
	delims := rest[i:]
	for j := 0; j < len(delims); j++ {
		if !isMacroDelim(delims[j]) {
			return "", false
		}
	}
	if delims == "" {
		delims = "."
	}
	parts := splitMacro(domain, delims)
	if reverse {
		for l, r := 0, len(parts)-1; l < r; l, r = l+1, r-1 {
			parts[l], parts[r] = parts[r], parts[l]
		}
	}
	if numSet {
		keep := num
		if keep == 0 {
			keep = 128
		}
		if keep < len(parts) {
			parts = parts[len(parts)-keep:]
		}
	}
	out := strings.Join(parts, ".")
	if upper {
		out = escapeMacro(out)
	}
	return out, true
}

func isMacroDelim(c byte) bool {
	switch c {
	case '.', '-', '+', ',', '/', '_', '=':
		return true
	default:
		return false
	}
}

func splitMacro(s, delims string) []string {
	var parts []string
	start := 0
	for i := 0; i < len(s); i++ {
		if strings.IndexByte(delims, s[i]) >= 0 {
			parts = append(parts, s[start:i])
			start = i + 1
		}
	}
	parts = append(parts, s[start:])
	if len(parts) == 0 {
		return []string{""}
	}
	return parts
}

func escapeMacro(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '.' || c == '_' || c == '~' {
			b.WriteByte(c)
			continue
		}
		const hex = "0123456789ABCDEF"
		b.WriteByte('%')
		b.WriteByte(hex[c>>4])
		b.WriteByte(hex[c&0x0F])
	}
	return b.String()
}
