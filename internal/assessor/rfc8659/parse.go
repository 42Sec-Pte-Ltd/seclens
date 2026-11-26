package rfc8659

import (
	"errors"
	"strconv"
	"strings"

	"seclens/internal/assessor/dnsrr"
	"seclens/internal/report"
)

const (
	// maxRawLen bounds one record before it is parsed.
	maxRawLen = 1024
	// maxTagLen bounds a property tag. The wire format allows 255.
	maxTagLen = 64
	// maxValueLen bounds a property value kept in the report.
	maxValueLen = 512
	// criticalFlag is bit 0 of the flags octet in RFC 1035 numbering (RFC 8659 section 4.1).
	criticalFlag = 128
)

var errMalformed = errors.New("malformed CAA record")

// parseRecord parses one CAA RDATA in presentation or RFC 3597 generic form.
func parseRecord(data string) (report.CAARecord, error) {
	data = strings.TrimSpace(data)
	if data == "" || len(data) > maxRawLen {
		return report.CAARecord{}, errMalformed
	}
	var flags uint8
	var tag, value string
	var err error
	if strings.HasPrefix(data, `\#`) {
		flags, tag, value, err = parseWire(data)
	} else {
		flags, tag, value, err = parsePresentation(data)
	}
	if err != nil {
		return report.CAARecord{}, err
	}
	if !validTag(tag) || len(value) > maxValueLen {
		return report.CAARecord{}, errMalformed
	}
	return report.CAARecord{
		Flags:    flags,
		Critical: flags&criticalFlag != 0,
		Tag:      strings.ToLower(tag),
		Value:    printable(value),
		Raw:      data,
	}, nil
}

// parseWire decodes the RFC 3597 form of the RFC 8659 section 4.1 wire format:
// flags octet, tag length octet, tag, value.
func parseWire(data string) (flags uint8, tag, value string, err error) {
	raw, ok := dnsrr.GenericRDATA(data)
	if !ok || len(raw) < 3 {
		return 0, "", "", errMalformed
	}
	n := int(raw[1])
	if n < 1 || 2+n > len(raw) {
		return 0, "", "", errMalformed
	}
	return raw[0], string(raw[2 : 2+n]), string(raw[2+n:]), nil
}

// parsePresentation parses `<flags> <tag> <value>` where the value is a
// quoted string or the unquoted remainder.
func parsePresentation(data string) (flags uint8, tag, value string, err error) {
	flagStr, rest, ok := cutField(data)
	if !ok {
		return 0, "", "", errMalformed
	}
	f, perr := strconv.ParseUint(flagStr, 10, 8)
	if perr != nil {
		return 0, "", "", errMalformed
	}
	tag, rest, ok = cutField(rest)
	if !ok && tag == "" {
		return 0, "", "", errMalformed
	}
	rest = strings.TrimSpace(rest)
	if strings.HasPrefix(rest, `"`) {
		value, err = unquote(rest)
	} else {
		value, err = unescape(rest)
	}
	if err != nil {
		return 0, "", "", err
	}
	return uint8(f), tag, value, nil
}

// cutField splits off the first whitespace-delimited field. ok is false when
// no whitespace follows it (the record ends there).
func cutField(s string) (field, rest string, ok bool) {
	s = strings.TrimLeft(s, " \t")
	i := strings.IndexAny(s, " \t")
	if i < 0 {
		return s, "", false
	}
	return s[:i], s[i+1:], true
}

// unquote reads one quoted character string and rejects trailing content.
func unquote(s string) (string, error) {
	var b strings.Builder
	for i := 1; i < len(s); i++ {
		switch c := s[i]; c {
		case '"':
			if strings.TrimSpace(s[i+1:]) != "" {
				return "", errMalformed
			}
			return b.String(), nil
		case '\\':
			ch, n, err := escape(s[i+1:])
			if err != nil {
				return "", err
			}
			b.WriteByte(ch)
			i += n
		default:
			b.WriteByte(c)
		}
	}
	return "", errMalformed // no closing quote
}

func unescape(s string) (string, error) {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] != '\\' {
			b.WriteByte(s[i])
			continue
		}
		ch, n, err := escape(s[i+1:])
		if err != nil {
			return "", err
		}
		b.WriteByte(ch)
		i += n
	}
	return b.String(), nil
}

// escape decodes the text after a backslash: `\DDD` (decimal) or `\X`.
// It returns the byte and how many input bytes it consumed.
func escape(s string) (byte, int, error) {
	if s == "" {
		return 0, 0, errMalformed
	}
	if s[0] >= '0' && s[0] <= '9' {
		if len(s) < 3 {
			return 0, 0, errMalformed
		}
		v, err := strconv.ParseUint(s[:3], 10, 8)
		if err != nil {
			return 0, 0, errMalformed
		}
		return byte(v), 3, nil
	}
	return s[0], 1, nil
}

// validTag reports whether tag is 1..maxTagLen ASCII letters and digits (RFC 8659 section 4.1).
func validTag(tag string) bool {
	if tag == "" || len(tag) > maxTagLen {
		return false
	}
	for i := 0; i < len(tag); i++ {
		c := tag[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9') {
			return false
		}
	}
	return true
}

// printable escapes control and non-ASCII bytes as \DDD so a binary value
// cannot reach the report unmarked.
func printable(s string) string {
	clean := true
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] > 0x7e {
			clean = false
			break
		}
	}
	if clean {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < 0x20 || c > 0x7e {
			b.WriteString(`\` + strconv.Itoa(int(c)/100) + strconv.Itoa(int(c)/10%10) + strconv.Itoa(int(c)%10))
			continue
		}
		b.WriteByte(c)
	}
	return b.String()
}

// issuerDomain extracts the issuer-domain-name of an issue-style value
// (RFC 8659 section 4.2): `[issuer-domain] *(";" parameter)`.
// empty is true for a value without an issuer domain, which forbids issuance.
// ok is false when the issuer domain does not match the grammar.
func issuerDomain(value string) (domain string, empty, ok bool) {
	issuer := value
	if i := strings.IndexByte(value, ';'); i >= 0 {
		issuer = value[:i]
	}
	issuer = strings.Trim(issuer, " \t")
	if issuer == "" {
		return "", true, true
	}
	for _, label := range strings.Split(issuer, ".") {
		if !validLabel(label) {
			return "", false, false
		}
	}
	return strings.ToLower(issuer), false, true
}

// validLabel is the label rule of RFC 8659 section 4.2:
// letters and digits, with hyphens only between them.
func validLabel(l string) bool {
	if l == "" || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' {
		return false
	}
	for i := 0; i < len(l); i++ {
		c := l[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-') {
			return false
		}
	}
	return true
}
