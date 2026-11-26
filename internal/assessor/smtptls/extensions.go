package smtptls

import (
	"bufio"
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"
)

const (
	maxExtKeywords  = 32
	maxExtKeywordLn = 32
	maxExtLines     = 256
	maxSizeLimit    = int64(1) << 40
	// maxTLSReplyBytes bounds the post-TLS EHLO reply so a hostile server
	// cannot make the probe buffer more than this before the deadline.
	maxTLSReplyBytes = 32 << 10
)

type extensions struct {
	keywords []string
	auth     bool
	size     int64
}

// postTLSExtensions re-issues EHLO inside the TLS session (RFC 3207 section
// 4.2 tells the client to discard pre-TLS capabilities) and records the
// keywords. Any failure leaves obs untouched. The session deadline set on the
// underlying connection still applies, and the caller's deferred QUIT closes it.
func postTLSExtensions(obs *Observation, w io.ReadWriter) {
	if _, err := fmt.Fprintf(w, "EHLO seclens.one\r\n"); err != nil {
		return
	}
	code, lines, err := readSMTPReply(bufio.NewReader(io.LimitReader(w, maxTLSReplyBytes)))
	if err != nil || code != 250 {
		return
	}
	post := parseExtensions(lines)
	obs.Host.EHLOExtTLS = post.keywords
	// RFC 8689 section 2: REQUIRETLS is advertised only after STARTTLS.
	obs.Host.RequireTLS = hasKeyword(post.keywords, "REQUIRETLS")
	if post.size > 0 {
		obs.Host.SizeLimit = post.size
	}
}

// parseExtensions reads an EHLO reply. The first line carries the domain
// greeting; every later line starts with a keyword (RFC 5321 section 4.1.1.1:
// ALPHA/DIGIT followed by ALPHA/DIGIT/"-"). Anything else is dropped. AUTH
// mechanisms are not kept, only the fact that AUTH is offered.
func parseExtensions(lines []string) extensions {
	var out extensions
	seen := map[string]bool{}
	for i, line := range lines {
		if i == 0 {
			continue
		}
		if i > maxExtLines {
			break
		}
		if len(line) < 4 {
			continue
		}
		fields := strings.Fields(line[4:])
		if len(fields) == 0 {
			continue
		}
		kw := strings.ToUpper(fields[0])
		if strings.HasPrefix(kw, "AUTH=") {
			kw = "AUTH" // legacy "AUTH=PLAIN LOGIN" form
		}
		if !validKeyword(kw) {
			continue
		}
		if kw == "AUTH" {
			out.auth = true
		}
		if kw == "SIZE" && out.size == 0 && len(fields) > 1 {
			if n, err := strconv.ParseInt(fields[1], 10, 64); err == nil && n > 0 && n <= maxSizeLimit {
				out.size = n
			}
		}
		seen[kw] = true
	}
	for kw := range seen {
		out.keywords = append(out.keywords, kw)
	}
	sort.Strings(out.keywords)
	if len(out.keywords) > maxExtKeywords {
		out.keywords = out.keywords[:maxExtKeywords]
	}
	return out
}

func validKeyword(kw string) bool {
	if kw == "" || len(kw) > maxExtKeywordLn {
		return false
	}
	for i := 0; i < len(kw); i++ {
		c := kw[i]
		switch {
		case c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		case c == '-' && i > 0:
		default:
			return false
		}
	}
	return true
}

func hasKeyword(list []string, kw string) bool {
	i := sort.SearchStrings(list, kw)
	return i < len(list) && list[i] == kw
}
