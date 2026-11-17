package bimi

import (
	"bytes"
	"compress/gzip"
	"io"
	"regexp"
	"strings"

	"seclens/internal/report"
)

// svgUncompressedCap bounds a gzip bomb inside an SVGZ logo. The fetch cap stays 32 KiB.
const svgUncompressedCap = 256 * 1024

var titleRE = regexp.MustCompile(`(?i)<title[^>]*>([^<]*)</title>`)

// svgDocument drops a BOM, XML declaration, comments, and doctype so the
// first element can be checked. Illustrator writes a comment before <svg>.
func svgDocument(raw string) string {
	s := strings.TrimSpace(raw)
	for {
		s = strings.TrimSpace(s)
		low := strings.ToLower(s)
		switch {
		case strings.HasPrefix(low, "<?xml"):
			i := strings.Index(low, "?>")
			if i < 0 {
				return s
			}
			s = s[i+2:]
		case strings.HasPrefix(low, "<!--"):
			i := strings.Index(low, "-->")
			if i < 0 {
				return s
			}
			s = s[i+3:]
		case strings.HasPrefix(low, "<!doctype"):
			i := strings.Index(low, ">")
			if i < 0 {
				return s
			}
			s = s[i+1:]
		default:
			return s
		}
	}
}

// InspectLogo reports content-type and SVG Tiny PS hints. It does not schema-validate.
func InspectLogo(body []byte, contentType string) report.BIMILogo {
	body = maybeGunzipLogo(body, contentType)
	out := report.BIMILogo{
		ContentType: contentType,
		Bytes:       len(body),
	}
	raw := string(bytes.TrimPrefix(body, []byte{0xEF, 0xBB, 0xBF}))
	root := svgDocument(raw)
	out.StartsWithSVG = strings.HasPrefix(strings.ToLower(root), "<svg")
	out.BaseProfileTinyPS = strings.Contains(raw, `baseProfile="tiny-ps"`) || strings.Contains(raw, `baseProfile='tiny-ps'`)
	out.Version12 = strings.Contains(raw, `version="1.2"`) || strings.Contains(raw, `version='1.2'`)
	out.HasScript = strings.Contains(strings.ToLower(raw), "<script")
	if m := titleRE.FindStringSubmatch(raw); len(m) == 2 && strings.TrimSpace(m[1]) != "" {
		out.HasTitle = true
	}
	return out
}

func maybeGunzipLogo(body []byte, contentType string) []byte {
	magic := len(body) >= 2 && body[0] == 0x1f && body[1] == 0x8b
	if !magic && !strings.Contains(strings.ToLower(contentType), "gzip") {
		return body
	}
	out, err := gunzipLimited(body, svgUncompressedCap)
	if err != nil {
		return body
	}
	return out
}

func gunzipLimited(body []byte, limit int) ([]byte, error) {
	zr, err := gzip.NewReader(bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	defer zr.Close()
	var buf bytes.Buffer
	n, err := io.Copy(&buf, io.LimitReader(zr, int64(limit)+1))
	if err != nil {
		return nil, err
	}
	if n > int64(limit) {
		return nil, io.ErrUnexpectedEOF
	}
	return buf.Bytes(), nil
}

func logoFindings(l report.BIMILogo) []string {
	if l.Error != "" {
		return []string{"logo: " + l.Error}
	}
	var out []string
	if !l.StartsWithSVG {
		out = append(out, "logo does not start with <svg")
	}
	if l.HasScript {
		out = append(out, "logo contains <script")
	}
	if l.StartsWithSVG && !l.BaseProfileTinyPS {
		out = append(out, `logo missing baseProfile="tiny-ps"`)
	}
	if l.StartsWithSVG && !l.Version12 {
		out = append(out, "logo version is not 1.2")
	}
	if l.StartsWithSVG && !l.HasTitle {
		out = append(out, "logo missing <title>")
	}
	return out
}
