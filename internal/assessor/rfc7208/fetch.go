package rfc7208

import (
	"context"
	"fmt"
	"strings"

	"seclens/internal/assessor/dnsask"
)

// selectSPFTXT returns the unique v=spf1 TXT record from apex TXT answers.
// Per RFC 7208 §4.5, more than one v=spf1 record is a PermError.
func selectSPFTXT(txts []string) (raw string, err error) {
	var candidates []string
	for _, t := range txts {
		trimmed := strings.TrimSpace(t)
		if strings.HasPrefix(strings.ToLower(trimmed), "v=spf1") {
			candidates = append(candidates, trimmed)
		}
	}
	if len(candidates) > 1 {
		return "", fmt.Errorf("multiple v=spf1 records")
	}
	if len(candidates) == 1 {
		return candidates[0], nil
	}
	return "", nil
}

// fetchSPF reads the record at domain. apex marks the assessed domain itself: an
// answer with no TXT at all is then asked from the other provider too.
func fetchSPF(ctx context.Context, deps Deps, domain string, apex bool) (string, error) {
	txts, err := deps.DNS.LookupTXT(ctx, domain)
	if err == nil && len(txts) == 0 && apex {
		txts, err = deps.DNS.LookupTXT(dnsask.WithSecondOpinion(ctx), domain)
	}
	if err != nil {
		return "", err
	}
	return selectSPFTXT(txts)
}
