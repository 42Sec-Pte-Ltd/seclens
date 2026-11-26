package report

// curatedFindingSpecs maps a CopyRef code of copyref.go or copyref_exact.go to
// the sections that justify its sentence. Every section was read in the
// document before it was entered. A code without an entry has no section that
// clearly applies; documents named inside a sentence are added automatically.
var curatedFindingSpecs = map[string][]SpecRef{
	// SPF (RFC 7208): 4.6.2 qualifiers, 4.6.4 lookup limit, 4.7 default result,
	// 5.1 "all", 5.2 "include", 6.1 "redirect", 7.2 macro letters.
	"spf.issue.lookups":                      {RFC(7208, "4.6.4")},
	"spf.issue.all-neutral-gives-almost-no":  {RFC(7208, "4.6.2")},
	"spf.issue.all-softfail-is-common-but":   {RFC(7208, "4.6.2")},
	"spf.issue.include":                      {RFC(7208, "5.2")},
	"spf.issue.include-spf-loopia-se-issues": {RFC(7208, "4.7"), RFC(7208, "5.1")},
	"spf.issue.include-spf1-mcsv-net-issues": {RFC(7208, "4.6.2")},
	"spf.issue.include-macro-client":         {RFC(7208, "5.2"), RFC(7208, "7.2")},
	"spf.issue.redirect-macro-client":        {RFC(7208, "6.1"), RFC(7208, "7.2")},

	// DMARC: RFC 9989 4.7 record format and tags, 4.10.1 policy discovery,
	// 5.1.3 aggregate mailbox, 5.1.4 publishing, A.6 removal of pct;
	// RFC 7489 6.3 record format and tags, 6.6.3 policy discovery.
	"dmarc.issue.pct":                                     {RFC(7489, "6.3"), RFC(9989, "A.6")},
	"dmarc.issue.inherited":                               {RFC(9989, "4.10.1"), RFC(7489, "6.6.3")},
	"dmarc.issue.p-none-pts":                              {RFC(9989, "4.7"), RFC(7489, "6.3")},
	"dmarc.issue.p-none-monitoring-only-provides":         {RFC(9989, "4.7"), RFC(7489, "6.3")},
	"dmarc.issue.p-quarantine-pts":                        {RFC(9989, "4.7"), RFC(7489, "6.3")},
	"dmarc.issue.p-quarantine-is-better-than":             {RFC(9989, "4.7"), RFC(7489, "6.3")},
	"dmarc.issue.p-quarantine-is-better-than-2a4d":        {RFC(9989, "4.7"), RFC(7489, "6.3")},
	"dmarc.issue.sp-none-subdomains-have-no":              {RFC(9989, "4.7"), RFC(9989, "4.10.1"), RFC(7489, "6.3")},
	"dmarc.issue.sp-quarantine-protects-subdomains-while": {RFC(9989, "4.7"), RFC(9989, "4.10.1"), RFC(7489, "6.3")},
	"dmarc.issue.sp-reject-protects-subdomains-p":         {RFC(9989, "4.7"), RFC(9989, "4.10.1"), RFC(7489, "6.3")},
	"dmarc.issue.no-rua-reporting-address-you":            {RFC(9989, "4.7"), RFC(9989, "5.1.3"), RFC(7489, "6.3")},
	"dmarc.issue.no-dmarc-spoofing-protection-is":         {RFC(9989, "5.1.4")},

	// DKIM: RFC 8301 3.2 key sizes, RFC 6376 3.1 selectors, 3.6.1 key record,
	// 3.6.2.1 the _domainkey namespace.
	"dkim.issue.rsa-floor":                             {RFC(8301, "3.2")},
	"dkim.issue.rsa-recommend":                         {RFC(8301, "3.2")},
	"dkim.issue.rsa-decode":                            {RFC(6376, "3.6.1")},
	"dkim.issue.no-common-dkim-selectors-published":    {RFC(6376, "3.1")},
	"dkim.issue.domainkey-does-not-exist-no":           {RFC(6376, "3.6.2.1")},
	"dkim.issue.domainkey-empty-non-terminal-suggests": {RFC(6376, "3.1"), RFC(6376, "3.6.2.1")},
	"dkim.message.no-dkim-subtree-under-domainkey":     {RFC(6376, "3.6.2.1")},
	"dkim.message.dkim-subtree-present-but-no":         {RFC(6376, "3.1"), RFC(6376, "3.6.2.1")},

	// MTA-STS (RFC 8461): 3.1 TXT record, 3.3 HTTPS policy fetch,
	// 4.2 recipient certificate validation, 5 policy application.
	"mtasts.message.no-mta-sts-dns-advertisement":  {RFC(8461, "3.1")},
	"mtasts.issue.not-advertised":                  {RFC(8461, "3.1")},
	"mtasts.issue.mta-sts-not-advertised-in":       {RFC(8461, "3.1")},
	"mtasts.issue.fetch":                           {RFC(8461, "3.3")},
	"mtasts.issue.dns-advertises-mta-sts-but":      {RFC(8461, "3.3")},
	"mtasts.message.mta-sts-advertised-but-policy": {RFC(8461, "3.3")},
	"mtasts.message.mx-tls-refuse":                 {RFC(8461, "4.2"), RFC(8461, "5")},
	"mtasts.message.mx-tls-would-refuse":           {RFC(8461, "5")},
	"mtasts.issue.mx-tls-fix":                      {RFC(8461, "4.2"), RFC(8461, "5")},
	"mtasts.issue.mx-cert-expires-soon":            {RFC(8461, "4.2")},

	// TLS-RPT (RFC 8460): 3 reporting policy record with the rua directive.
	"tlsrpt.message.advertised":             {RFC(8460, "3")},
	"tlsrpt.message.no-tls-rpt-record-smtp": {RFC(8460, "3")},

	// DANE (RFC 7672): 2.1.1 security-aware resolver, 2.2 TLS discovery,
	// 2.2.3 TLSA lookup, 3.1.3 usages PKIX-TA(0) and PKIX-EE(1).
	"dane.issue.tlsa-records-without-dnssec-validation": {RFC(7672, "2.1.1")},
	"dane.message.dane-tlsa-advertised-but-dnssec":      {RFC(7672, "2.1.1")},
	"dane.message.dane-tlsa-published-for-all":          {RFC(7672, "2.2.3")},
	"dane.message.no-dane-tlsa-records-found":           {RFC(7672, "2.2.3")},
	"dane.issue.pkix-usage-unused":                      {RFC(7672, "3.1.3")},
	"dane.issue.live-tlsa-mismatch":                     {RFC(7672, "3.2")},
	"dane.message.live-refuse":                          {RFC(7672, "2.2.3"), RFC(7672, "3.2")},

	// DNSSEC: RFC 4034 5 the DS record, RFC 9906 2 deprecation of ECC-GOST and
	// GOST R 34.11-94, RFC 8624 3.1 DNSKEY algorithm requirements (RFC 9904
	// obsoleted it and moved the table to the IANA registry).
	"dnssec.issue.no-ds-record-domain-is":              {RFC(4034, "5")},
	"dnssec.issue.gost-only":                           {RFC(9906, "2")},
	"dnssec.issue.alg-ecc-gost":                        {RFC(9906, "2")},
	"dnssec.issue.digest-gost":                         {RFC(9906, "2")},
	"dnssec.issue.dnssec-algorithm-rsasha1-nsec3-sha1": {RFC(8624, "3.1"), RFC(9904, "")},

	// Null MX (RFC 7505) 3, and RFC 5321 5.1 for the implicit MX fallback.
	"nullmx.message.valid-null-mx-rfc-7505":  {RFC(7505, "3")},
	"nullmx.issue.option-1-no-email-planned": {RFC(7505, "3")},
	"nullmx.issue.no-mx-is-published-so":     {RFC(5321, "5.1")},
}
