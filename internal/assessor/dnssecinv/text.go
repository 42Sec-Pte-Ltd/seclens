package dnssecinv

// Messages and findings. Every sentence here is registered with a code in
// internal/report/copyref_dnssecdetail.go; keep the two in step.
const (
	msgGated          = "skipped (input gated)"
	msgNoResolver     = "skipped (no resolver)"
	msgUnsigned       = "Zone is not DNSSEC-signed"
	msgLookupFailed   = "DNSKEY lookup failed"
	msgDSLookupFailed = "DS lookup failed"
	msgNoKeys         = "DS published but no DNSKEY obtained"
	msgSound          = "DNSSEC keys and denial parameters look sound"
	msgWarn           = "DNSSEC inventory has items to review"
	msgFail           = "DS record matches no published DNSKEY"
	findDSMismatch    = "No DS record at the parent matches a published DNSKEY, so validating resolvers will fail to validate the zone."
	findNotChained    = "DNSKEY records are published but the parent has no DS record, so validating resolvers treat the zone as unsigned."
	findNSEC3Iter     = "NSEC3PARAM sets %d hash iterations; RFC 9276 section 3.1 requires an iterations count of 0 when NSEC3 is used."
	findNSEC3Salt     = "NSEC3PARAM uses a %d-byte salt; RFC 9276 section 3.1 says operators should not use a salt."
	findNSEC3HashAlg  = "NSEC3PARAM names hash algorithm %d, but RFC 5155 defines only algorithm 1 (SHA-1)."
	findNSEC3Malform  = "An NSEC3PARAM record could not be parsed."
	findRSASmall      = "DNSKEY with key tag %d is an RSA key of %d bits, below 1024 bits."
	findMalformedKeys = "%d DNSKEY record(s) could not be parsed and were skipped."
	findKeysCapped    = "The DNSKEY RRset has more than 32 keys; only the first 32 are listed."
	findRevoked       = "DNSKEY with key tag %d has the REVOKE bit set but is still published."
	findCDSDelete     = "CDS publishes the delete signal (algorithm 0), which asks the parent to remove the DS records."
	findCDNSKEYDelete = "CDNSKEY publishes the delete signal (algorithm 0), which asks the parent to remove the DS records."
	findCDSPublished  = "CDS or CDNSKEY records are published, which signal automated DS maintenance."
)
