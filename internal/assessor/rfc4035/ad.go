package rfc4035

import "context"

const qtypeTXT uint16 = 16

// ProbeAD performs a lightweight lookup and returns the resolver AD bit from DoH metadata.
// TXT is tried first. DS is the fallback when the TXT query got no response
// (transport error) or NXDOMAIN, which carries no AD metadata.
//
// failure is set when no probe completed: it is the RCODE name or the transport
// error text of the last query tried. ad is then false because the AD state is
// unknown, not because the resolver left the bit unset.
//
// A TXT response with a failure RCODE does not fall back to DS. A validating
// resolver answers SERVFAIL when validation of the zone fails, and the DS RRset
// is signed by the parent, so its AD bit says nothing about the zone itself.
func ProbeAD(ctx context.Context, domain string, dns DNS) (ad bool, unavailable bool, failure string) {
	txt, txtErr := dns.LookupRRWithMeta(ctx, domain, qtypeTXT)
	if txtErr == nil {
		if txt.ADUnavailable {
			return false, true, ""
		}
		if _, _, failed := probeAnswer(txt, nil); failed {
			return false, false, lookupFailureReason(txt, nil)
		}
		if txt.Status != rcodeNXDOMAIN {
			return txt.AD, false, ""
		}
	}
	ds, dsErr := dns.LookupRRWithMeta(ctx, domain, qtypeDS)
	if dsErr == nil && ds.ADUnavailable {
		return false, true, ""
	}
	_, _, dsFailed := probeAnswer(ds, dsErr)
	if !dsFailed && ds.Status != rcodeNXDOMAIN {
		return ds.AD, false, ""
	}
	if txtErr == nil || !dsFailed {
		// At least one probe completed with NXDOMAIN: an answer without the AD bit.
		return false, false, ""
	}
	return false, false, lookupFailureReason(ds, dsErr)
}
