# SecLens.ONE email security assessor

Standalone Go CLI for the public email-security checks on [SecLens.ONE](https://seclens.one/).

Scored protocols are SPF, DMARC, DKIM, MTA-STS, TLS-RPT, DANE, and DNSSEC. BIMI is informational and does not change the score. The assessor uses passive DNS and one HTTPS GET to the MTA-STS policy endpoint. It does not send mail.

Protocol logic lives in `internal/assessor/rfc*/` packages. Thin bridge files wire DNS lookups and scoring.

Source is https://github.com/42Sec-Pte-Ltd/seclens.

## Checks

- SPF (RFC 7208). Presence, qualifiers, lookup limits, and common misconfiguration hints.
- DMARC (RFC 7489). Policy, reporting tags, and enforcement.
- DKIM (RFC 6376). Common selector discovery.
- MTA-STS (RFC 8461). DNS advertisement, one HTTPS GET of the policy, and MX matching.
- TLS-RPT (RFC 8460). `_smtp._tls` advertisement and reporting URIs.
- DANE (RFC 7672). TLSA records for discovered MX hosts.
- DNSSEC (RFC 4034 and RFC 4035). DS presence and the DoH AD-bit signal.
- BIMI. Informational only. It does not change the score.
- Null MX (RFC 7505). Detects domains that do not receive mail.

## Collectors

Collectors gather more public evidence about a domain. They are unscored and opt-in. Without `--collect` the report and the DNS traffic are what they were before collectors existed, so bulk studies stay comparable.

| Name | What it gathers | Extra traffic |
| --- | --- | --- |
| `providers` | Mailbox, gateway, sending, reporting and DNS hosting providers recognised from MX, SPF, DKIM, `rua` and NS names. | None. Derived from the report. |
| `mx-hygiene` | Per MX host: IPv4 and IPv6 addresses, aliases, hosts that do not resolve or resolve to private space. | 3 DNS queries per MX host, for at most 10 hosts. |
| `report-destinations` | Where DMARC and TLS-RPT reports go, whether an external DMARC destination authorises the domain (`_report._dmarc`), and whether the destination accepts mail. | One TXT query per external DMARC destination and one MX query per mailbox host, 16 at most. |
| `dnssec-detail` | DNSKEY inventory, DS to DNSKEY linkage with digest check, NSEC3 parameters, CDS and CDNSKEY. | 1 DNS query for an unsigned zone, 4 for a signed one. |
| `caa` | CAA records on the path to the domain (RFC 8659), including `issuemail` (RFC 9495) and `issuevmc`. | One DNS query per name on the path, up to the TLD. |
| `client-access` | SRV records for submission, IMAP, POP3 and JMAP (RFC 6186, RFC 8314). Mail domains only. | 8 DNS queries. |
| `smtp-extensions` | SMTP extensions each probed MX advertises before and after STARTTLS. | One more `EHLO` inside sessions the assessor already opens. |
| `references` | The RFC and section behind each check and finding, under `references` in JSON and at the end of the text report. | None. Adds several kilobytes per report, so leave it out of bulk runs. |

```bash
./seclens assess --collect all example.com
./seclens assess --collect providers,report-destinations --format jsonl --file domains.txt
```

Collectors use passive DNS only. They open no new connection and send no mail. A collector result has a `Status` of `pass`, `warn`, `fail` or `info`, and it never changes the score or the band.

Bulk assessment uses bounded concurrency. Output is text, JSON, or JSONL. JSON DoH resolvers default to Cloudflare. Google and Quad9 are supported.

## MCP Server

[![SecLens.ONE MCP connector](https://glama.ai/mcp/connectors/one.seclens/seclens/badges/score.svg)](https://glama.ai/mcp/connectors/one.seclens/seclens)

Anonymous Streamable HTTP at https://seclens.one/mcp.

Tools are `get_result`, `assess_domain`, and `get_summary`.

Cursor 1-Click Install opens [Add SecLens.ONE](cursor://anysphere.cursor-deeplink/mcp/install?name=seclens&config=eyJ1cmwiOiJodHRwczovL3NlY2xlbnMub25lL21jcCJ9).

`mcp.json`:

```json
{
  "mcpServers": {
    "seclens": {
      "type": "http",
      "url": "https://seclens.one/mcp"
    }
  }
}
```

## Dependencies

Core DNS and HTTP use the Go standard library. One module dependency handles internationalized domain names.

- [`golang.org/x/net/idna`](https://pkg.go.dev/golang.org/x/net/idna) handles punycode and IDNA for MTA-STS MX host matching.

Run `go list -m all` after `go mod download` to inspect the module graph.

## Build

```bash
go build -o seclens ./cmd/seclens
```

## Assess

```bash
./seclens assess cloudflare.com
./seclens assess --format jsonl example.com google.com
cat domains.txt | ./seclens assess --stdin --concurrency 12 --format jsonl > results.jsonl
./seclens assess --file domains.txt --resolver google,cloudflare
```

Resolver flag values are `cloudflare`, `google`, and `quad9`. Separate a pool with commas.

## Tests

```bash
go test ./...
```

## Research

The CLI measures the same controls as the SecLens Top-1M studies:

- [October 2026 Top-1M Email Security Study](https://seclens.one/research/2026-10-email-security-top1m/)
- [July 2026 Top-1M Email Security Study](https://seclens.one/research/2026-07-email-security-top1m/)

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
