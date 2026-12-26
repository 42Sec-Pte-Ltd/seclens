# SecLens.ONE email security assessor

Standalone Go CLI for the public email-security checks on [SecLens.ONE](https://seclens.one/).

Scored protocols are SPF, DMARC, DKIM, MTA-STS, TLS-RPT, DANE, and DNSSEC. BIMI and post-quantum key exchange are informational and do not change the score.

Besides DNS lookups, the assessor fetches the MTA-STS policy over HTTPS and, when a BIMI record names them, the logo and the evidence certificate. For the MTA-STS and DANE checks it opens SMTP sessions to MX hosts on port 25 (EHLO, STARTTLS, TLS handshake, QUIT). It does not send mail.

Protocol logic lives in `internal/assessor/rfc*/` packages. Thin bridge files wire DNS lookups and scoring.

Source is https://github.com/42Sec-Pte-Ltd/seclens.

## Checks

- SPF (RFC 7208). Presence, qualifiers, lookup limits, and common misconfiguration hints.
- DMARC (RFC 9989, which obsoletes RFC 7489). DNS tree walk, policy, reporting tags, and enforcement.
- DKIM (RFC 6376). Common selector discovery.
- MTA-STS (RFC 8461). DNS advertisement, one HTTPS GET of the policy, MX matching, and STARTTLS on the MX hosts.
- TLS-RPT (RFC 8460). `_smtp._tls` advertisement and reporting URIs.
- DANE (RFC 7672). TLSA records for discovered MX hosts, compared with the certificate presented over STARTTLS.
- DNSSEC (RFC 4034 and RFC 4035). DS and DNSKEY records and the DoH AD-bit signal.
- BIMI. Informational only. It does not change the score.
- Null MX (RFC 7505). Detects domains that do not receive mail.
- Post-quantum key exchange. Informational only. It reports the TLS group negotiated with the MX hosts and the MTA-STS policy host.

Bulk assessment uses bounded concurrency. Output is text, JSON, or JSONL.

DNS defaults to JSON DoH with `cloudflare,google`: Cloudflare is asked, and Google when Cloudflare fails or is slow, or for a second opinion on a missing record or the DNSSEC AD bit. PTR lookups for probed MX addresses use the system resolver.

## MCP Server

[![SecLens.ONE MCP connector](https://glama.ai/mcp/connectors/one.seclens/seclens/badges/score.svg)](https://glama.ai/mcp/connectors/one.seclens/seclens)

Public Streamable HTTP server at https://seclens.one/mcp. No account, no key.

Tools are `get_result`, `assess_domain`, and `get_summary`. [llms-install.md](llms-install.md) has the commands for Claude Code, Codex and Gemini CLI.

Cursor 1-Click Install opens [Add SecLens.ONE](cursor://anysphere.cursor-deeplink/mcp/install?name=seclens&config=eyJ1cmwiOiJodHRwczovL3NlY2xlbnMub25lL21jcCJ9).

Any client with an `mcpServers` file:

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

Core DNS and HTTP use the Go standard library. One direct module dependency handles internationalized domain names. It brings in `golang.org/x/text` indirectly.

- [`golang.org/x/net/idna`](https://pkg.go.dev/golang.org/x/net/idna) handles punycode and IDNA for MX host names and MTA-STS matching.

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

`--resolver` takes `cloudflare`, `google`, and `quad9` (DoH, separate several with commas, asked in that order), `system` for the system's DNS server, or `host:port`. `system` and `host:port` do not use the AD bit.

`--no-mta-sts-fetch` checks MTA-STS from DNS only and marks the policy as not fetched.

`--dns-trace` adds the raw responses of the DoH providers to JSON and JSONL output (`dnsTrace` field).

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
