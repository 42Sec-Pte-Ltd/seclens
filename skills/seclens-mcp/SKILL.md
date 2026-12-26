---
name: seclens-mcp
description: Check a domain's email security with the SecLens.ONE MCP server. Use when the user asks whether someone can send email as a domain, wants a SecLens score or report, asks which SPF, DKIM, DMARC, MTA-STS, TLS-RPT, DANE or DNSSEC records a domain needs, or wants figures across all domains SecLens has assessed.
license: Apache-2.0
---

# SecLens MCP

Public MCP server at `https://seclens.one/mcp` (Streamable HTTP). No account, no key, no `Authorization` header.

## Tools

| Tool | Arguments | Returns |
|---|---|---|
| `get_result` | `domain` | The latest stored report of one domain |
| `assess_domain` | `domain` | Starts a new check. Returns only a queue confirmation, not the report |
| `get_summary` | `limit` (1 to 500, default 50), `stats_only` | Totals over all assessed domains, and the newest ones with their score |

`domain` is a plain domain name such as `example.com`, without scheme, path or port.

## Check a domain

1. Call `get_result`. If there is a report, look at `Generated` for its age. Use it unless the user wants a fresh one.
2. If the reply is `not_found`, or the report is too old, call `assess_domain`.
3. Wait for `poll_after_ms` from its reply, then call `get_result` until `Generated` is newer than before. A check usually takes a few seconds, 45 at most. Do not start it again while it runs.

Results of `assess_domain` are public. Tell the user before you check a domain they may not want listed.

## Figures across all domains

Call `get_summary` with `stats_only: true`. In `stats`:

- `total` is the number of assessed domains. Use it as the base for percentages.
- `present` counts per protocol the domains that publish a record.
- `effective` counts those where it takes effect: DMARC with `p=quarantine` or `p=reject`, SPF ending in `-all`, a usable DKIM key, an enforced MTA-STS policy that covers the mail servers, DNSSEC that validates.
- `excellent`, `good`, `fair` and `poor` count the bands, `avg` is the mean score.

Ignore the older `...Count` fields per protocol, they mix both meanings. The figures cover domains that someone checked, not a sample of the internet.

## Errors

Tool errors come with HTTP 200 and `isError: true`:

- JSON text with `"error": "not_found"`: no report yet, or the check still runs.
- Plain text `Invalid domain`: send the plain domain name.

On HTTP 429, wait and try again.

## Read a report

Give the score, the profile and the time in `Generated`, then the checks that matter.

- `Score` is 0 to 100. `band` is Excellent from 90, Good from 70, Fair from 40, else Poor. Both are missing when the domain does not exist (`status: nxdomain`) or a check could not be measured (`status: incomplete`). Say that instead of giving a score.
- Each check has `Status` (`pass`, `info`, `warn`, `fail`), `Message`, `Issues`, `EarnedPoints` and `MaxPoints`. `Status: error` means not measured, not failed.
- `BIMI` and `PostQuantum` are informational and do not change the score.
- `Remediation.packs` holds what to change. An entry of `kind` `dns` is a record (`host`, `type`, `value`), `file` a file to serve (`url`, `value`), `action` a step in words, `guide` background. Pass on a `value` unchanged together with its `note`, and ask the user to check mailbox addresses and SPF includes first. A domain with neither mail server nor null MX gets two packs, one for receiving no mail and one for receiving mail: ask which one fits.
- `dnsTrace` lists the DNS queries. Leave it out unless the user asks how something was measured.

Points per profile:

| `Profile` | Meaning | Points |
|---|---|---|
| `mail` | The domain has a mail server | DMARC 25, SPF 20, MTA-STS 15, DKIM 10, DNSSEC 10, DANE 10, TLS-RPT 10 |
| `null_mx` | The domain declares that it takes no mail (RFC 7505) | DMARC 35, SPF 25, null MX 25, DNSSEC 15 |
| `no_mx` | No mail server and no null MX record | as `null_mx` |

These are the maximum points. They reward enforcement, not the mere presence of a record: DMARC with `p=none` earns none.

Never invent a score, a record or a percentage. If the tool did not return it, say so.

## Without an MCP client

The same call over HTTP:

```http
POST /mcp HTTP/1.1
Host: seclens.one
Content-Type: application/json
Accept: application/json, text/event-stream

{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"get_result","arguments":{"domain":"example.com"}}}
```

The report is the JSON text in `result.content[0].text`.
