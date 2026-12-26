# Install the SecLens.ONE MCP server

Public Streamable HTTP server. No account, no key, no `Authorization` header.

URL: `https://seclens.one/mcp`

Tools: `get_result`, `assess_domain`, `get_summary`.

## Any client with an `mcpServers` file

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

## Claude Code

Server only:

```bash
claude mcp add --transport http seclens https://seclens.one/mcp
```

Server and skill:

```bash
claude plugin marketplace add 42Sec-Pte-Ltd/seclens
claude plugin install seclens-mcp@seclens
```

Inside a session, `/plugin install seclens-mcp --marketplace 42Sec-Pte-Ltd/seclens` does both.

## Codex

```bash
codex mcp add seclens --url https://seclens.one/mcp
```

## Gemini CLI

```bash
gemini extensions install https://github.com/42Sec-Pte-Ltd/seclens
```

## Check

Ask for the stored report of `example.com`. The client should call `get_result` and return a score.
