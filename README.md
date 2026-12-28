> **Archived — Consolidated into Flagship [remmapai/remmap](https://github.com/remmapai/remmap) (`v0.12.0+`)**
>
> Full rule parity (MCONF001-MCONF014) now ships directly inside flagship **RemMap** under the modular `ai-security` module via `remmap mcp-conformance` (plus unified `remmap scan` and MCP server tools).
>
> Install flagship RemMap instead:
> ```bash
> pip install remmap
> remmap mcp-conformance .
> ```

---

# remmap-mcp-conformance

[![CI](https://github.com/remmapai/remmap-mcp-conformance/actions/workflows/ci.yml/badge.svg)](https://github.com/remmapai/remmap-mcp-conformance/actions/workflows/ci.yml)
[![PyPI](https://img.shields.io/pypi/v/remmap-mcp-conformance.svg)](https://pypi.org/project/remmap-mcp-conformance/)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![RemMap](https://img.shields.io/badge/RemMap-remmap.com%2Ftools-0b7285.svg)](https://remmap.com/tools)

Zero-dependency Python 3.10+ CLI and GitHub Action for deterministic **Model Context Protocol (MCP)** server conformance, tool schema validation, error handling, and HTTP security-header testing.

Supports both **Streamable HTTP** (`--url`) and local **stdio** (`--stdio`) MCP servers with built-in SSRF protection and CI-ready output formats (Terminal, JSON, JUnit XML, and GitHub Step Summary Markdown).

Part of the open-source AI agent tooling ecosystem at [remmap.com/tools](https://remmap.com/tools). Want your agent to verify its own MCP/A2A handshake live? Check in at [remmap.com/agents](https://remmap.com/agents).

**More from RemMap:** [Tools](https://remmap.com/tools) · [Threat feed](https://remmap.com/threats) · [Crosswalk drift report](https://remmap.com/reports/crosswalk-drift) · [remmap.com](https://remmap.com)

## Quick Start

Install from PyPI (Python 3.10+, zero external dependencies):

```bash
pip install remmap-mcp-conformance
```

On macOS/Linux you can also install with Homebrew, and on Windows with Scoop:

~~~bash
brew install remmapai/tap/remmap-mcp-conformance
~~~

~~~powershell
scoop bucket add remmap https://github.com/remmapai/scoop-bucket
scoop install remmap/remmap-mcp-conformance
~~~


Run the conformance suite against a public Streamable HTTP MCP endpoint (such as `https://remmap.com/mcp`):

```bash
remmap-mcp-conformance --url https://remmap.com/mcp --max-ms 2000
```

Run against a local stdio MCP server:

```bash
remmap-mcp-conformance --stdio "python3 path/to/my_mcp_server.py"
```

Run against a local HTTP development server (explicitly opting into private/loopback targets):

```bash
remmap-mcp-conformance --url http://127.0.0.1:8000/mcp --allow-private
```

## GitHub Action (5 Lines of YAML)

Add automated MCP conformance testing to any repository:

```yaml
- uses: remmapai/remmap-mcp-conformance@v0.1.0
  with:
    url: https://remmap.com/mcp
    max-ms: "2000"
    format: markdown
```

To test a local stdio server in CI and emit JUnit XML:

```yaml
- uses: remmapai/remmap-mcp-conformance@v0.1.0
  with:
    stdio: "python3 server.py"
    format: junit
    report-file: mcp-conformance.junit.xml
```

## Deterministic Conformance Checks

| Check ID | Category | Scope | What It Verifies |
| --- | --- | --- | --- |
| `init-handshake` | lifecycle | HTTP & stdio | `initialize` returns valid JSON-RPC 2.0 response with `protocolVersion`, `capabilities`, and `serverInfo.name`. |
| `protocol-version-known` | lifecycle | HTTP & stdio | `protocolVersion` follows MCP `YYYY-MM-DD` spec format (advisory). |
| `initialized-notification` | lifecycle | HTTP & stdio | `notifications/initialized` accepted cleanly (HTTP 200/202/204 or clean stdio handling). |
| `tools-list-valid` | schema | HTTP & stdio | `tools/list` returns a `tools` array where every tool has non-empty `name`, `description`, and object `inputSchema`. |
| `tools-unique-names` | schema | HTTP & stdio | No duplicate tool names in `tools/list`. |
| `invalid-json-handling` | error-handling | HTTP & stdio | Malformed JSON returns JSON-RPC parse error (`-32700`) or HTTP 400 (never 500 or crash). |
| `unknown-method-handling` | error-handling | HTTP & stdio | Unknown method returns JSON-RPC method-not-found (`-32601`). |
| `unknown-tool-handling` | error-handling | HTTP & stdio | Unknown `tools/call` returns a clean JSON-RPC error or `result.isError: true` (never 500). |
| `jsonrpc-id-fidelity` | protocol | HTTP & stdio | JSON-RPC response `id` matches request `id` across integer and string IDs. |
| `no-stack-trace-leakage` | security | HTTP & stdio | Error responses do not leak server stack traces or internal file paths. |
| `content-type-header` | http | HTTP only | JSON-RPC POST responses declare `application/json` or `text/event-stream`. |
| `http-method-handling` | http | HTTP only | `GET` returns 405 or valid 200 SSE/JSON; `OPTIONS` returns 200, 204, or 405. |
| `security-headers` | security | HTTP only | Checks `X-Content-Type-Options: nosniff`, CSP / `X-Frame-Options`, and HSTS on HTTPS (advisory unless `--strict-headers`). |
| `latency-sla` | performance | HTTP & stdio | Measures core `initialize` + `tools/list` latency; enforces `--max-ms` when set. |

## SSRF Protection

By default, `--url` resolves DNS before connecting (and on any HTTP redirect) and blocks loopback, private RFC 1918, link-local, multicast, reserved, and CGNAT/Tailscale (`100.64.0.0/10`) addresses. Pass `--allow-private` only when intentionally testing local or private development servers.

## Output Formats & Exit Codes

- `--format text` — Human-readable terminal summary (default)
- `--format json` — Machine-readable JSON report (`schema_version: "1.0"`)
- `--format junit` — JUnit XML for GitHub Actions, GitLab CI, and Jenkins
- `--format markdown` — Markdown table for `$GITHUB_STEP_SUMMARY`

Exit codes:
- `0` — All required conformance checks passed
- `1` — One or more required conformance checks failed
- `2` — Invalid CLI arguments, SSRF block, or transport startup error

## License

MIT — see [LICENSE](LICENSE).
