"""Command-line interface for remmap-mcp-conformance."""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

from . import __version__
from .checks import run_conformance
from .report import render_report
from .ssrf import SSRFError
from .transport import HttpTransport, StdioTransport


def parse_headers(raw_headers: list[str], auth_token: str | None) -> dict[str, str]:
    """Parse 'Name: Value' header strings, supporting env:VAR_NAME indirection."""
    parsed: dict[str, str] = {}
    for item in raw_headers:
        if ":" not in item:
            raise ValueError(f"Invalid header '{item}' (expected 'Name: Value').")
        name, val = item.split(":", 1)
        name = name.strip()
        val = val.strip()
        if not name:
            raise ValueError(f"Empty header name in '{item}'.")
        if val.startswith("env:"):
            env_name = val[4:].strip()
            env_val = os.environ.get(env_name, "")
            if not env_val:
                raise ValueError(f"Environment variable '{env_name}' for header '{name}' is not set.")
            val = env_val
        parsed[name] = val
    token = auth_token or os.environ.get("REMMAP_MCP_TOKEN")
    if token and "authorization" not in {k.lower() for k in parsed}:
        parsed["Authorization"] = token if token.lower().startswith("bearer ") else f"Bearer {token}"
    return parsed


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="remmap-mcp-conformance",
        description="Deterministic MCP server conformance, schema, and security-header test suite (Streamable HTTP & stdio).",
    )
    target = parser.add_mutually_exclusive_group(required=True)
    target.add_argument("--url", help="Streamable HTTP MCP server endpoint URL (http or https).")
    target.add_argument("--stdio", help="Command string to launch a local stdio MCP server.")

    parser.add_argument(
        "--allow-private",
        action="store_true",
        help="Allow private, loopback, link-local, and Tailscale (100.64.0.0/10) IPs for --url.",
    )
    parser.add_argument(
        "--max-ms",
        type=float,
        default=None,
        help="Fail the latency-sla check if core handshake + tools/list exceeds this many milliseconds.",
    )
    parser.add_argument(
        "--timeout-ms",
        type=int,
        default=10000,
        help="Per-request timeout in milliseconds (default: 10000).",
    )
    parser.add_argument(
        "-H",
        "--header",
        action="append",
        default=[],
        help="Extra HTTP header as 'Name: Value' (repeatable; value may be 'env:VAR_NAME').",
    )
    parser.add_argument(
        "--auth-token",
        default=None,
        help="Optional Bearer token for HTTP Authorization header (or set REMMAP_MCP_TOKEN).",
    )
    parser.add_argument(
        "--strict-headers",
        action="store_true",
        help="Treat missing recommended HTTP security headers as required conformance failures.",
    )
    parser.add_argument(
        "--format",
        choices=("text", "json", "junit", "markdown"),
        default="text",
        help="Output format (default: text).",
    )
    parser.add_argument(
        "--output",
        default=None,
        help="Optional file path to write the rendered report.",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.max_ms is not None and args.max_ms <= 0:
        print("Error: --max-ms must be positive.", file=sys.stderr)
        return 2
    if args.timeout_ms <= 0:
        print("Error: --timeout-ms must be positive.", file=sys.stderr)
        return 2

    transport: HttpTransport | StdioTransport | None = None
    try:
        if args.url:
            headers = parse_headers(args.header, args.auth_token)
            transport = HttpTransport(
                args.url,
                timeout_ms=args.timeout_ms,
                allow_private=args.allow_private,
                headers=headers,
            )
            target_label = args.url
        else:
            transport = StdioTransport(args.stdio, timeout_ms=args.timeout_ms)
            target_label = args.stdio

        report = run_conformance(
            transport,
            target_label=target_label,
            max_ms=args.max_ms,
            strict_headers=args.strict_headers,
        )
    except SSRFError as exc:
        print(f"SSRF protection blocked target: {exc}", file=sys.stderr)
        return 2
    except Exception as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
    finally:
        if transport is not None:
            transport.close()

    rendered = render_report(report, args.format)
    if args.output:
        out_path = Path(args.output)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(rendered, encoding="utf-8")
    sys.stdout.write(rendered)
    return 0 if report.conformant else 1
