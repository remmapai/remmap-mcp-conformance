"""Mock Streamable HTTP and stdio MCP server for unit tests and CI smoke tests."""

from __future__ import annotations

import argparse
import json
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any


def handle_rpc_payload(raw_body: str, mode: str = "compliant") -> tuple[int, dict[str, Any] | str | None]:
    """Process a single JSON-RPC payload and return (http_status, response_body)."""
    try:
        msg = json.loads(raw_body)
    except json.JSONDecodeError:
        if mode == "broken":
            return 500, 'Traceback (most recent call last):\n  File "/Users/dev/server.py", line 42\nValueError: bad json'
        return 400, {
            "jsonrpc": "2.0",
            "id": None,
            "error": {"code": -32700, "message": "Parse error"},
        }

    if not isinstance(msg, dict):
        return 400, {
            "jsonrpc": "2.0",
            "id": None,
            "error": {"code": -32600, "message": "Invalid Request"},
        }

    method = msg.get("method")
    req_id = msg.get("id")

    if method == "notifications/initialized":
        if mode == "broken":
            return 500, {"jsonrpc": "2.0", "error": {"code": -32000, "message": "broken"}}
        return 204, None

    if method == "initialize":
        if mode == "broken":
            return 200, {"jsonrpc": "2.0", "id": "wrong-id", "result": {"capabilities": {}}}
        return 200, {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": "2025-03-26",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "mock-mcp-server", "version": "1.0.0"},
            },
        }

    if method == "tools/list":
        if mode == "broken":
            return 200, {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "tools": [
                        {"name": "dup_tool", "description": "", "inputSchema": {"type": "string"}},
                        {"name": "dup_tool", "description": "Duplicate tool", "inputSchema": {"type": "object"}},
                    ]
                },
            }
        return 200, {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "tools": [
                    {
                        "name": "echo",
                        "description": "Echo input text back to caller.",
                        "inputSchema": {
                            "type": "object",
                            "properties": {"text": {"type": "string"}},
                            "required": ["text"],
                        },
                    },
                    {
                        "name": "ping",
                        "description": "Health check ping tool.",
                        "inputSchema": {"type": "object", "properties": {}},
                    },
                ]
            },
        }

    if method == "tools/call":
        params = msg.get("params") or {}
        tool_name = params.get("name")
        if mode == "broken":
            return 500, "Traceback (most recent call last):\nRuntimeError: unknown tool crash"
        if tool_name == "echo":
            return 200, {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {"content": [{"type": "text", "text": str(params.get("arguments", {}).get("text", ""))}]},
            }
        return 200, {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {"isError": True, "content": [{"type": "text", "text": f"Unknown tool: {tool_name}"}]},
        }

    if mode == "broken":
        return 200, {"jsonrpc": "2.0", "id": req_id, "result": {"ok": True}}

    return 404, {
        "jsonrpc": "2.0",
        "id": req_id,
        "error": {"code": -32601, "message": f"Method not found: {method}"},
    }


def make_http_handler(mode: str = "compliant", *, sse: bool = False, sec_headers: bool = True):
    class MockMCPHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return None

        def _send_sec_headers(self) -> None:
            if sec_headers:
                self.send_header("X-Content-Type-Options", "nosniff")
                self.send_header("Content-Security-Policy", "default-src 'none'")

        def do_OPTIONS(self) -> None:  # noqa: N802
            self.send_response(204 if mode != "broken" else 500)
            self._send_sec_headers()
            self.end_headers()

        def do_GET(self) -> None:  # noqa: N802
            if mode == "broken":
                self.send_response(500)
                self.end_headers()
                return
            self.send_response(405)
            self.send_header("Content-Type", "application/json")
            self._send_sec_headers()
            self.end_headers()
            self.wfile.write(b'{"error":"method_not_allowed"}')

        def do_POST(self) -> None:  # noqa: N802
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length).decode("utf-8", errors="replace")
            status, payload = handle_rpc_payload(raw, mode=mode)
            self.send_response(status)
            self._send_sec_headers()
            if payload is None:
                self.end_headers()
                return
            if isinstance(payload, str):
                self.send_header("Content-Type", "text/plain")
                encoded = payload.encode("utf-8")
            elif sse and status == 200:
                self.send_header("Content-Type", "text/event-stream")
                self.send_header("Mcp-Session-Id", "mock-session-123")
                encoded = f"event: message\ndata: {json.dumps(payload)}\n\n".encode("utf-8")
            else:
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Mcp-Session-Id", "mock-session-123")
                encoded = json.dumps(payload).encode("utf-8")
            self.send_header("Content-Length", str(len(encoded)))
            self.end_headers()
            self.wfile.write(encoded)

    return MockMCPHandler


def run_stdio_server(mode: str = "compliant") -> None:
    for line in sys.stdin:
        text = line.strip()
        if not text:
            continue
        _status, payload = handle_rpc_payload(text, mode=mode)
        if payload is None:
            continue
        if isinstance(payload, str):
            sys.stdout.write(payload.replace("\n", " ") + "\n")
        else:
            sys.stdout.write(json.dumps(payload) + "\n")
        sys.stdout.flush()


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--port", type=int, default=8766)
    parser.add_argument("--mode", choices=("compliant", "broken"), default="compliant")
    parser.add_argument("--stdio", action="store_true")
    parser.add_argument("--sse", action="store_true")
    args = parser.parse_args()

    if args.stdio:
        run_stdio_server(mode=args.mode)
        return 0

    server = ThreadingHTTPServer(("127.0.0.1", args.port), make_http_handler(args.mode, sse=args.sse))
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
