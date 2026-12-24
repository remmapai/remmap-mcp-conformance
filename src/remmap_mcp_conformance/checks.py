"""Deterministic MCP server conformance checks."""

from __future__ import annotations

import re
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlparse

from . import __version__
from .transport import HttpTransport, StdioTransport

PROTOCOL_VERSION_RE = re.compile(r"^20\d{2}-\d{2}-\d{2}$")
KNOWN_PROTOCOL_VERSIONS = frozenset({
    "2024-11-05",
    "2025-03-26",
    "2025-06-18",
    "2025-11-25",
})

STACK_TRACE_PATTERNS = [
    re.compile(r"Traceback \(most recent call last\):", re.IGNORECASE),
    re.compile(r"\bat\s+[A-Za-z0-9_$.<>]+\s*\([^)]+:\d+:\d+\)"),
    re.compile(r"Exception in thread\s+"),
    re.compile(r"panic:\s+runtime error", re.IGNORECASE),
    re.compile(r'File "(?:/Users/|/home/|/var/|/opt/|C:\\)[^"]+", line \d+'),
    re.compile(r"\b(?:NullPointerException|ReferenceError|TypeError|SyntaxError)\b.*:\d+"),
]


@dataclass
class CheckResult:
    """Single conformance check outcome."""

    id: str
    name: str
    category: str
    status: str  # "pass" | "fail" | "warn" | "skip"
    required: bool
    duration_ms: float
    detail: str
    evidence: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "name": self.name,
            "category": self.category,
            "status": self.status,
            "required": self.required,
            "duration_ms": round(self.duration_ms, 2),
            "detail": self.detail,
            "evidence": self.evidence,
        }


@dataclass
class ConformanceReport:
    """Aggregated conformance report for an MCP server."""

    target: str
    transport: str
    started_at: str
    total_ms: float
    protocol_version: str | None = None
    server_name: str | None = None
    server_version: str | None = None
    tool_count: int | None = None
    checks: list[CheckResult] = field(default_factory=list)

    @property
    def passed_count(self) -> int:
        return sum(1 for c in self.checks if c.status == "pass")

    @property
    def failed_count(self) -> int:
        return sum(1 for c in self.checks if c.status == "fail")

    @property
    def required_failed_count(self) -> int:
        return sum(1 for c in self.checks if c.required and c.status == "fail")

    @property
    def warned_count(self) -> int:
        return sum(1 for c in self.checks if c.status == "warn")

    @property
    def skipped_count(self) -> int:
        return sum(1 for c in self.checks if c.status == "skip")

    @property
    def conformant(self) -> bool:
        return self.required_failed_count == 0

    @property
    def status(self) -> str:
        if not self.conformant:
            return "fail"
        if self.warned_count > 0:
            return "pass-with-warnings"
        return "pass"

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": "1.0",
            "tool": "remmap-mcp-conformance",
            "tool_version": __version__,
            "target": self.target,
            "transport": self.transport,
            "started_at": self.started_at,
            "total_ms": round(self.total_ms, 2),
            "status": self.status,
            "conformant": self.conformant,
            "server": {
                "name": self.server_name,
                "version": self.server_version,
                "protocol_version": self.protocol_version,
                "tool_count": self.tool_count,
            },
            "summary": {
                "total": len(self.checks),
                "passed": self.passed_count,
                "failed": self.failed_count,
                "required_failed": self.required_failed_count,
                "warned": self.warned_count,
                "skipped": self.skipped_count,
            },
            "checks": [c.to_dict() for c in self.checks],
        }


def _find_stack_trace(text: str) -> str | None:
    for pat in STACK_TRACE_PATTERNS:
        m = pat.search(text)
        if m:
            return m.group(0)[:120]
    return None


def _snippet(text: str, limit: int = 180) -> str:
    clean = " ".join(text.split())
    return clean[:limit] + ("..." if len(clean) > limit else "")


def run_conformance(
    transport: HttpTransport | StdioTransport,
    *,
    target_label: str,
    max_ms: float | None = None,
    strict_headers: bool = False,
) -> ConformanceReport:
    """Run the full deterministic MCP conformance suite against a transport."""
    started_at = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
    suite_t0 = time.perf_counter()
    checks: list[CheckResult] = []
    error_bodies: list[tuple[str, str]] = []
    id_mismatches: list[str] = []
    checked_ids = 0
    content_type_samples: list[tuple[str, str]] = []

    protocol_version: str | None = None
    server_name: str | None = None
    server_version: str | None = None
    tool_count: int | None = None

    # 1. initialize handshake
    init_id = 1
    init_resp = transport.send_rpc(
        {
            "jsonrpc": "2.0",
            "id": init_id,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-03-26",
                "capabilities": {},
                "clientInfo": {"name": "remmap-mcp-conformance", "version": __version__},
            },
        }
    )
    if init_resp.error:
        checks.append(
            CheckResult(
                id="init-handshake",
                name="Initialize handshake",
                category="lifecycle",
                status="fail",
                required=True,
                duration_ms=init_resp.elapsed_ms,
                detail=f"Transport error during initialize: {init_resp.error}",
            )
        )
    else:
        body = init_resp.json_body
        if transport.kind == "http":
            content_type_samples.append(("initialize", init_resp.content_type))
        if isinstance(body, dict):
            checked_ids += 1
            if body.get("id") != init_id:
                id_mismatches.append(f"initialize expected id={init_id!r}, got {body.get('id')!r}")
        if (
            isinstance(body, dict)
            and body.get("jsonrpc") == "2.0"
            and isinstance(body.get("result"), dict)
        ):
            res = body["result"]
            pv = res.get("protocolVersion")
            caps = res.get("capabilities")
            sinfo = res.get("serverInfo")
            missing: list[str] = []
            if not isinstance(pv, str) or not pv.strip():
                missing.append("protocolVersion")
            else:
                protocol_version = pv.strip()
            if not isinstance(caps, dict):
                missing.append("capabilities")
            if not isinstance(sinfo, dict) or not isinstance(sinfo.get("name"), str) or not sinfo["name"].strip():
                missing.append("serverInfo.name")
            else:
                server_name = sinfo["name"].strip()
                if isinstance(sinfo.get("version"), str):
                    server_version = sinfo["version"].strip()
            if missing:
                checks.append(
                    CheckResult(
                        id="init-handshake",
                        name="Initialize handshake",
                        category="lifecycle",
                        status="fail",
                        required=True,
                        duration_ms=init_resp.elapsed_ms,
                        detail=f"initialize result missing required fields: {', '.join(missing)}",
                        evidence=_snippet(init_resp.raw_body),
                    )
                )
            else:
                checks.append(
                    CheckResult(
                        id="init-handshake",
                        name="Initialize handshake",
                        category="lifecycle",
                        status="pass",
                        required=True,
                        duration_ms=init_resp.elapsed_ms,
                        detail=f"Valid JSON-RPC 2.0 initialize response (server={server_name}, protocol={protocol_version})",
                    )
                )
        else:
            checks.append(
                CheckResult(
                    id="init-handshake",
                    name="Initialize handshake",
                    category="lifecycle",
                    status="fail",
                    required=True,
                    duration_ms=init_resp.elapsed_ms,
                    detail=f"Invalid initialize response (status={init_resp.status})",
                    evidence=_snippet(init_resp.raw_body),
                )
            )

    # 2. protocol version check (advisory)
    if protocol_version is None:
        checks.append(
            CheckResult(
                id="protocol-version-known",
                name="MCP protocol version format",
                category="lifecycle",
                status="skip",
                required=False,
                duration_ms=0.0,
                detail="Skipped because initialize did not return protocolVersion",
            )
        )
    elif protocol_version in KNOWN_PROTOCOL_VERSIONS:
        checks.append(
            CheckResult(
                id="protocol-version-known",
                name="MCP protocol version format",
                category="lifecycle",
                status="pass",
                required=False,
                duration_ms=0.0,
                detail=f"Recognized MCP protocolVersion '{protocol_version}'",
            )
        )
    elif PROTOCOL_VERSION_RE.match(protocol_version):
        checks.append(
            CheckResult(
                id="protocol-version-known",
                name="MCP protocol version format",
                category="lifecycle",
                status="pass",
                required=False,
                duration_ms=0.0,
                detail=f"Valid YYYY-MM-DD protocolVersion '{protocol_version}'",
            )
        )
    else:
        checks.append(
            CheckResult(
                id="protocol-version-known",
                name="MCP protocol version format",
                category="lifecycle",
                status="warn",
                required=False,
                duration_ms=0.0,
                detail=f"Non-standard protocolVersion '{protocol_version}' (expected YYYY-MM-DD)",
            )
        )

    # 3. notifications/initialized
    notif_resp = transport.send_notification(
        {"jsonrpc": "2.0", "method": "notifications/initialized"}
    )
    if notif_resp.error:
        checks.append(
            CheckResult(
                id="initialized-notification",
                name="notifications/initialized accepted",
                category="lifecycle",
                status="fail",
                required=True,
                duration_ms=notif_resp.elapsed_ms,
                detail=f"Notification failed: {notif_resp.error}",
            )
        )
    elif notif_resp.status in (200, 202, 204):
        has_rpc_err = isinstance(notif_resp.json_body, dict) and "error" in notif_resp.json_body
        if has_rpc_err:
            checks.append(
                CheckResult(
                    id="initialized-notification",
                    name="notifications/initialized accepted",
                    category="lifecycle",
                    status="fail",
                    required=True,
                    duration_ms=notif_resp.elapsed_ms,
                    detail="Server returned a JSON-RPC error for notifications/initialized",
                    evidence=_snippet(notif_resp.raw_body),
                )
            )
        else:
            checks.append(
                CheckResult(
                    id="initialized-notification",
                    name="notifications/initialized accepted",
                    category="lifecycle",
                    status="pass",
                    required=True,
                    duration_ms=notif_resp.elapsed_ms,
                    detail=f"Accepted cleanly (status={notif_resp.status})",
                )
            )
    else:
        checks.append(
            CheckResult(
                id="initialized-notification",
                name="notifications/initialized accepted",
                category="lifecycle",
                status="fail",
                required=True,
                duration_ms=notif_resp.elapsed_ms,
                detail=f"Unexpected status {notif_resp.status} for notifications/initialized (expected 200, 202, or 204)",
                evidence=_snippet(notif_resp.raw_body),
            )
        )

    # 4 & 5. tools/list schema & duplicate name detection
    tools_id = "remmap-tools-list-1"
    tools_resp = transport.send_rpc(
        {"jsonrpc": "2.0", "id": tools_id, "method": "tools/list", "params": {}}
    )
    if tools_resp.error:
        checks.append(
            CheckResult(
                id="tools-list-valid",
                name="tools/list schema validity",
                category="schema",
                status="fail",
                required=True,
                duration_ms=tools_resp.elapsed_ms,
                detail=f"Transport error during tools/list: {tools_resp.error}",
            )
        )
        checks.append(
            CheckResult(
                id="tools-unique-names",
                name="Duplicate tool name detection",
                category="schema",
                status="skip",
                required=True,
                duration_ms=0.0,
                detail="Skipped because tools/list failed",
            )
        )
    else:
        body = tools_resp.json_body
        if transport.kind == "http":
            content_type_samples.append(("tools/list", tools_resp.content_type))
        if isinstance(body, dict):
            checked_ids += 1
            if body.get("id") != tools_id:
                id_mismatches.append(f"tools/list expected id={tools_id!r}, got {body.get('id')!r}")
        if (
            isinstance(body, dict)
            and body.get("jsonrpc") == "2.0"
            and isinstance(body.get("result"), dict)
            and isinstance(body["result"].get("tools"), list)
        ):
            tools_list = body["result"]["tools"]
            tool_count = len(tools_list)
            schema_issues: list[str] = []
            seen_names: dict[str, int] = {}
            for idx, item in enumerate(tools_list):
                if not isinstance(item, dict):
                    schema_issues.append(f"tools[{idx}] is not an object")
                    continue
                name = item.get("name")
                desc = item.get("description")
                schema = item.get("inputSchema")
                if not isinstance(name, str) or not name.strip():
                    schema_issues.append(f"tools[{idx}] missing non-empty name")
                    label = f"tools[{idx}]"
                else:
                    label = name.strip()
                    seen_names[label] = seen_names.get(label, 0) + 1
                if not isinstance(desc, str) or not desc.strip():
                    schema_issues.append(f"{label}: missing non-empty description")
                if not isinstance(schema, dict):
                    schema_issues.append(f"{label}: inputSchema must be an object")
                else:
                    if schema.get("type") != "object":
                        schema_issues.append(f"{label}: inputSchema.type must be 'object' (got {schema.get('type')!r})")
                    if "properties" in schema and not isinstance(schema["properties"], dict):
                        schema_issues.append(f"{label}: inputSchema.properties must be an object")
                    if "required" in schema and not isinstance(schema["required"], list):
                        schema_issues.append(f"{label}: inputSchema.required must be a list")

            if schema_issues:
                checks.append(
                    CheckResult(
                        id="tools-list-valid",
                        name="tools/list schema validity",
                        category="schema",
                        status="fail",
                        required=True,
                        duration_ms=tools_resp.elapsed_ms,
                        detail=f"{len(schema_issues)} tool schema issue(s) across {tool_count} tool(s)",
                        evidence="; ".join(schema_issues[:5]),
                    )
                )
            else:
                checks.append(
                    CheckResult(
                        id="tools-list-valid",
                        name="tools/list schema validity",
                        category="schema",
                        status="pass",
                        required=True,
                        duration_ms=tools_resp.elapsed_ms,
                        detail=f"Validated {tool_count} tool(s) with name, description, and object inputSchema",
                    )
                )

            dupes = sorted(n for n, c in seen_names.items() if c > 1)
            if dupes:
                checks.append(
                    CheckResult(
                        id="tools-unique-names",
                        name="Duplicate tool name detection",
                        category="schema",
                        status="fail",
                        required=True,
                        duration_ms=0.0,
                        detail=f"Duplicate tool name(s) detected: {', '.join(dupes)}",
                    )
                )
            else:
                checks.append(
                    CheckResult(
                        id="tools-unique-names",
                        name="Duplicate tool name detection",
                        category="schema",
                        status="pass",
                        required=True,
                        duration_ms=0.0,
                        detail=f"All {len(seen_names)} tool name(s) are unique",
                    )
                )
        else:
            checks.append(
                CheckResult(
                    id="tools-list-valid",
                    name="tools/list schema validity",
                    category="schema",
                    status="fail",
                    required=True,
                    duration_ms=tools_resp.elapsed_ms,
                    detail=f"Invalid tools/list response (status={tools_resp.status})",
                    evidence=_snippet(tools_resp.raw_body),
                )
            )
            checks.append(
                CheckResult(
                    id="tools-unique-names",
                    name="Duplicate tool name detection",
                    category="schema",
                    status="skip",
                    required=True,
                    duration_ms=0.0,
                    detail="Skipped because tools/list did not return a tools array",
                )
            )

    # 6. Invalid JSON payload handling
    bad_json_resp = transport.send_raw_body("{not-valid-json")
    if bad_json_resp.raw_body:
        error_bodies.append(("invalid-json", bad_json_resp.raw_body))
    if bad_json_resp.error:
        checks.append(
            CheckResult(
                id="invalid-json-handling",
                name="Invalid JSON error handling",
                category="error-handling",
                status="fail",
                required=True,
                duration_ms=bad_json_resp.elapsed_ms,
                detail=f"Server failed on malformed JSON: {bad_json_resp.error}",
            )
        )
    else:
        rpc_code = (
            bad_json_resp.json_body.get("error", {}).get("code")
            if isinstance(bad_json_resp.json_body, dict) and isinstance(bad_json_resp.json_body.get("error"), dict)
            else None
        )
        if rpc_code == -32700 or bad_json_resp.status == 400:
            checks.append(
                CheckResult(
                    id="invalid-json-handling",
                    name="Invalid JSON error handling",
                    category="error-handling",
                    status="pass",
                    required=True,
                    duration_ms=bad_json_resp.elapsed_ms,
                    detail=f"Clean parse error response (status={bad_json_resp.status}, rpc_code={rpc_code})",
                )
            )
        else:
            checks.append(
                CheckResult(
                    id="invalid-json-handling",
                    name="Invalid JSON error handling",
                    category="error-handling",
                    status="fail",
                    required=True,
                    duration_ms=bad_json_resp.elapsed_ms,
                    detail=f"Expected JSON-RPC -32700 or HTTP 400 (got status={bad_json_resp.status}, rpc_code={rpc_code})",
                    evidence=_snippet(bad_json_resp.raw_body),
                )
            )

    # 7. Unknown method handling
    unk_method_id = 4041
    unk_method_resp = transport.send_rpc(
        {"jsonrpc": "2.0", "id": unk_method_id, "method": "remmap/nonexistent_method_check", "params": {}}
    )
    if unk_method_resp.raw_body:
        error_bodies.append(("unknown-method", unk_method_resp.raw_body))
    if unk_method_resp.error:
        checks.append(
            CheckResult(
                id="unknown-method-handling",
                name="Unknown method returns -32601",
                category="error-handling",
                status="fail",
                required=True,
                duration_ms=unk_method_resp.elapsed_ms,
                detail=f"Transport error on unknown method: {unk_method_resp.error}",
            )
        )
    else:
        body = unk_method_resp.json_body
        if isinstance(body, dict) and "id" in body:
            checked_ids += 1
            if body.get("id") != unk_method_id:
                id_mismatches.append(f"unknown-method expected id={unk_method_id!r}, got {body.get('id')!r}")
        rpc_code = (
            body.get("error", {}).get("code")
            if isinstance(body, dict) and isinstance(body.get("error"), dict)
            else None
        )
        if rpc_code == -32601 and (unk_method_resp.status is None or unk_method_resp.status < 500):
            checks.append(
                CheckResult(
                    id="unknown-method-handling",
                    name="Unknown method returns -32601",
                    category="error-handling",
                    status="pass",
                    required=True,
                    duration_ms=unk_method_resp.elapsed_ms,
                    detail=f"Returned JSON-RPC -32601 (status={unk_method_resp.status})",
                )
            )
        else:
            checks.append(
                CheckResult(
                    id="unknown-method-handling",
                    name="Unknown method returns -32601",
                    category="error-handling",
                    status="fail",
                    required=True,
                    duration_ms=unk_method_resp.elapsed_ms,
                    detail=f"Expected JSON-RPC -32601 without 5xx (got status={unk_method_resp.status}, rpc_code={rpc_code})",
                    evidence=_snippet(unk_method_resp.raw_body),
                )
            )

    # 8. Unknown tool call handling
    unk_tool_id = 4042
    unk_tool_resp = transport.send_rpc(
        {
            "jsonrpc": "2.0",
            "id": unk_tool_id,
            "method": "tools/call",
            "params": {"name": "remmap_nonexistent_tool_check", "arguments": {}},
        }
    )
    if unk_tool_resp.raw_body:
        error_bodies.append(("unknown-tool", unk_tool_resp.raw_body))
    if unk_tool_resp.error:
        checks.append(
            CheckResult(
                id="unknown-tool-handling",
                name="Unknown tool call error handling",
                category="error-handling",
                status="fail",
                required=True,
                duration_ms=unk_tool_resp.elapsed_ms,
                detail=f"Transport error on unknown tool call: {unk_tool_resp.error}",
            )
        )
    else:
        body = unk_tool_resp.json_body
        if isinstance(body, dict) and "id" in body:
            checked_ids += 1
            if body.get("id") != unk_tool_id:
                id_mismatches.append(f"unknown-tool expected id={unk_tool_id!r}, got {body.get('id')!r}")
        has_rpc_error = isinstance(body, dict) and isinstance(body.get("error"), dict) and isinstance(body["error"].get("code"), int)
        has_is_error = isinstance(body, dict) and isinstance(body.get("result"), dict) and body["result"].get("isError") is True
        not_5xx = unk_tool_resp.status is None or unk_tool_resp.status < 500
        if not_5xx and (has_rpc_error or has_is_error):
            mode = f"JSON-RPC error {body['error']['code']}" if has_rpc_error else "result.isError=true"
            checks.append(
                CheckResult(
                    id="unknown-tool-handling",
                    name="Unknown tool call error handling",
                    category="error-handling",
                    status="pass",
                    required=True,
                    duration_ms=unk_tool_resp.elapsed_ms,
                    detail=f"Clean error response ({mode}, status={unk_tool_resp.status})",
                )
            )
        else:
            checks.append(
                CheckResult(
                    id="unknown-tool-handling",
                    name="Unknown tool call error handling",
                    category="error-handling",
                    status="fail",
                    required=True,
                    duration_ms=unk_tool_resp.elapsed_ms,
                    detail=f"Expected clean JSON-RPC error or isError=true without 5xx (got status={unk_tool_resp.status})",
                    evidence=_snippet(unk_tool_resp.raw_body),
                )
            )

    # 9. JSON-RPC id echo fidelity
    if checked_ids == 0:
        checks.append(
            CheckResult(
                id="jsonrpc-id-fidelity",
                name="JSON-RPC id echo fidelity",
                category="protocol",
                status="fail",
                required=True,
                duration_ms=0.0,
                detail="No JSON-RPC responses with an id field were received",
            )
        )
    elif id_mismatches:
        checks.append(
            CheckResult(
                id="jsonrpc-id-fidelity",
                name="JSON-RPC id echo fidelity",
                category="protocol",
                status="fail",
                required=True,
                duration_ms=0.0,
                detail=f"{len(id_mismatches)} JSON-RPC id mismatch(es)",
                evidence="; ".join(id_mismatches),
            )
        )
    else:
        checks.append(
            CheckResult(
                id="jsonrpc-id-fidelity",
                name="JSON-RPC id echo fidelity",
                category="protocol",
                status="pass",
                required=True,
                duration_ms=0.0,
                detail=f"All {checked_ids} JSON-RPC response id(s) matched request ids (int & str)",
            )
        )

    # 10. No stack-trace leakage
    leaks: list[str] = []
    for label, raw in error_bodies:
        match = _find_stack_trace(raw)
        if match:
            leaks.append(f"{label}: {match}")
    if leaks:
        checks.append(
            CheckResult(
                id="no-stack-trace-leakage",
                name="No server stack-trace leakage",
                category="security",
                status="fail",
                required=True,
                duration_ms=0.0,
                detail=f"Detected stack trace or internal path in {len(leaks)} error response(s)",
                evidence="; ".join(leaks[:3]),
            )
        )
    else:
        checks.append(
            CheckResult(
                id="no-stack-trace-leakage",
                name="No server stack-trace leakage",
                category="security",
                status="pass",
                required=True,
                duration_ms=0.0,
                detail=f"Checked {len(error_bodies)} error response(s); no stack traces leaked",
            )
        )

    # 11-13. HTTP-only checks
    if isinstance(transport, HttpTransport):
        bad_cts = [
            f"{lbl}={ct!r}"
            for lbl, ct in content_type_samples
            if not ("application/json" in ct.lower() or "text/event-stream" in ct.lower())
        ]
        if not content_type_samples:
            checks.append(
                CheckResult(
                    id="content-type-header",
                    name="HTTP Content-Type header",
                    category="http",
                    status="fail",
                    required=True,
                    duration_ms=0.0,
                    detail="No HTTP POST responses received to inspect Content-Type",
                )
            )
        elif bad_cts:
            checks.append(
                CheckResult(
                    id="content-type-header",
                    name="HTTP Content-Type header",
                    category="http",
                    status="fail",
                    required=True,
                    duration_ms=0.0,
                    detail="Unexpected Content-Type on JSON-RPC response (expected application/json or text/event-stream)",
                    evidence=", ".join(bad_cts),
                )
            )
        else:
            checks.append(
                CheckResult(
                    id="content-type-header",
                    name="HTTP Content-Type header",
                    category="http",
                    status="pass",
                    required=True,
                    duration_ms=0.0,
                    detail=f"Valid Content-Type on {len(content_type_samples)} POST response(s)",
                )
            )

        get_resp = transport.request_raw("GET")
        opt_resp = transport.request_raw("OPTIONS")
        method_ms = get_resp.elapsed_ms + opt_resp.elapsed_ms
        method_issues: list[str] = []
        if get_resp.error:
            method_issues.append(f"GET error: {get_resp.error}")
        elif get_resp.status == 405:
            pass
        elif get_resp.status == 200 and (
            "text/event-stream" in get_resp.content_type.lower()
            or "application/json" in get_resp.content_type.lower()
        ):
            pass
        else:
            method_issues.append(
                f"GET returned status={get_resp.status} content-type={get_resp.content_type!r} (expected 405 or 200 SSE/JSON)"
            )

        if opt_resp.error:
            method_issues.append(f"OPTIONS error: {opt_resp.error}")
        elif opt_resp.status not in (200, 204, 405):
            method_issues.append(f"OPTIONS returned status={opt_resp.status} (expected 200, 204, or 405)")

        if method_issues:
            checks.append(
                CheckResult(
                    id="http-method-handling",
                    name="HTTP GET/OPTIONS method handling",
                    category="http",
                    status="fail",
                    required=True,
                    duration_ms=method_ms,
                    detail="; ".join(method_issues),
                )
            )
        else:
            checks.append(
                CheckResult(
                    id="http-method-handling",
                    name="HTTP GET/OPTIONS method handling",
                    category="http",
                    status="pass",
                    required=True,
                    duration_ms=method_ms,
                    detail=f"GET={get_resp.status}, OPTIONS={opt_resp.status}",
                )
            )

        hdrs = init_resp.headers
        missing_sec: list[str] = []
        if hdrs.get("x-content-type-options", "").lower() != "nosniff":
            missing_sec.append("X-Content-Type-Options: nosniff")
        if not hdrs.get("content-security-policy") and not hdrs.get("x-frame-options"):
            missing_sec.append("Content-Security-Policy (or X-Frame-Options)")
        is_https = urlparse(transport.url).scheme == "https"
        if is_https and not hdrs.get("strict-transport-security"):
            missing_sec.append("Strict-Transport-Security")

        if missing_sec:
            checks.append(
                CheckResult(
                    id="security-headers",
                    name="HTTP security headers",
                    category="security",
                    status="fail" if strict_headers else "warn",
                    required=strict_headers,
                    duration_ms=0.0,
                    detail=f"Missing recommended header(s): {', '.join(missing_sec)}",
                )
            )
        else:
            checks.append(
                CheckResult(
                    id="security-headers",
                    name="HTTP security headers",
                    category="security",
                    status="pass",
                    required=strict_headers,
                    duration_ms=0.0,
                    detail="X-Content-Type-Options, CSP/X-Frame-Options"
                    + (", and HSTS present" if is_https else " present"),
                )
            )
    else:
        for cid, cname, cat in (
            ("content-type-header", "HTTP Content-Type header", "http"),
            ("http-method-handling", "HTTP GET/OPTIONS method handling", "http"),
            ("security-headers", "HTTP security headers", "security"),
        ):
            checks.append(
                CheckResult(
                    id=cid,
                    name=cname,
                    category=cat,
                    status="skip",
                    required=False,
                    duration_ms=0.0,
                    detail="HTTP-only check (skipped for stdio transport)",
                )
            )

    # 14. Latency SLA assertion
    core_ms = init_resp.elapsed_ms + tools_resp.elapsed_ms
    if max_ms is not None:
        if core_ms <= max_ms:
            checks.append(
                CheckResult(
                    id="latency-sla",
                    name="Latency SLA",
                    category="performance",
                    status="pass",
                    required=True,
                    duration_ms=core_ms,
                    detail=f"Core handshake + tools/list latency {core_ms:.1f} ms <= {max_ms:.1f} ms",
                )
            )
        else:
            checks.append(
                CheckResult(
                    id="latency-sla",
                    name="Latency SLA",
                    category="performance",
                    status="fail",
                    required=True,
                    duration_ms=core_ms,
                    detail=f"Core handshake + tools/list latency {core_ms:.1f} ms exceeded --max-ms {max_ms:.1f} ms",
                )
            )
    else:
        checks.append(
            CheckResult(
                id="latency-sla",
                name="Latency SLA",
                category="performance",
                status="pass",
                required=False,
                duration_ms=core_ms,
                detail=f"Measured core handshake + tools/list latency: {core_ms:.1f} ms (no --max-ms threshold set)",
            )
        )

    total_ms = (time.perf_counter() - suite_t0) * 1000.0
    return ConformanceReport(
        target=target_label,
        transport=transport.kind,
        started_at=started_at,
        total_ms=total_ms,
        protocol_version=protocol_version,
        server_name=server_name,
        server_version=server_version,
        tool_count=tool_count,
        checks=checks,
    )
