"""Streamable HTTP and local stdio transports for MCP conformance testing."""

from __future__ import annotations

import json
import queue
import os
import shlex
import ssl
import subprocess
import threading
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urljoin

from . import __version__
from .ssrf import validate_url

USER_AGENT = f"remmap-mcp-conformance/{__version__} (+https://remmap.com/tools)"
MAX_BODY_BYTES = 2 * 1024 * 1024  # 2 MiB safety cap


@dataclass
class TransportResponse:
    """Normalized response from either HTTP or stdio MCP transport."""

    status: int | None
    headers: dict[str, str] = field(default_factory=dict)
    raw_body: str = ""
    json_body: Any = None
    elapsed_ms: float = 0.0
    error: str | None = None
    content_type: str = ""


def parse_json_or_sse(raw_body: str, content_type: str) -> Any:
    """Parse application/json or text/event-stream (SSE) JSON-RPC payload."""
    text = raw_body.strip()
    if not text:
        return None
    ct = content_type.lower()
    if "text/event-stream" in ct or text.startswith("event:") or text.startswith("data:"):
        data_lines: list[str] = []
        for line in raw_body.splitlines():
            if line.startswith("data:"):
                payload = line[5:].strip()
                if payload and payload != "[DONE]":
                    data_lines.append(payload)
            elif line.strip() == "" and data_lines:
                candidate = "\n".join(data_lines)
                try:
                    return json.loads(candidate)
                except json.JSONDecodeError:
                    data_lines = []
        if data_lines:
            for item in data_lines:
                try:
                    return json.loads(item)
                except json.JSONDecodeError:
                    continue
            try:
                return json.loads("\n".join(data_lines))
            except json.JSONDecodeError:
                return None
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        return None


def _make_ssl_context() -> ssl.SSLContext:
    """Build a verified SSLContext, falling back to system CA bundles when needed (e.g. macOS python.org)."""
    ctx = ssl.create_default_context()
    if ctx.cert_store_stats().get("x509_ca", 0) == 0:
        for candidate in ("/etc/ssl/cert.pem", "/etc/ssl/certs/ca-certificates.crt"):
            if os.path.isfile(candidate):
                ctx.load_verify_locations(cafile=candidate)
                break
    return ctx


class _SafeRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Re-validates redirect destinations against SSRF rules before following."""

    def __init__(self, *, allow_private: bool) -> None:
        super().__init__()
        self._allow_private = allow_private

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        resolved = urljoin(req.full_url, newurl)
        validate_url(resolved, allow_private=self._allow_private)
        return super().redirect_request(req, fp, code, msg, headers, resolved)


class HttpTransport:
    """Streamable HTTP MCP transport with SSRF validation and session tracking."""

    kind = "http"

    def __init__(
        self,
        url: str,
        *,
        timeout_ms: int = 10000,
        allow_private: bool = False,
        headers: dict[str, str] | None = None,
    ) -> None:
        self.url = validate_url(url, allow_private=allow_private)
        self.timeout_s = max(0.5, timeout_ms / 1000.0)
        self.allow_private = allow_private
        self.extra_headers = dict(headers or {})
        self.session_id: str | None = None
        self._opener = urllib.request.build_opener(
            _SafeRedirectHandler(allow_private=allow_private),
            urllib.request.HTTPSHandler(context=_make_ssl_context()),
        )

    def _build_headers(self, method: str) -> dict[str, str]:
        hdrs = {
            "Accept": "application/json, text/event-stream",
            "User-Agent": USER_AGENT,
        }
        if method == "POST":
            hdrs["Content-Type"] = "application/json"
        if self.session_id:
            hdrs["Mcp-Session-Id"] = self.session_id
        hdrs.update(self.extra_headers)
        return hdrs

    def request_raw(self, method: str, body: str | None = None) -> TransportResponse:
        validate_url(self.url, allow_private=self.allow_private)
        data = body.encode("utf-8") if body is not None else None
        req = urllib.request.Request(
            self.url,
            data=data,
            headers=self._build_headers(method),
            method=method,
        )
        t0 = time.perf_counter()
        try:
            with self._opener.open(req, timeout=self.timeout_s) as resp:
                raw_bytes = resp.read(MAX_BODY_BYTES)
                elapsed_ms = (time.perf_counter() - t0) * 1000.0
                hdrs = {k.lower(): v for k, v in resp.headers.items()}
                if "mcp-session-id" in hdrs and hdrs["mcp-session-id"]:
                    self.session_id = hdrs["mcp-session-id"]
                raw_body = raw_bytes.decode("utf-8", errors="replace")
                ct = hdrs.get("content-type", "")
                return TransportResponse(
                    status=resp.status,
                    headers=hdrs,
                    raw_body=raw_body,
                    json_body=parse_json_or_sse(raw_body, ct),
                    elapsed_ms=elapsed_ms,
                    content_type=ct,
                )
        except urllib.error.HTTPError as exc:
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            try:
                raw_bytes = exc.read(MAX_BODY_BYTES)
            except Exception:
                raw_bytes = b""
            hdrs = {k.lower(): v for k, v in (exc.headers.items() if exc.headers else [])}
            raw_body = raw_bytes.decode("utf-8", errors="replace")
            ct = hdrs.get("content-type", "")
            return TransportResponse(
                status=exc.code,
                headers=hdrs,
                raw_body=raw_body,
                json_body=parse_json_or_sse(raw_body, ct),
                elapsed_ms=elapsed_ms,
                content_type=ct,
            )
        except Exception as exc:
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            return TransportResponse(
                status=None,
                elapsed_ms=elapsed_ms,
                error=f"{type(exc).__name__}: {exc}",
            )

    def send_rpc(self, payload: dict[str, Any]) -> TransportResponse:
        return self.request_raw("POST", json.dumps(payload))

    def send_notification(self, payload: dict[str, Any]) -> TransportResponse:
        return self.request_raw("POST", json.dumps(payload))

    def send_raw_body(self, raw: str) -> TransportResponse:
        return self.request_raw("POST", raw)

    def close(self) -> None:
        return None


class StdioTransport:
    """Newline-delimited JSON-RPC 2.0 over stdio for local MCP servers."""

    kind = "stdio"

    def __init__(self, command: str, *, timeout_ms: int = 10000) -> None:
        self.command = command
        self.args = shlex.split(command)
        if not self.args:
            raise ValueError("Empty --stdio command.")
        self.timeout_s = max(0.5, timeout_ms / 1000.0)
        self._proc = subprocess.Popen(
            self.args,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
            bufsize=1,
        )
        self._stdout_queue: queue.Queue[str | None] = queue.Queue()
        self._stderr_chunks: list[str] = []
        self._stdout_thread = threading.Thread(target=self._drain_stdout, daemon=True)
        self._stderr_thread = threading.Thread(target=self._drain_stderr, daemon=True)
        self._stdout_thread.start()
        self._stderr_thread.start()

    def _drain_stdout(self) -> None:
        assert self._proc.stdout is not None
        try:
            for line in self._proc.stdout:
                self._stdout_queue.put(line)
        except Exception:
            pass
        finally:
            self._stdout_queue.put(None)

    def _drain_stderr(self) -> None:
        assert self._proc.stderr is not None
        total = 0
        try:
            for line in self._proc.stderr:
                if total < 32768:
                    self._stderr_chunks.append(line)
                    total += len(line)
        except Exception:
            pass

    @property
    def stderr_text(self) -> str:
        return "".join(self._stderr_chunks)

    def _readline_timeout(self, timeout_s: float) -> tuple[str | None, bool]:
        try:
            item = self._stdout_queue.get(timeout=timeout_s)
            return item, False
        except queue.Empty:
            return None, True

    def _write_line(self, text: str) -> None:
        if self._proc.poll() is not None:
            raise RuntimeError(f"stdio server exited prematurely (rc={self._proc.returncode})")
        assert self._proc.stdin is not None
        self._proc.stdin.write(text + chr(10))
        self._proc.stdin.flush()

    def send_rpc(self, payload: dict[str, Any]) -> TransportResponse:
        t0 = time.perf_counter()
        try:
            self._write_line(json.dumps(payload))
            line, timed_out = self._readline_timeout(self.timeout_s)
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            if timed_out:
                return TransportResponse(
                    status=None,
                    elapsed_ms=elapsed_ms,
                    error=f"Timed out after {int(self.timeout_s * 1000)} ms waiting for stdio response",
                )
            if not line:
                rc = self._proc.poll()
                return TransportResponse(
                    status=None,
                    elapsed_ms=elapsed_ms,
                    error=f"EOF from stdio server (rc={rc})",
                )
            raw = line.strip()
            try:
                parsed = json.loads(raw)
            except json.JSONDecodeError:
                parsed = None
            return TransportResponse(
                status=200,
                raw_body=raw,
                json_body=parsed,
                elapsed_ms=elapsed_ms,
                content_type="application/json",
            )
        except Exception as exc:
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            return TransportResponse(
                status=None,
                elapsed_ms=elapsed_ms,
                error=f"{type(exc).__name__}: {exc}",
            )

    def send_notification(self, payload: dict[str, Any]) -> TransportResponse:
        t0 = time.perf_counter()
        try:
            self._write_line(json.dumps(payload))
            line, timed_out = self._readline_timeout(0.08)
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            rc = self._proc.poll()
            if rc is not None:
                return TransportResponse(
                    status=None,
                    elapsed_ms=elapsed_ms,
                    error=f"stdio server exited after notification (rc={rc})",
                )
            if not timed_out and line:
                raw = line.strip()
                try:
                    parsed = json.loads(raw)
                except json.JSONDecodeError:
                    parsed = None
                return TransportResponse(
                    status=200,
                    raw_body=raw,
                    json_body=parsed,
                    elapsed_ms=elapsed_ms,
                    content_type="application/json",
                )
            return TransportResponse(status=204, elapsed_ms=elapsed_ms)
        except Exception as exc:
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            return TransportResponse(
                status=None,
                elapsed_ms=elapsed_ms,
                error=f"{type(exc).__name__}: {exc}",
            )

    def send_raw_body(self, raw: str) -> TransportResponse:
        t0 = time.perf_counter()
        try:
            self._write_line(raw)
            line, timed_out = self._readline_timeout(min(self.timeout_s, 2.0))
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            if timed_out:
                return TransportResponse(
                    status=None,
                    elapsed_ms=elapsed_ms,
                    error="Timed out waiting for parse error response",
                )
            if not line:
                return TransportResponse(
                    status=None,
                    elapsed_ms=elapsed_ms,
                    error=f"EOF after invalid JSON (rc={self._proc.poll()})",
                )
            text = line.strip()
            try:
                parsed = json.loads(text)
            except json.JSONDecodeError:
                parsed = None
            return TransportResponse(
                status=200,
                raw_body=text,
                json_body=parsed,
                elapsed_ms=elapsed_ms,
                content_type="application/json",
            )
        except Exception as exc:
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            return TransportResponse(
                status=None,
                elapsed_ms=elapsed_ms,
                error=f"{type(exc).__name__}: {exc}",
            )

    def close(self) -> None:
        try:
            if self._proc.stdin and not self._proc.stdin.closed:
                self._proc.stdin.close()
        except Exception:
            pass
        try:
            if self._proc.poll() is None:
                self._proc.terminate()
                try:
                    self._proc.wait(timeout=2.0)
                except subprocess.TimeoutExpired:
                    self._proc.kill()
                    self._proc.wait(timeout=2.0)
        except Exception:
            pass
        self._stdout_thread.join(timeout=0.5)
        self._stderr_thread.join(timeout=0.5)
        for stream in (self._proc.stdout, self._proc.stderr):
            try:
                if stream and not stream.closed:
                    stream.close()
            except Exception:
                pass
