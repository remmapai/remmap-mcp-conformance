"""Unit tests for remmap-mcp-conformance (HTTP, stdio, SSRF, formats, CLI)."""

from __future__ import annotations

import io
import json
import sys
import tempfile
import threading
import unittest
import xml.etree.ElementTree as ET
from contextlib import redirect_stderr, redirect_stdout
from http.server import ThreadingHTTPServer
from pathlib import Path

TESTS_DIR = Path(__file__).resolve().parent
SRC_DIR = TESTS_DIR.parent / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))
if str(TESTS_DIR) not in sys.path:
    sys.path.insert(0, str(TESTS_DIR))

from remmap_mcp_conformance.checks import run_conformance
from remmap_mcp_conformance.cli import main as cli_main
from remmap_mcp_conformance.report import render_report
from remmap_mcp_conformance.ssrf import SSRFError, is_blocked_ip, validate_url
from remmap_mcp_conformance.transport import HttpTransport, StdioTransport
from serve_mock import make_http_handler


class _LocalServer:
    def __init__(self, mode: str = "compliant", *, sse: bool = False, sec_headers: bool = True) -> None:
        self.server = ThreadingHTTPServer(
            ("127.0.0.1", 0),
            make_http_handler(mode=mode, sse=sse, sec_headers=sec_headers),
        )
        self.port = self.server.server_address[1]
        self.url = f"http://127.0.0.1:{self.port}/mcp"
        self._thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    def __enter__(self) -> "_LocalServer":
        self._thread.start()
        return self

    def __exit__(self, *args) -> None:
        self.server.shutdown()
        self.server.server_close()


class TestSSRFProtection(unittest.TestCase):
    def test_blocked_ip_ranges(self) -> None:
        for ip in (
            "127.0.0.1",
            "::1",
            "10.0.0.1",
            "172.16.5.4",
            "192.168.1.10",
            "169.254.169.254",
            "100.64.0.1",
            "100.100.100.100",
            "0.0.0.0",
        ):
            blocked, _ = is_blocked_ip(ip)
            self.assertTrue(blocked, f"Expected {ip} to be blocked")

    def test_public_ip_allowed(self) -> None:
        for ip in ("1.1.1.1", "8.8.8.8", "93.184.216.34"):
            blocked, reason = is_blocked_ip(ip)
            self.assertFalse(blocked, f"Expected {ip} to be allowed, got {reason}")

    def test_validate_url_blocks_loopback_and_tailscale_by_default(self) -> None:
        with self.assertRaises(SSRFError):
            validate_url("http://127.0.0.1:8000/mcp")
        with self.assertRaises(SSRFError):
            validate_url("http://100.80.1.2:8000/mcp")
        with self.assertRaises(SSRFError):
            validate_url("file:///etc/passwd")

    def test_validate_url_allow_private_override(self) -> None:
        self.assertEqual(
            validate_url("http://127.0.0.1:8000/mcp", allow_private=True),
            "http://127.0.0.1:8000/mcp",
        )


class TestHttpConformance(unittest.TestCase):
    def test_compliant_http_server_passes_all_checks(self) -> None:
        with _LocalServer("compliant") as srv:
            transport = HttpTransport(srv.url, allow_private=True)
            report = run_conformance(transport, target_label=srv.url, max_ms=5000, strict_headers=True)
            self.assertTrue(report.conformant)
            self.assertEqual(report.status, "pass")
            self.assertEqual(report.failed_count, 0)
            self.assertEqual(report.warned_count, 0)
            self.assertEqual(report.skipped_count, 0)
            self.assertEqual(len(report.checks), 14)
            self.assertEqual(report.server_name, "mock-mcp-server")
            self.assertEqual(report.tool_count, 2)
            self.assertEqual(transport.session_id, "mock-session-123")

    def test_compliant_http_sse_server_passes(self) -> None:
        with _LocalServer("compliant", sse=True) as srv:
            transport = HttpTransport(srv.url, allow_private=True)
            report = run_conformance(transport, target_label=srv.url, strict_headers=True)
            self.assertTrue(report.conformant)
            self.assertEqual(report.failed_count, 0)

    def test_missing_security_headers_warn_vs_strict_fail(self) -> None:
        with _LocalServer("compliant", sec_headers=False) as srv:
            transport = HttpTransport(srv.url, allow_private=True)
            report_default = run_conformance(transport, target_label=srv.url, strict_headers=False)
            self.assertTrue(report_default.conformant)
            self.assertEqual(report_default.status, "pass-with-warnings")
            self.assertEqual(report_default.warned_count, 1)

            report_strict = run_conformance(transport, target_label=srv.url, strict_headers=True)
            self.assertFalse(report_strict.conformant)
            sec_check = next(c for c in report_strict.checks if c.id == "security-headers")
            self.assertEqual(sec_check.status, "fail")

    def test_broken_http_server_catches_all_defects(self) -> None:
        with _LocalServer("broken") as srv:
            transport = HttpTransport(srv.url, allow_private=True)
            report = run_conformance(transport, target_label=srv.url)
            self.assertFalse(report.conformant)
            by_id = {c.id: c.status for c in report.checks}
            for expected_fail in (
                "init-handshake",
                "initialized-notification",
                "tools-list-valid",
                "tools-unique-names",
                "invalid-json-handling",
                "unknown-method-handling",
                "unknown-tool-handling",
                "jsonrpc-id-fidelity",
                "no-stack-trace-leakage",
                "http-method-handling",
            ):
                self.assertEqual(by_id[expected_fail], "fail", f"Expected {expected_fail} to fail")

    def test_latency_sla_failure(self) -> None:
        with _LocalServer("compliant") as srv:
            transport = HttpTransport(srv.url, allow_private=True)
            report = run_conformance(transport, target_label=srv.url, max_ms=0.0001)
            self.assertFalse(report.conformant)
            sla = next(c for c in report.checks if c.id == "latency-sla")
            self.assertEqual(sla.status, "fail")


class TestStdioConformance(unittest.TestCase):
    def test_compliant_stdio_server_passes(self) -> None:
        cmd = f"{sys.executable} {TESTS_DIR / 'serve_mock.py'} --stdio"
        transport = StdioTransport(cmd, timeout_ms=5000)
        try:
            report = run_conformance(transport, target_label=cmd, max_ms=5000)
        finally:
            transport.close()
        self.assertTrue(report.conformant)
        self.assertEqual(report.failed_count, 0)
        self.assertEqual(report.skipped_count, 3)  # 3 HTTP-only checks skipped
        self.assertEqual(report.passed_count, 11)

    def test_broken_stdio_server_fails(self) -> None:
        cmd = f"{sys.executable} {TESTS_DIR / 'serve_mock.py'} --stdio --mode broken"
        transport = StdioTransport(cmd, timeout_ms=5000)
        try:
            report = run_conformance(transport, target_label=cmd)
        finally:
            transport.close()
        self.assertFalse(report.conformant)
        by_id = {c.id: c.status for c in report.checks}
        self.assertEqual(by_id["init-handshake"], "fail")
        self.assertEqual(by_id["tools-unique-names"], "fail")
        self.assertEqual(by_id["no-stack-trace-leakage"], "fail")


class TestReportsAndCLI(unittest.TestCase):
    def test_all_four_report_formats(self) -> None:
        with _LocalServer("compliant") as srv:
            transport = HttpTransport(srv.url, allow_private=True)
            report = run_conformance(transport, target_label=srv.url)

        text_out = render_report(report, "text")
        self.assertIn("CONFORMANT", text_out)
        self.assertIn("[PASS] init-handshake", text_out)

        json_out = render_report(report, "json")
        parsed = json.loads(json_out)
        self.assertEqual(parsed["schema_version"], "1.0")
        self.assertTrue(parsed["conformant"])
        self.assertEqual(len(parsed["checks"]), 14)

        junit_out = render_report(report, "junit")
        root = ET.fromstring(junit_out)
        self.assertEqual(root.tag, "testsuite")
        self.assertEqual(root.attrib["tests"], "14")
        self.assertEqual(root.attrib["failures"], "0")

        md_out = render_report(report, "markdown")
        self.assertIn("## MCP Conformance Report — PASS", md_out)
        self.assertIn("| Check | Category |", md_out)

    def test_cli_exit_codes_and_output_file(self) -> None:
        with _LocalServer("compliant") as srv:
            # SSRF blocked -> exit 2
            buf_err = io.StringIO()
            with redirect_stderr(buf_err):
                rc_ssrf = cli_main(["--url", srv.url])
            self.assertEqual(rc_ssrf, 2)
            self.assertIn("SSRF", buf_err.getvalue())

            # Allowed private -> exit 0 + writes file
            with tempfile.TemporaryDirectory() as td:
                out_file = Path(td) / "report.json"
                buf_out = io.StringIO()
                with redirect_stdout(buf_out):
                    rc_ok = cli_main(["--url", srv.url, "--allow-private", "--format", "json", "--output", str(out_file)])
                self.assertEqual(rc_ok, 0)
                self.assertTrue(out_file.exists())
                self.assertTrue(json.loads(out_file.read_text(encoding="utf-8"))["conformant"])

        with _LocalServer("broken") as srv:
            buf_out = io.StringIO()
            with redirect_stdout(buf_out):
                rc_fail = cli_main(["--url", srv.url, "--allow-private"])
            self.assertEqual(rc_fail, 1)


if __name__ == "__main__":
    unittest.main()
