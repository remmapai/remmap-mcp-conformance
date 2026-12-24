"""Output formatters: text, json, junit XML, and markdown."""

from __future__ import annotations

import json
import xml.etree.ElementTree as ET

from .checks import ConformanceReport


def format_text(report: ConformanceReport) -> str:
    """Human-readable terminal report."""
    lines: list[str] = [
        f"RemMap MCP Conformance Report ({report.transport})",
        f"Target:   {report.target}",
        f"Server:   {report.server_name or 'unknown'}"
        + (f" v{report.server_version}" if report.server_version else "")
        + (f" (protocol {report.protocol_version})" if report.protocol_version else ""),
        f"Tools:    {report.tool_count if report.tool_count is not None else 'n/a'}",
        f"Duration: {report.total_ms:.1f} ms",
        "",
    ]
    tag_map = {"pass": "PASS", "fail": "FAIL", "warn": "WARN", "skip": "SKIP"}
    for chk in report.checks:
        tag = tag_map.get(chk.status, chk.status.upper())
        req = "" if chk.required else " (advisory)"
        lines.append(f"[{tag}] {chk.id}{req}: {chk.detail}")
        if chk.evidence:
            lines.append(f"       evidence: {chk.evidence}")
    lines.append("")
    verdict = "CONFORMANT" if report.conformant else "NON-CONFORMANT"
    lines.append(
        f"Result: {verdict} — {report.passed_count} passed, "
        f"{report.failed_count} failed ({report.required_failed_count} required), "
        f"{report.warned_count} warned, {report.skipped_count} skipped"
    )
    return "\n".join(lines) + "\n"


def format_json(report: ConformanceReport) -> str:
    """Structured JSON report."""
    return json.dumps(report.to_dict(), indent=2) + "\n"


def format_junit(report: ConformanceReport) -> str:
    """JUnit XML report for GitHub Actions, GitLab CI, and Jenkins."""
    suite = ET.Element(
        "testsuite",
        attrib={
            "name": "remmap-mcp-conformance",
            "tests": str(len(report.checks)),
            "failures": str(report.failed_count),
            "skipped": str(report.skipped_count),
            "time": f"{report.total_ms / 1000.0:.3f}",
            "timestamp": report.started_at,
        },
    )
    props = ET.SubElement(suite, "properties")
    ET.SubElement(props, "property", attrib={"name": "target", "value": report.target})
    ET.SubElement(props, "property", attrib={"name": "transport", "value": report.transport})
    if report.server_name:
        ET.SubElement(props, "property", attrib={"name": "server.name", "value": report.server_name})
    if report.protocol_version:
        ET.SubElement(props, "property", attrib={"name": "protocol.version", "value": report.protocol_version})

    for chk in report.checks:
        tc = ET.SubElement(
            suite,
            "testcase",
            attrib={
                "classname": f"mcp.conformance.{chk.category}",
                "name": chk.id,
                "time": f"{chk.duration_ms / 1000.0:.3f}",
            },
        )
        if chk.status == "fail":
            fail_el = ET.SubElement(tc, "failure", attrib={"message": chk.detail})
            if chk.evidence:
                fail_el.text = chk.evidence
        elif chk.status == "skip":
            ET.SubElement(tc, "skipped", attrib={"message": chk.detail})
        elif chk.status == "warn":
            so = ET.SubElement(tc, "system-out")
            so.text = f"WARN: {chk.detail}"

    xml_bytes = ET.tostring(suite, encoding="utf-8", xml_declaration=True)
    return xml_bytes.decode("utf-8") + "\n"


def format_markdown(report: ConformanceReport) -> str:
    """Markdown report suitable for GITHUB_STEP_SUMMARY."""
    bt = chr(96)
    verdict = "PASS" if report.conformant else "FAIL"
    server_desc = report.server_name or "unknown"
    if report.server_version:
        server_desc += f" {bt}{report.server_version}{bt}"
    pv = report.protocol_version or "n/a"
    tc = report.tool_count if report.tool_count is not None else "n/a"
    lines = [
        f"## MCP Conformance Report — {verdict}",
        "",
        f"- **Target:** {bt}{report.target}{bt} ({report.transport})",
        f"- **Server:** {server_desc} (protocol {bt}{pv}{bt}, tools: {bt}{tc}{bt})",
        f"- **Summary:** {report.passed_count} passed, {report.failed_count} failed, {report.warned_count} warned, {report.skipped_count} skipped ({report.total_ms:.1f} ms)",
        "",
        "| Check | Category | Status | Duration | Details |",
        "| --- | --- | --- | ---: | --- |",
    ]
    for chk in report.checks:
        detail = chk.detail.replace("|", "\\|")
        if chk.evidence:
            safe_ev = chk.evidence.replace("|", "/").replace(bt, "")[:100]
            detail += f" — {bt}{safe_ev}{bt}"
        lines.append(
            f"| {bt}{chk.id}{bt} | {chk.category} | **{chk.status.upper()}** | {chk.duration_ms:.1f} ms | {detail} |"
        )
    lines.append("")
    return "\n".join(lines) + "\n"


def render_report(report: ConformanceReport, fmt: str) -> str:
    """Render report in the requested format."""
    if fmt == "text":
        return format_text(report)
    if fmt == "json":
        return format_json(report)
    if fmt == "junit":
        return format_junit(report)
    if fmt == "markdown":
        return format_markdown(report)
    raise ValueError(f"Unsupported format: {fmt}")
