"""MCPGuard report writer.

Produces:
  - out/<stem>.json   SARIF-ish JSON with all findings
  - out/<stem>.md     Human-readable markdown summary
"""
from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .rules import Finding
from .score import summary

OUT_DIR = Path(__file__).parent.parent / "out"


def _sarif_result(finding: Finding, source: str) -> dict[str, Any]:
    return {
        "ruleId": finding.id,
        "level": finding.severity,
        "message": {"text": finding.evidence},
        "locations": [{"logicalLocations": [{"name": finding.tool}]}],
        "properties": {
            "remediation": finding.remediation,
            "source": source,
        },
    }


def write(
    findings: list[Finding],
    source: str,
    stem: str | None = None,
    out_dir: Path | None = None,
) -> tuple[Path, Path]:
    """Write JSON + markdown reports; return (json_path, md_path)."""
    out = out_dir or OUT_DIR
    out.mkdir(parents=True, exist_ok=True)
    base = stem or Path(source).stem

    stats = summary(findings)
    ts = datetime.now(timezone.utc).isoformat()

    # --- JSON (SARIF-ish) ---
    report = {
        "version": "1.0",
        "tool": "MCPGuard",
        "timestamp": ts,
        "source": source,
        "summary": stats,
        "results": [_sarif_result(f, source) for f in findings],
    }
    json_path = out / f"{base}.json"
    json_path.write_text(json.dumps(report, indent=2), encoding="utf-8")

    # --- Markdown ---
    grade = stats["grade"]
    total = stats["total"]
    by_sev = stats["by_severity"]

    lines = [
        f"# MCPGuard Report — `{source}`",
        "",
        f"**Risk Grade: {grade}**  |  {total} finding(s)  |  {ts}",
        "",
        "| Severity | Count |",
        "|---|---|",
    ]
    for sev in ("critical", "high", "medium", "low"):
        lines.append(f"| {sev.capitalize()} | {by_sev[sev]} |")

    if findings:
        lines += ["", "## Findings", ""]
        for i, f in enumerate(findings, 1):
            lines += [
                f"### {i}. [{f.severity.upper()}] `{f.id}` — tool: `{f.tool}`",
                "",
                f"**Evidence:** {f.evidence}",
                "",
                f"**Remediation:** {f.remediation}",
                "",
            ]
    else:
        lines += ["", "No findings. This manifest looks clean.", ""]

    md_path = out / f"{base}.md"
    md_path.write_text("\n".join(lines), encoding="utf-8")

    return json_path, md_path
