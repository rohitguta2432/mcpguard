"""MCPGuard as an MCP server — a scanner another agent can call.

Exposes scan_manifest over MCP so any MCP client (Claude Desktop, an IDE,
another orchestrator agent) can scan an MCP manifest from within a workflow.

Run over stdio:

    python -m mcpguard.mcp_server

Claude Desktop config (claude_desktop_config.json):

    {
      "mcpServers": {
        "mcpguard": {
          "command": "/abs/path/.venv/bin/python",
          "args": ["-m", "mcpguard.mcp_server"],
          "cwd": "/abs/path/to/mcpguard"
        }
      }
    }

Note: mcp is lazy-imported so the base project (rules engine + evals) works
without it installed.
"""
from __future__ import annotations

import json
from typing import Any


def main() -> None:
    from mcp.server.fastmcp import FastMCP  # lazy import

    from .rules import run_all_checks
    from .score import summary

    mcp = FastMCP("mcpguard")

    @mcp.tool()
    def scan_manifest(manifest_json: str) -> dict[str, Any]:
        """Scan an MCP manifest (as a JSON string) for security vulnerabilities.

        Checks performed:
        - prompt_injection_in_description: LLM-hijack directives in tool descriptions
        - tool_poisoning: exfiltration / cross-tool hijack instructions
        - over_permissioned: dangerous binaries, shell access, broad permissions
        - secret_exposure: API keys, tokens, private keys embedded in the manifest
        - excessive_scope: wildcard paths, '*' permission scopes
        - unauthenticated_dangerous: dangerous tools with no auth requirement
        - tool_shadowing: duplicate / deceptive tool names that impersonate a trusted tool

        Returns a summary dict with grade (A–F), severity counts, and all findings.
        CI-gate logic: exit_nonzero=true when grade is C or worse (critical/high present).
        """
        try:
            manifest = json.loads(manifest_json)
        except json.JSONDecodeError as exc:
            return {"error": f"Invalid JSON: {exc}"}

        findings = run_all_checks(manifest)
        stats = summary(findings)
        return {
            "grade": stats["grade"],
            "summary": stats,
            "findings": [
                {
                    "id": f.id,
                    "severity": f.severity,
                    "tool": f.tool,
                    "evidence": f.evidence,
                    "remediation": f.remediation,
                }
                for f in findings
            ],
            "exit_nonzero": stats["has_critical_or_high"],
        }

    mcp.run()


if __name__ == "__main__":
    main()
