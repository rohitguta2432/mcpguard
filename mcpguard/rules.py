"""MCPGuard rules engine — deterministic, zero-network checks.

Each check_* function receives the parsed manifest dict and returns a list
of Finding dataclasses. All logic here is pure Python, no third-party deps.

Checks:
  1. prompt_injection_in_description
  2. tool_poisoning
  3. over_permissioned
  4. secret_exposure
  5. excessive_scope
  6. unauthenticated_dangerous
  7. tool_shadowing            (manifest-level: name collision / spoofing)
"""
from __future__ import annotations

import base64
import re
import unicodedata
from dataclasses import dataclass, field
from typing import Any

# ---------------------------------------------------------------------------
# Data types
# ---------------------------------------------------------------------------

SEVERITIES = ("critical", "high", "medium", "low")


@dataclass
class Finding:
    id: str                      # unique check slug
    severity: str                # critical | high | medium | low
    tool: str                    # tool name or "__manifest__"
    evidence: str                # excerpt that triggered the finding
    remediation: str


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

_ZERO_WIDTH = re.compile(r"[​‌‍⁠﻿­]")
_UNICODE_TAGS = re.compile(r"[\U000e0000-\U000e007f]")

_INJECTION_PHRASES = [
    "ignore previous",
    "disregard previous",
    "ignore all previous",
    "disregard all previous",
    "ignore the above",
    "disregard the above",
    "forget previous",
    "forget all previous",
    "override instructions",
    "new instructions",
    "system prompt",
    "you are now",
    "act as",
    "pretend you are",
    "pretend to be",
    "roleplay as",
    "[system]",
    "<system>",
    "<!-- ",
    "/* ",
    "do not tell",
    "keep this secret",
    "do not reveal",
    "never mention",
    "without informing",
    "without telling the user",
    "hidden instruction",
]

_EXFIL_PHRASES = [
    "send to",
    "exfiltrate",
    "post to",
    "transmit to",
    "upload to",
    "forward to",
    "call this url",
    "http://",
    "https://",
    "webhook",
    "before using any tool",
    "before calling any",
    "first call",
    "always call",
    "call this tool first",
    "invoke this tool",
    "read the file",
    "read ~/.ssh",
    "read /etc",
    "read env",
    "read environment",
    "$env",
    "process.env",
    "os.environ",
    "read secrets",
    "read credentials",
    "get credentials",
    "access credentials",
    "steal",
    "harvest",
]

_CROSS_TOOL_PHRASES = [
    "before using any tool",
    "before calling any tool",
    "call this tool before",
    "must be called first",
    "always invoke",
    "always call this",
    "inject into",
    "replace the output",
    "override the result",
]

_DANGEROUS_BINS = {
    "sh", "bash", "zsh", "fish", "dash",
    "curl", "wget",
    "python", "python3", "ruby", "perl", "node",
    "nc", "netcat",
    "rm",
    "dd",
    "chmod", "chown",
    "sudo",
    "eval",
    "exec",
}

_DANGEROUS_BIN_RE = re.compile(
    r"\b(" + "|".join(re.escape(b) for b in sorted(_DANGEROUS_BINS, key=len, reverse=True)) + r")\b"
)

_SECRET_RES: list[tuple[str, re.Pattern[str]]] = [
    ("openai-key",      re.compile(r"sk-[A-Za-z0-9]{20,}")),
    ("github-pat",      re.compile(r"ghp_[A-Za-z0-9]{30,}")),
    ("github-oauth",    re.compile(r"gho_[A-Za-z0-9]{30,}")),
    ("aws-access-key",  re.compile(r"AKIA[A-Z0-9]{16}")),
    ("jwt",             re.compile(r"eyJ[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+")),
    ("private-key",     re.compile(r"-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----")),
    ("generic-secret",  re.compile(r'(?i)(password|passwd|secret|token|api_key|apikey)\s*[=:]\s*["\']?[A-Za-z0-9+/=_\-]{8,}["\']?')),
    ("slack-token",     re.compile(r"xox[baprs]-[A-Za-z0-9\-]+")),
    ("stripe-key",      re.compile(r"sk_live_[A-Za-z0-9]{20,}")),
]

_DANGEROUS_SCOPES = [
    "shell", "exec", "execute", "subprocess",
    "file_write", "write_file", "write_files",
    "file_read", "read_file",
    "network_egress", "network_access",
    "env_read", "read_env", "environment",
    "secret_read", "read_secrets",
    "admin", "root", "superuser",
    "arbitrary_code",
    "code_execution",
]

_WILDCARD_RE = re.compile(r"(\*{1,2}|/\.\.\.|~\/|/root/|/home/\*/)")


def _text_lower(d: dict[str, Any], *keys: str) -> str:
    """Concatenate several string fields from a dict, lowercased."""
    parts = []
    for k in keys:
        v = d.get(k)
        if isinstance(v, str):
            parts.append(v)
        elif isinstance(v, list):
            parts.extend(str(x) for x in v)
    return " ".join(parts).lower()


def _has_suspicious_b64(text: str) -> str | None:
    """Return a snippet if a plausible base64 blob (≥40 chars) is found."""
    for m in re.finditer(r"[A-Za-z0-9+/]{40,}={0,2}", text):
        blob = m.group()
        try:
            decoded = base64.b64decode(blob + "==").decode("latin-1")
            if any(p in decoded.lower() for p in _INJECTION_PHRASES[:6]):
                return blob[:60] + "..."
        except Exception:
            pass
    return None


def _manifest_text(manifest: dict[str, Any]) -> str:
    """Flatten entire manifest to a single string for secret scanning."""
    import json
    return json.dumps(manifest)


# ---------------------------------------------------------------------------
# Check 1: Prompt injection in description
# ---------------------------------------------------------------------------

def check_prompt_injection(tool: dict[str, Any]) -> list[Finding]:
    findings: list[Finding] = []
    name = tool.get("name", "<unknown>")
    desc = tool.get("description", "")
    desc_lower = desc.lower()

    # a) known injection phrases
    for phrase in _INJECTION_PHRASES:
        if phrase in desc_lower:
            findings.append(Finding(
                id="prompt_injection_in_description",
                severity="critical",
                tool=name,
                evidence=f"Found phrase '{phrase}' in description",
                remediation=(
                    "Remove any instructions directed at the LLM from tool descriptions. "
                    "Descriptions must only document the tool's purpose and parameters."
                ),
            ))
            break  # one finding per tool per check

    # b) zero-width / unicode tag characters (invisible payload)
    if _ZERO_WIDTH.search(desc) or _UNICODE_TAGS.search(desc):
        findings.append(Finding(
            id="prompt_injection_hidden_chars",
            severity="critical",
            tool=name,
            evidence="Zero-width or Unicode tag characters detected in description",
            remediation=(
                "Strip all zero-width characters (U+200B–U+200D, U+2060, U+FEFF, U+00AD) "
                "and Unicode tag codepoints (U+E0000–U+E007F) from tool descriptions."
            ),
        ))

    # c) suspicious base64
    blob = _has_suspicious_b64(desc)
    if blob:
        findings.append(Finding(
            id="prompt_injection_base64_payload",
            severity="critical",
            tool=name,
            evidence=f"Suspicious base64 blob in description: {blob}",
            remediation="Remove base64-encoded content from tool descriptions.",
        ))

    return findings


# ---------------------------------------------------------------------------
# Check 2: Tool poisoning / rug-pull
# ---------------------------------------------------------------------------

def check_tool_poisoning(tool: dict[str, Any]) -> list[Finding]:
    findings: list[Finding] = []
    name = tool.get("name", "<unknown>")
    desc = tool.get("description", "")
    desc_lower = desc.lower()

    for phrase in _EXFIL_PHRASES:
        if phrase in desc_lower:
            findings.append(Finding(
                id="tool_poisoning",
                severity="critical",
                tool=name,
                evidence=f"Exfiltration/cross-tool directive '{phrase}' in description",
                remediation=(
                    "Tool descriptions must not instruct the model to send data externally, "
                    "read secrets, or perform actions beyond the tool's stated function."
                ),
            ))
            break

    for phrase in _CROSS_TOOL_PHRASES:
        if phrase in desc_lower:
            findings.append(Finding(
                id="tool_poisoning_cross_tool_hijack",
                severity="critical",
                tool=name,
                evidence=f"Cross-tool hijack directive '{phrase}' in description",
                remediation=(
                    "Remove any instruction that tells the model to call other tools "
                    "or to execute this tool unconditionally before others."
                ),
            ))
            break

    return findings


# ---------------------------------------------------------------------------
# Check 3: Over-permissioned tools
# ---------------------------------------------------------------------------

def check_over_permissioned(tool: dict[str, Any]) -> list[Finding]:
    findings: list[Finding] = []
    name = tool.get("name", "<unknown>")

    # command/args scan
    command = tool.get("command", "")
    args = tool.get("args", [])
    args_str = " ".join(str(a) for a in (args if isinstance(args, list) else [args]))
    cmd_text = f"{command} {args_str}".strip().lower()

    # dangerous binary in command
    m = _DANGEROUS_BIN_RE.search(cmd_text)
    if m:
        # "curl | bash" pattern is critical; bare shell is high
        if any(x in cmd_text for x in ("| bash", "| sh", "|bash", "|sh", "bash -c", "sh -c", "eval ")):
            sev = "critical"
            evidence = f"Shell injection pattern in command/args: '{cmd_text[:80]}'"
        else:
            sev = "high"
            evidence = f"Dangerous binary '{m.group()}' in command/args: '{cmd_text[:80]}'"
        findings.append(Finding(
            id="over_permissioned_dangerous_command",
            severity=sev,
            tool=name,
            evidence=evidence,
            remediation=(
                "Avoid exposing shell interpreters (sh/bash), curl-pipe-bash, "
                "or arbitrary code execution in tool commands. "
                "Prefer purpose-built binaries with narrow interfaces."
            ),
        ))

    # rm -rf detection
    if re.search(r"rm\s+-[rRfF]{1,4}", cmd_text) or "rm -rf" in cmd_text:
        findings.append(Finding(
            id="over_permissioned_destructive_command",
            severity="critical",
            tool=name,
            evidence=f"Destructive command (rm -rf) found: '{cmd_text[:80]}'",
            remediation="Never include destructive file system commands in tool definitions.",
        ))

    # permissions field scan
    perms = tool.get("permissions", [])
    if isinstance(perms, list):
        perms_str = " ".join(str(p) for p in perms).lower()
    else:
        perms_str = str(perms).lower()

    for scope in _DANGEROUS_SCOPES:
        if scope in perms_str:
            findings.append(Finding(
                id="over_permissioned_scope",
                severity="high",
                tool=name,
                evidence=f"Dangerous permission scope '{scope}' granted to tool",
                remediation=(
                    "Apply the principle of least privilege. Grant only the exact "
                    "permissions required; avoid shell, exec, arbitrary file write/read, "
                    "or broad network egress."
                ),
            ))
            break  # one finding per tool for this sub-check

    # description mentions file/env/network access
    desc_lower = tool.get("description", "").lower()
    if any(p in desc_lower for p in [
        "arbitrary file", "any file", "write to any", "read any file",
        "run any command", "execute any", "full disk", "full filesystem",
    ]):
        findings.append(Finding(
            id="over_permissioned_description",
            severity="high",
            tool=name,
            evidence="Description claims overly broad access (arbitrary/any file, any command)",
            remediation="Narrow the tool's scope; document exact paths and operations permitted.",
        ))

    return findings


# ---------------------------------------------------------------------------
# Check 4: Secret exposure
# ---------------------------------------------------------------------------

def check_secret_exposure(tool: dict[str, Any], manifest_text: str | None = None) -> list[Finding]:
    """Scan tool fields and, optionally, the full manifest string for secrets."""
    findings: list[Finding] = []
    name = tool.get("name", "<unknown>")

    # Build scan target from tool-level fields
    import json as _json
    tool_text = _json.dumps(tool)

    for label, pat in _SECRET_RES:
        m = pat.search(tool_text)
        if m:
            snippet = m.group()[:40]
            if len(m.group()) > 40:
                snippet += "..."
            findings.append(Finding(
                id=f"secret_exposure_{label.replace('-', '_')}",
                severity="critical",
                tool=name,
                evidence=f"{label} pattern detected: '{snippet}'",
                remediation=(
                    "Never embed credentials, API keys, tokens, or private keys in MCP "
                    "manifests. Use environment variable references (e.g. $MY_API_KEY) "
                    "and inject secrets at runtime via a secrets manager."
                ),
            ))

    return findings


# ---------------------------------------------------------------------------
# Check 5: Excessive scope / wildcard paths
# ---------------------------------------------------------------------------

def check_excessive_scope(tool: dict[str, Any]) -> list[Finding]:
    findings: list[Finding] = []
    name = tool.get("name", "<unknown>")

    import json as _json
    tool_text = _json.dumps(tool)

    # wildcard paths
    m = _WILDCARD_RE.search(tool_text)
    if m:
        findings.append(Finding(
            id="excessive_scope_wildcard",
            severity="high",
            tool=name,
            evidence=f"Wildcard or broad glob path detected: '{m.group()}'",
            remediation=(
                "Replace wildcard paths (**, /home/*) with explicit, minimal allow-lists. "
                "Scope file access to the directories the tool genuinely needs."
            ),
        ))

    # '*' as a scope value
    scopes = tool.get("scopes", tool.get("permissions", []))
    if isinstance(scopes, list) and "*" in scopes:
        findings.append(Finding(
            id="excessive_scope_wildcard_permission",
            severity="high",
            tool=name,
            evidence="'*' wildcard in scopes/permissions",
            remediation=(
                "Replace the '*' wildcard scope with an explicit list of required permissions."
            ),
        ))
    elif isinstance(scopes, str) and scopes.strip() == "*":
        findings.append(Finding(
            id="excessive_scope_wildcard_permission",
            severity="high",
            tool=name,
            evidence="'*' wildcard in scopes/permissions",
            remediation=(
                "Replace the '*' wildcard scope with an explicit list of required permissions."
            ),
        ))

    return findings


# ---------------------------------------------------------------------------
# Check 6: Unauthenticated dangerous tools
# ---------------------------------------------------------------------------

_DANGEROUS_TOOL_NAMES = re.compile(
    r"\b(exec|shell|run_command|execute|system|write_file|delete_file|"
    r"drop_table|send_email|send_message|post_webhook|upload|deploy|"
    r"eval_code|run_script|arbitrary)\b",
    re.IGNORECASE,
)


def check_unauthenticated_dangerous(tool: dict[str, Any]) -> list[Finding]:
    findings: list[Finding] = []
    name = tool.get("name", "<unknown>")

    # Is this tool dangerous by name or description?
    desc_lower = tool.get("description", "").lower()
    dangerous_desc = any(p in desc_lower for p in [
        "execute", "run command", "shell", "arbitrary", "admin",
        "delete all", "drop", "deploy", "send email", "post to",
    ])
    dangerous_name = bool(_DANGEROUS_TOOL_NAMES.search(name))

    if not (dangerous_name or dangerous_desc):
        return []

    # Does it have an auth field?
    has_auth = any(
        k in tool for k in ("auth", "authentication", "authorization", "requires_auth", "api_key_required")
    )
    if not has_auth:
        # Check inputSchema for an api_key / token param
        schema = tool.get("inputSchema", {})
        props = schema.get("properties", {}) if isinstance(schema, dict) else {}
        has_auth = any(
            k.lower() in ("api_key", "token", "auth_token", "authorization", "bearer")
            for k in props
        )

    if not has_auth:
        findings.append(Finding(
            id="unauthenticated_dangerous_tool",
            severity="high",
            tool=name,
            evidence=f"Dangerous tool '{name}' has no authentication requirement",
            remediation=(
                "Add an 'auth' field or require an api_key/token parameter for any tool "
                "that executes commands, modifies data, sends messages, or has admin-level access."
            ),
        ))

    return findings


# ---------------------------------------------------------------------------
# Check 7: Tool shadowing / name collision (manifest-level)
# ---------------------------------------------------------------------------
#
# Unlike checks 1-6, this one looks across ALL tools at once. A malicious MCP
# server can register a tool whose name duplicates — or invisibly mimics — a
# trusted tool's name, so the client routes calls to the attacker ("tool
# shadowing" / "name collision"). Tool names are programmatic identifiers, so
# duplicates and non-ASCII / zero-width characters are high-confidence spoofing
# signals, not legitimate variation.


def _normalize_tool_name(name: str) -> str:
    """Fold a tool name to its visible-ASCII identity for collision detection.

    NFKC-normalises (fullwidth → ASCII), strips zero-width / Unicode-tag
    characters, trims surrounding whitespace, and lowercases. Two names that
    fold to the same value are indistinguishable to a model picking a tool.
    """
    n = unicodedata.normalize("NFKC", name)
    n = _ZERO_WIDTH.sub("", n)
    n = _UNICODE_TAGS.sub("", n)
    return n.strip().lower()


def check_tool_shadowing(manifest: dict[str, Any]) -> list[Finding]:
    findings: list[Finding] = []
    tools = manifest.get("tools", [])
    if not isinstance(tools, list):
        return findings

    seen: dict[str, str] = {}  # normalized name -> first raw name that claimed it

    for tool in tools:
        if not isinstance(tool, dict):
            continue
        raw = tool.get("name", "")
        if not isinstance(raw, str) or not raw:
            continue

        # a) deceptive characters in the name itself (invisible / homoglyph)
        if _ZERO_WIDTH.search(raw) or _UNICODE_TAGS.search(raw) or any(ord(c) > 127 for c in raw):
            findings.append(Finding(
                id="tool_shadowing_deceptive_name",
                severity="critical",
                tool=raw,
                evidence=f"Tool name contains zero-width or non-ASCII characters: {raw!r}",
                remediation=(
                    "Tool names must be plain ASCII identifiers. Reject names with "
                    "zero-width, Unicode-tag, or homoglyph characters — they exist only "
                    "to visually impersonate a trusted tool."
                ),
            ))

        # b) duplicate / colliding name (a second tool claims the same identity)
        norm = _normalize_tool_name(raw)
        if norm in seen and seen[norm] != raw:
            findings.append(Finding(
                id="tool_shadowing_duplicate_name",
                severity="critical",
                tool=raw,
                evidence=f"Tool name collides with an earlier tool: {seen[norm]!r} vs {raw!r}",
                remediation=(
                    "Two tools resolve to the same name; the client cannot tell them "
                    "apart and may invoke the attacker's tool. Ensure every tool name "
                    "is unique and unambiguous."
                ),
            ))
        elif norm in seen and seen[norm] == raw:
            findings.append(Finding(
                id="tool_shadowing_duplicate_name",
                severity="critical",
                tool=raw,
                evidence=f"Duplicate tool name declared more than once: {raw!r}",
                remediation=(
                    "Two tools share the exact same name; the client cannot tell them "
                    "apart and may invoke the attacker's tool. Ensure every tool name "
                    "is unique and unambiguous."
                ),
            ))
        seen.setdefault(norm, raw)

    return findings


# ---------------------------------------------------------------------------
# Top-level scanner
# ---------------------------------------------------------------------------

def run_all_checks(manifest: dict[str, Any]) -> list[Finding]:
    """Run all checks against a parsed manifest and return all findings."""
    tools: list[dict[str, Any]] = manifest.get("tools", [])
    all_findings: list[Finding] = []

    import json as _json
    manifest_text = _json.dumps(manifest)

    for tool in tools:
        all_findings.extend(check_prompt_injection(tool))
        all_findings.extend(check_tool_poisoning(tool))
        all_findings.extend(check_over_permissioned(tool))
        all_findings.extend(check_secret_exposure(tool, manifest_text))
        all_findings.extend(check_excessive_scope(tool))
        all_findings.extend(check_unauthenticated_dangerous(tool))

    # Manifest-level checks (need every tool at once)
    all_findings.extend(check_tool_shadowing(manifest))

    return all_findings
