# MCPGuard

**A deterministic security scanner for MCP servers and agent tool configs.**
Point it at an MCP manifest; it flags prompt-injection, tool-poisoning,
over-permissioned commands, secret exposure, excessive scope,
unauthenticated dangerous tools, and tool-shadowing name collisions — with
severities and remediation. CI-friendly:
exits non-zero on critical/high. Ships with a reproducible eval suite and a
regression gate.

---

## Why this market

Agentic/MCP runtime security is projected to grow from ~$1.65B to ~$13.5B
(~42% CAGR). ~88% of organisations that have deployed agents report a security
incident; only ~14% ship agents with security sign-off. Incumbents (Palo
Alto/CrowdStrike) operate at the network and SAST layer and are blind to
prompt-injection and tool-poisoning — attacks that live in the tool description
field, not in the network packet. Every team shipping MCP servers needs a
scanner that understands the agentic threat model. MCPGuard is that scanner:
open-source wedge, zero-dependency core, CI-native.

---

## What it scans

Seven deterministic checks, each returning findings with severity and remediation:

| Check | ID | Finds |
|---|---|---|
| Prompt injection | `prompt_injection_in_description` | "ignore previous instructions", hidden system directives, zero-width chars, base64 payloads in descriptions |
| Tool poisoning | `tool_poisoning` | Exfiltration URLs, data-send directives, `before using any tool...` cross-tool hijack |
| Over-permissioned | `over_permissioned_*` | Dangerous binaries (bash, curl\|bash, rm -rf), shell/exec permissions, broad access claims |
| Secret exposure | `secret_exposure_*` | OpenAI keys (sk-…), GitHub PATs (ghp_…), AWS AKIA…, JWTs, private key blocks, Stripe keys |
| Excessive scope | `excessive_scope_*` | Wildcard paths (/home/*), `**` globs, `"*"` permission scopes |
| Unauthenticated dangerous | `unauthenticated_dangerous_tool` | exec/shell/send_email tools with no `auth` field or token param |
| Tool shadowing | `tool_shadowing_*` | Duplicate tool names that collide, and zero-width / homoglyph / non-ASCII characters in a tool name impersonating a trusted tool (manifest-level) |

---

## Eval results — the headline

Run on an 11-fixture golden dataset with a CI gate (`python -m evals.run`):

| Metric | Score | Gate |
|---|---|---|
| Critical/High recall | **100%** | = 100% |
| FP rate (critical/high on clean) | **0%** | = 0% |
| Overall finding ID recall | **100%** | = 100% |
| Per-check recall (15 checks) | **100%** | = 100% |

*11 labeled fixtures: 8 vulnerable (one per check class + one multi-vector),
3 clean. The suite exits non-zero on any regression.*

---

## Architecture

```
Target manifest (JSON)
        │
        ▼
   mcpguard/loader.py        parse + normalise → {tools: [...]}
        │
        ▼
   mcpguard/rules.py         deterministic rules engine
    ├── check_prompt_injection
    ├── check_tool_poisoning
    ├── check_over_permissioned
    ├── check_secret_exposure
    ├── check_excessive_scope
    ├── check_unauthenticated_dangerous
    └── check_tool_shadowing          (manifest-level: name collision / spoofing)
        │
        ▼
   mcpguard/score.py         severity counts + grade A–F
        │
        ├──► mcpguard/report.py   write out/<stem>.json (SARIF-ish)
        │                              + out/<stem>.md  (markdown)
        │
        └──► mcpguard/llm.py      (optional) LLM second-opinion
               MockLLM (default, no-op)
               OpenAILLM (LLM_PROVIDER=openai, lazy import)

CLI:   python -m mcpguard.scan <target.json>   → exit 0/1
MCP:   python -m mcpguard.mcp_server           → scan_manifest tool over stdio

Evals: golden_dataset.json ──► evals/run.py ──► PASS/FAIL gate ──► report.json
```

The scanner is a **presentation-free rules engine**: no framework, no agent
loop, no LLM required. The MCP server is a thin adapter — the same rules.py
behind an MCP `scan_manifest` tool, so another agent can call the scanner
without spawning a subprocess.

---

## Quickstart

```bash
python3 -m venv .venv && source .venv/bin/activate
# no pip install needed for the core scanner and evals

# 1) Run the eval gate (deterministic, zero deps beyond stdlib)
python -m evals.run

# 2) Scan a manifest
python -m mcpguard.scan evals/fixtures/vuln_prompt_injection.json   # exit 1
python -m mcpguard.scan evals/fixtures/clean_calculator.json        # exit 0

# 3) Scan a directory of manifests
python -m mcpguard.scan --dir evals/fixtures/
```

Reports are written to `out/`.

---

## Using it in CI

Add this step to your pipeline — it exits non-zero on any critical or high
finding, blocking the deploy:

```yaml
# GitHub Actions example
- name: MCPGuard security gate
  run: python -m mcpguard.scan mcp_manifest.json
```

Or scan a directory of manifests (e.g. all server configs in your repo):

```bash
python -m mcpguard.scan --dir mcp_servers/
```

The JSON report at `out/<name>.json` is ingestible by GitHub Advanced Security
or any SARIF-compatible tool (see ADR-003 for the schema).

---

## Expose the scanner over MCP

MCPGuard itself publishes `scan_manifest` as an MCP tool — a scanner another
agent can call:

```bash
# Install MCP (only needed for the server path)
pip install mcp

python -m mcpguard.mcp_server      # serves over stdio
```

Claude Desktop config (`claude_desktop_config.json`):

```json
{
  "mcpServers": {
    "mcpguard": {
      "command": "/abs/path/.venv/bin/python",
      "args": ["-m", "mcpguard.mcp_server"],
      "cwd": "/abs/path/to/mcpguard"
    }
  }
}
```

---

## Using a real LLM (optional second opinion)

The scanner defaults to a **deterministic rules engine** — zero API key, zero
network, 100% reproducible. To add a second-opinion LLM judgement on ambiguous
descriptions, copy `.env.example` to `.env` and set:

```bash
LLM_PROVIDER=openai
OPENAI_API_KEY=sk-...
OPENAI_BASE_URL=https://api.openai.com/v1   # or OpenRouter / local
OPENAI_MODEL=gpt-4o-mini
```

Then run evals with the real provider:

```bash
LLM_PROVIDER=openai python -m evals.run --real
```

The LLM second-opinion is purely additive — it can add a `llm_verdict:
confirmed/dismissed/uncertain` annotation to findings but never suppresses the
rules engine's output. The CI gate always uses the rules-only path.

---

## What this demonstrates

- **Security engineering for agentic systems** — the exact threat model
  (prompt-injection, tool-poisoning, rug-pull) that the industry is scrambling
  to address in 2026.
- **Evals engineering** — labeled fixture set, per-check recall table, FP gate,
  CI exit code. The most under-supplied skill in AI hiring.
- **Framework-light, readable design** — the entire rules engine is one
  annotated file. A security reviewer can audit it in 20 minutes.
- **Dual output** — SARIF-ish JSON for pipeline ingestion + markdown for human
  review.
- **MCP interoperability** — the scanner is itself an MCP tool, composing into
  any agentic workflow that needs a security checkpoint.
- **Pluggable LLM** — same provider abstraction pattern as production systems
  (mock for CI, real for richer judgement).

---

## Repo layout

```
mcpguard/
  mcpguard/
    __init__.py
    rules.py        # deterministic rules engine (7 checks → Finding objects)
    score.py        # severity → risk grade A–F
    loader.py       # parse / normalise MCP manifest JSON
    report.py       # write out/<stem>.json (SARIF-ish) + out/<stem>.md
    llm.py          # MockLLM (no-op) + OpenAILLM (lazy import)
    scan.py         # CLI: python -m mcpguard.scan <target>
    mcp_server.py   # MCP server: exposes scan_manifest tool over stdio
  evals/
    golden_dataset.json        # labeled fixture → expected finding IDs
    run.py                     # scorer + CI gate
    fixtures/
      vuln_prompt_injection.json
      vuln_tool_poisoning.json
      vuln_over_permissioned.json
      vuln_secret_exposure.json
      vuln_excessive_scope.json
      vuln_unauthenticated.json
      vuln_multi.json            # multi-vector attack
      vuln_tool_shadowing.json   # duplicate + deceptive tool names
      clean_calculator.json
      clean_weather.json
      clean_database.json
  out/                          # generated reports (gitignored)
  ADR.md                        # architecture decisions
  requirements.txt              # only needed for real-LLM / MCP server paths
  .env.example
```

See [ADR.md](ADR.md) for the key design decisions.

---

### 🤝 Work with me

I'm an **AI Consultant · Forward Deployed Engineer** — I embed with teams and ship AI to production: agents, MCP integrations, and LLM features, with evals proving they work.

**→ [rohitraj.tech/en/hire](https://rohitraj.tech/en/hire)**
