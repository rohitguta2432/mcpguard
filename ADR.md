# Architecture Decision Records

## ADR-001 — Rules-engine-first; LLM is optional and additive

**Context.** Security scanners must be trustworthy and CI-safe. LLM calls are
non-deterministic, cost money, require API keys, and add latency. The security
checks MCPGuard performs — regex matching on descriptions, binary name detection,
credential pattern matching, wildcard scope detection — are inherently
deterministic problems that a rules engine solves exactly, not probabilistically.

**Decision.** The core scanner ([`mcpguard/rules.py`](mcpguard/rules.py)) is a
pure-Python deterministic rules engine with zero third-party dependencies. The
LLM layer ([`mcpguard/llm.py`](mcpguard/llm.py)) is a thin optional wrapper that
can add a second-opinion judgement on ambiguous tool descriptions, activated only
via `LLM_PROVIDER=openai`. The default mock LLM is a no-op that passes findings
through unchanged so the agent loop, evals, and CI all run with no network.

**Consequences.**
- `python -m evals.run` runs on a bare Python interpreter with no installed deps
  (no venv required) and produces identical scores every run — a trustworthy
  regression gate.
- The LLM second-opinion is one env var away and adds zero risk of false
  negatives to the CI path.
- Trade-off: the rules engine is explicit — it finds only what it is written to
  find. Novel injection payloads outside the phrase list require a rule update,
  not just a better model. This is the right trade-off for a security gate: known
  bad patterns must be caught reliably; novelty detection is a research problem.

## ADR-002 — Deterministic eval gate with labeled fixture manifests

**Context.** A security scanner's value is measured by two numbers: recall (did
it catch every known bad thing?) and precision (did it stay quiet on clean
things?). Without a labeled fixture set and a gate that exits non-zero on
regression, those numbers are marketing copy.

**Decision.** Ship a set of fixture manifests (`evals/fixtures/`) covering each
of the six check categories — one fixture per vulnerability class plus multi-vuln
and multi-clean manifests — labeled in `evals/golden_dataset.json`. The scorer
([`evals/run.py`](evals/run.py)) computes:
- **critical/high recall** — was every vulnerable fixture detected at critical/high? (gate: 100%)
- **FP rate** — did any clean fixture produce a critical/high finding? (gate: 0%)
- **per-check recall** — which specific finding IDs were found vs expected?

The gate exits non-zero on any regression. The report is written to
`evals/report.json` (diffable in CI).

**Consequences.**
- The eval table in the README reflects real numbers from real manifests, not
  hand-waved claims.
- Adding a new check requires adding a corresponding fixture and golden entry —
  the gate enforces coverage.
- Trade-off: the golden dataset only covers patterns the team thought of. A
  separate red-team exercise is needed for novel attack surface.

## ADR-003 — SARIF-ish JSON + Markdown as the dual reporting format

**Context.** MCPGuard serves two audiences: developers reading output in a
terminal and CI pipelines/security tools consuming structured findings. SARIF
(Static Analysis Results Interchange Format) is the GitHub Advanced Security
standard for structured security findings and is the natural format for
tool-results integration. Markdown serves the human reader.

**Decision.** Every scan writes two files to `out/`:
- `<stem>.json` — a SARIF-inspired structure with `ruleId`, `level`, `message`,
  `locations`, and a `properties.remediation` field per finding. Intentionally
  not full SARIF (which has a complex schema) but compatible in the fields that
  matter for ingestion by GitHub code scanning or Semgrep policies.
- `<stem>.md` — a risk-grade header, severity table, and per-finding block with
  evidence and remediation, ready to post as a PR comment.

The CLI also prints a one-line-per-finding summary to stdout for fast terminal
feedback.

**Consequences.**
- A CI pipeline can `cat out/target.json | jq '.results[] | select(.level=="critical")'`
  to extract actionable findings without parsing text.
- The markdown file is paste-able into a GitHub PR description or Slack message.
- The exit-code gate (non-zero on critical/high) works independently of the
  report files, so `python -m mcpguard.scan target.json && deploy.sh` is a valid
  CI pattern even if the reports are never read.
- Trade-off: not full SARIF means no out-of-the-box GitHub Advanced Security
  upload. A thin SARIF adapter would be a natural next step.
