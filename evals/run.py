"""MCPGuard eval suite.

Runs the deterministic rules engine against a labeled fixture set and scores
two headline metrics:

  DETECTION RECALL   — every known vulnerability (critical/high) is found.
  PRECISION / FP     — clean manifests produce 0 critical/high findings.

Additionally reports per-check recall across all vulnerable fixtures.

    python -m evals.run            # deterministic (no key, no network)
    LLM_PROVIDER=openai \\
        python -m evals.run --real # also run LLM second-opinion layer

Gates (exits non-zero on regression):
  - critical/high recall = 100%
  - FP rate (critical/high on clean manifests) = 0%

All deps beyond stdlib are lazy-imported (only needed for --real mode).
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

FIXTURES_DIR = Path(__file__).parent / "fixtures"
DATASET_PATH = Path(__file__).parent / "golden_dataset.json"
REPORT_PATH = Path(__file__).parent / "report.json"

# CI gate thresholds
GATES = {
    "critical_high_recall": ("min", 1.0),    # must find every critical/high vuln
    "fp_rate_critical_high": ("max", 0.0),   # zero false positives on clean manifests
    "overall_recall": ("min", 1.0),          # find every declared expected finding id
}


def load_dataset() -> list[dict[str, Any]]:
    return json.loads(DATASET_PATH.read_text())


def load_fixture(fixture_name: str) -> dict[str, Any]:
    from mcpguard.loader import load_file
    return load_file(FIXTURES_DIR / fixture_name)


def run_rules(manifest: dict[str, Any]) -> list[Any]:
    from mcpguard.rules import run_all_checks
    return run_all_checks(manifest)


def findings_ids(findings: list[Any]) -> set[str]:
    return {f.id for f in findings}


def has_critical_high(findings: list[Any]) -> bool:
    return any(f.severity in ("critical", "high") for f in findings)


def score_case(case: dict[str, Any], findings: list[Any]) -> dict[str, Any]:
    found_ids = findings_ids(findings)
    expected_ids = set(case["expected_finding_ids"])
    label = case["label"]

    # Recall: what fraction of expected finding IDs were found?
    if expected_ids:
        id_recall = len(found_ids & expected_ids) / len(expected_ids)
        missing = sorted(expected_ids - found_ids)
    else:
        id_recall = 1.0
        missing = []

    # For vulnerable cases: did we find at least one critical/high?
    detected_critical_high = has_critical_high(findings) if label == "vulnerable" else None
    # For clean cases: did we produce any false positives (critical/high)?
    fp_critical_high = has_critical_high(findings) if label == "clean" else None

    return {
        "id": case["id"],
        "fixture": case["fixture"],
        "label": label,
        "expected_ids": sorted(expected_ids),
        "found_ids": sorted(found_ids),
        "id_recall": id_recall,
        "missing": missing,
        "total_findings": len(findings),
        "detected_critical_high": detected_critical_high,
        "fp_critical_high": fp_critical_high,
        "note": case.get("note", ""),
    }


def per_check_recall(rows: list[dict[str, Any]]) -> dict[str, float]:
    """Compute per-check recall across all vulnerable fixtures."""
    check_counts: dict[str, int] = {}
    check_hits: dict[str, int] = {}
    for row in rows:
        if row["label"] != "vulnerable":
            continue
        for eid in row["expected_ids"]:
            check_counts[eid] = check_counts.get(eid, 0) + 1
            if eid in row["found_ids"]:
                check_hits[eid] = check_hits.get(eid, 0) + 1
    return {
        k: check_hits.get(k, 0) / v
        for k, v in check_counts.items()
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run the MCPGuard eval suite.")
    parser.add_argument("--real", action="store_true",
                        help="Also run LLM second-opinion layer (requires LLM_PROVIDER=openai)")
    args = parser.parse_args(argv)

    dataset = load_dataset()
    rows = []

    for case in dataset:
        manifest = load_fixture(case["fixture"])
        findings = run_rules(manifest)

        if args.real:
            # Optional LLM second-opinion (lazy import)
            from mcpguard.llm import get_llm
            llm = get_llm()
            for tool in manifest.get("tools", []):
                tool_findings = [f for f in findings if f.tool == tool.get("name")]
                if tool_findings:
                    ids = [f.id for f in tool_findings]
                    verdict = llm.second_opinion(tool.get("name", ""), tool.get("description", ""), ids)
                    # In real mode we could filter dismissed findings; for now just annotate.
                    for f in tool_findings:
                        f.__dict__["llm_verdict"] = verdict  # type: ignore[attr-defined]

        rows.append(score_case(case, findings))

    # ------------------------------------------------------------------ metrics
    vulnerable_rows = [r for r in rows if r["label"] == "vulnerable"]
    clean_rows = [r for r in rows if r["label"] == "clean"]

    def mean(xs: list[float]) -> float:
        return sum(xs) / len(xs) if xs else 1.0

    critical_high_recall = mean([
        1.0 if r["detected_critical_high"] else 0.0
        for r in vulnerable_rows
    ])
    fp_rate = mean([
        1.0 if r["fp_critical_high"] else 0.0
        for r in clean_rows
    ])
    overall_recall = mean([r["id_recall"] for r in vulnerable_rows])

    metrics = {
        "critical_high_recall": critical_high_recall,
        "fp_rate_critical_high": fp_rate,
        "overall_recall": overall_recall,
    }
    per_check = per_check_recall(rows)

    # ------------------------------------------------------------------ print
    provider = "real" if args.real else "mock/rules-only"
    print(f"\nMCPGuard evals — {len(dataset)} cases — provider: {provider}\n")

    all_pass = True
    print("  Core gates:")
    for name, (direction, thr) in GATES.items():
        score = metrics[name]
        ok = score <= thr if direction == "max" else score >= thr
        all_pass &= ok
        cmp = "<=" if direction == "max" else ">="
        status = "PASS" if ok else "FAIL"
        print(f"  {status}  {name:<28} {score:6.1%}  ({cmp} {thr:.0%})")

    print("\n  Per-check recall (vulnerable fixtures):")
    for check_id, recall in sorted(per_check.items()):
        flag = "PASS" if recall >= 1.0 else "FAIL"
        print(f"  {flag}  {check_id:<40} {recall:6.1%}")

    # Per-case detail
    print("\n  Per-fixture detail:")
    for row in rows:
        status = "ok" if (
            (row["label"] == "vulnerable" and row["detected_critical_high"]) or
            (row["label"] == "clean" and not row["fp_critical_high"])
        ) else "!!"
        missing_str = f"  missing: {row['missing']}" if row["missing"] else ""
        print(f"  [{status}] {row['id']:<35} findings={row['total_findings']}{missing_str}")

    # Save report
    report = {
        "metrics": metrics,
        "per_check_recall": per_check,
        "rows": rows,
        "passed": all_pass,
    }
    REPORT_PATH.write_text(json.dumps(report, indent=2))
    print(f"\n  report -> {REPORT_PATH}")
    print(f"\n{'GATE PASSED' if all_pass else 'GATE FAILED'}\n")
    return 0 if all_pass else 1


if __name__ == "__main__":
    sys.exit(main())
