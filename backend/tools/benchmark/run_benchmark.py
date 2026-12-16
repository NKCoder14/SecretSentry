"""Run SecretSentry's detector against the local benchmark corpus.

The current-tree metrics cover only the 100 manifest-labelled files.
The separate history check feeds the historical commit's file content to the
detector; it checks detector behavior, not the complete repository-scan
service's Git traversal or performance.
"""
from __future__ import annotations

import json
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

BACKEND = Path(__file__).resolve().parents[2]
if str(BACKEND) not in sys.path:
    sys.path.insert(0, str(BACKEND))

from app.detection.engine import DetectionEngine  # noqa: E402

ROOT = Path(__file__).resolve().parent
CORPUS = ROOT / "corpus"
MANIFEST = ROOT / "manifest.json"
REPORT = ROOT / "secretsentry-results.json"
SALT = b"secretsentry-benchmark-only-salt"


def scan_text(engine: DetectionEngine, content: str, file_path: str, historical: bool = False):
    return engine.scan_content(
        content=content,
        file_path=file_path,
        commit_hash="BENCHMARK-HISTORY" if historical else "BENCHMARK-HEAD",
        author="SecretSentry Benchmark",
        email="benchmark@example.invalid",
        commit_date=datetime.now(timezone.utc),
        is_historical=historical,
    )


def calculate_metrics(expected_positive: int, expected_negative: int, tp: int, fp: int) -> dict[str, Any]:
    fn = expected_positive - tp
    tn = expected_negative - fp
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    return {
        "true_positives": tp,
        "false_positives": fp,
        "false_negatives": fn,
        "true_negatives": tn,
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1": round(f1, 4),
    }


def git_output(repo: Path, *args: str) -> str:
    completed = subprocess.run(
        ["git", *args],
        cwd=repo,
        check=True,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    return completed.stdout


def evaluate_history(engine: DetectionEngine, history_case: dict[str, Any]) -> dict[str, Any]:
    repo = CORPUS / history_case["repo_path"]
    branch = history_case["branch"]
    secret_file = history_case["secret_file"]

    # Resolve the commit that introduced the file on the requested branch.
    commits = git_output(
        repo, "log", branch, "--diff-filter=A", "--format=%H", "--", secret_file
    ).splitlines()
    if not commits:
        return {
            "status": "ERROR",
            "detected_in_history": False,
            "absent_from_current_tree": not (repo / secret_file).exists(),
            "expected_historical_detection": history_case["expected_historical_detection"],
            "error": "Could not find the commit that introduced the historical fixture.",
        }

    historical_content = git_output(repo, "show", f"{commits[0]}:{secret_file}")
    findings = scan_text(
        engine,
        historical_content,
        f"{history_case['repo_path']}/{secret_file}",
        historical=True,
    )
    current_tree_absent = not (repo / secret_file).exists()
    detected = bool(findings)
    expected = bool(history_case["expected_historical_detection"])
    passed = detected == expected and current_tree_absent == bool(
        history_case["expected_current_tree_detection"] is False
    )

    return {
        "status": "PASS" if passed else "MISMATCH",
        "detected_in_history": detected,
        "expected_historical_detection": expected,
        "absent_from_current_tree": current_tree_absent,
        "expected_current_tree_detection": history_case["expected_current_tree_detection"],
        "finding_count": len(findings),
        "rule_ids": sorted({str(f.get("rule_id")) for f in findings}),
        "commit": commits[0],
        "evaluation_scope": (
            "Detector-only historical content check. This does not exercise "
            "ScanService/Git traversal, all-ref discovery, or full scan runtime."
        ),
    }


def main() -> int:
    if not MANIFEST.exists() or not CORPUS.exists():
        print("Benchmark corpus missing. Run: python tools/benchmark/generate_corpus.py")
        return 2

    manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))
    cases = manifest.get("cases", {})
    if not cases:
        print("Manifest contains no cases.")
        return 2

    engine = DetectionEngine(salt=SALT)
    details: list[dict[str, Any]] = []
    tp = fp = 0
    positive_total = negative_total = 0
    started = time.perf_counter()

    for case_id, case in cases.items():
        expected = bool(case["expected_detection"])
        positive_total += int(expected)
        negative_total += int(not expected)

        file_path = CORPUS / case["path"]
        content = file_path.read_text(encoding="utf-8")
        findings = scan_text(engine, content, case["path"])
        detected = bool(findings)

        if expected and detected:
            tp += 1
        elif not expected and detected:
            fp += 1

        details.append({
            "case_id": case_id,
            "category": case.get("category"),
            "expected_detection": expected,
            "detected": detected,
            "outcome": (
                "TP" if expected and detected else
                "FN" if expected else
                "FP" if detected else
                "TN"
            ),
            "finding_count": len(findings),
            "rule_ids": sorted({str(f.get("rule_id")) for f in findings}),
            "file": case["path"],
        })

    elapsed = time.perf_counter() - started
    metrics = calculate_metrics(positive_total, negative_total, tp, fp)
    history = evaluate_history(engine, manifest["history_case"])

    result = {
        "schema_version": 2,
        "scanner": "SecretSentry",
        "corpus_cases": len(cases),
        "positive_cases": positive_total,
        "negative_cases": negative_total,
        **metrics,
        "detector_runtime_seconds": round(elapsed, 6),
        "runtime_scope": (
            "Time to call DetectionEngine.scan_content for the 100 current-tree "
            "case files; excludes cloning, Git traversal, API overhead, and setup."
        ),
        "history_evaluation": history,
        "details": details,
        "caveat": (
            "Synthetic deterministic corpus. Metrics describe only these "
            "labelled fixtures, not general real-world accuracy. Compare other "
            "scanners using the same positive/negative directories and keep "
            "historical scanning results separate."
        ),
    }
    REPORT.write_text(json.dumps(result, indent=2), encoding="utf-8")

    print("SecretSentry benchmark")
    print(
        f"  Cases={len(cases)} Positive={positive_total} Negative={negative_total}"
    )
    print(
        f"  TP={metrics['true_positives']} FP={metrics['false_positives']} "
        f"FN={metrics['false_negatives']} TN={metrics['true_negatives']}"
    )
    print(
        f"  Precision={metrics['precision']:.3f} "
        f"Recall={metrics['recall']:.3f} F1={metrics['f1']:.3f}"
    )
    print(f"  Detector runtime={elapsed:.4f}s")
    print(
        "  History fixture: "
        f"{history.get('status')} "
        f"(detected={history.get('detected_in_history')}, "
        f"absent_from_current_tree={history.get('absent_from_current_tree')})"
    )
    print(f"  Report: {REPORT}")

    mismatches = 0
    for row in details:
        status = "PASS" if row["outcome"] in ("TP", "TN") else "MISMATCH"
        if status == "MISMATCH":
            mismatches += 1
        print(f"  {status:8} {row['case_id']}: {row['rule_ids']}")

    return 0 if mismatches == 0 and history.get("status") == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
