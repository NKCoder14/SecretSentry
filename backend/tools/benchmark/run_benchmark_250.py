"""Run SecretSentry's detector against the 250-case synthetic corpus.

This measures DetectionEngine.scan_content on the labelled current-tree
fixtures only. It does not measure cloning, Git history traversal, API
overhead, or full ScanService runtime.
"""
from __future__ import annotations

import json
import sys
import time
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

BACKEND = Path(__file__).resolve().parents[2]
if str(BACKEND) not in sys.path:
    sys.path.insert(0, str(BACKEND))

from app.detection.engine import DetectionEngine  # noqa: E402

ROOT = Path(__file__).resolve().parent
CORPUS = ROOT / "corpus_250"
MANIFEST = ROOT / "manifest_250.json"
REPORT = ROOT / "secretsentry-250-results.json"
SALT = b"secretsentry-benchmark-only-salt"


def scan_text(engine: DetectionEngine, content: str, file_path: str):
    return engine.scan_content(
        content=content,
        file_path=file_path,
        commit_hash="BENCHMARK-250",
        author="SecretSentry Benchmark",
        email="benchmark@example.invalid",
        commit_date=datetime.now(timezone.utc),
        is_historical=False,
    )


def calculate_metrics(
    expected_positive: int, expected_negative: int, tp: int, fp: int
) -> dict[str, Any]:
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


def main() -> int:
    if not MANIFEST.is_file():
        print(f"Manifest not found: {MANIFEST}")
        return 2
    if not CORPUS.is_dir():
        print(f"Corpus directory not found: {CORPUS}")
        print("Expected: tools/benchmark/corpus_250/")
        return 2

    manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))
    cases = manifest.get("cases")
    if not isinstance(cases, dict) or not cases:
        print("Manifest contains no valid 'cases' object.")
        return 2

    # Validate all fixture paths before starting so an incomplete corpus
    # cannot produce a misleading partial benchmark.
    missing = [
        (case_id, case.get("path"))
        for case_id, case in cases.items()
        if not isinstance(case, dict)
        or not isinstance(case.get("path"), str)
        or not (CORPUS / case["path"]).is_file()
    ]
    if missing:
        print(f"Missing or invalid fixture files: {len(missing)}")
        for case_id, path in missing[:20]:
            print(f"  {case_id}: {path}")
        if len(missing) > 20:
            print(f"  ... and {len(missing) - 20} more")
        return 2

    engine = DetectionEngine(salt=SALT)
    details: list[dict[str, Any]] = []
    category_totals: dict[str, dict[str, int]] = defaultdict(
        lambda: {"expected_positive": 0, "expected_negative": 0, "tp": 0, "fp": 0, "fn": 0, "tn": 0}
    )
    tp = fp = 0
    positive_total = negative_total = 0

    started = time.perf_counter()
    for case_id, case in cases.items():
        expected = bool(case["expected_detection"])
        category = str(case.get("category") or "uncategorized")
        positive_total += int(expected)
        negative_total += int(not expected)

        category_totals[category]["expected_positive"] += int(expected)
        category_totals[category]["expected_negative"] += int(not expected)

        relative_path = case["path"]
        content = (CORPUS / relative_path).read_text(encoding="utf-8")
        findings = scan_text(engine, content, relative_path)
        detected = bool(findings)

        if expected and detected:
            tp += 1
            category_totals[category]["tp"] += 1
            outcome = "TP"
        elif expected and not detected:
            category_totals[category]["fn"] += 1
            outcome = "FN"
        elif not expected and detected:
            fp += 1
            category_totals[category]["fp"] += 1
            outcome = "FP"
        else:
            category_totals[category]["tn"] += 1
            outcome = "TN"

        details.append({
            "case_id": case_id,
            "category": category,
            "expected_detection": expected,
            "detected": detected,
            "outcome": outcome,
            "finding_count": len(findings),
            "rule_ids": sorted({str(f.get("rule_id")) for f in findings}),
            "file": relative_path,
        })

    elapsed = time.perf_counter() - started
    metrics = calculate_metrics(positive_total, negative_total, tp, fp)

    category_metrics = {}
    for category, counts in sorted(category_totals.items()):
        cat_tp, cat_fp = counts["tp"], counts["fp"]
        cat_fn = counts["fn"]
        cat_precision = cat_tp / (cat_tp + cat_fp) if cat_tp + cat_fp else 0.0
        cat_recall = cat_tp / (cat_tp + cat_fn) if cat_tp + cat_fn else 0.0
        cat_f1 = (
            2 * cat_precision * cat_recall / (cat_precision + cat_recall)
            if cat_precision + cat_recall else 0.0
        )
        category_metrics[category] = {
            **counts,
            "precision": round(cat_precision, 4),
            "recall": round(cat_recall, 4),
            "f1": round(cat_f1, 4),
        }

    result = {
        "schema_version": 1,
        "scanner": "SecretSentry",
        "benchmark_name": manifest.get("benchmark_name", "SecretSentry 250-case benchmark"),
        "corpus_cases": len(cases),
        "positive_cases": positive_total,
        "negative_cases": negative_total,
        **metrics,
        "detector_runtime_seconds": round(elapsed, 6),
        "runtime_scope": (
            "Time to call DetectionEngine.scan_content for the manifest-labelled "
            "current-tree fixtures; excludes cloning, Git traversal, API overhead, "
            "and setup."
        ),
        "category_metrics": category_metrics,
        "details": details,
        "missed_cases": [row for row in details if row["outcome"] == "FN"],
        "false_positive_cases": [row for row in details if row["outcome"] == "FP"],
        "caveat": (
            "Synthetic deterministic fixtures with intentionally invalid values. "
            "Metrics describe only this corpus, not general real-world accuracy. "
            "AWS positive cases contain an access-key ID/secret-key pair; AWS IDs "
            "alone are labelled negative. Historical Git scanning is not evaluated."
        ),
    }
    REPORT.write_text(json.dumps(result, indent=2), encoding="utf-8")

    print("SecretSentry 250-case benchmark")
    print(f"  Cases={len(cases)} Positive={positive_total} Negative={negative_total}")
    print(
        f"  TP={metrics['true_positives']} FP={metrics['false_positives']} "
        f"FN={metrics['false_negatives']} TN={metrics['true_negatives']}"
    )
    print(
        f"  Precision={metrics['precision']:.3f} "
        f"Recall={metrics['recall']:.3f} F1={metrics['f1']:.3f}"
    )
    print(f"  Detector runtime={elapsed:.4f}s")
    print("\nCategory breakdown:")
    for category, values in category_metrics.items():
        print(
            f"  {category:24} TP={values['tp']:3} FP={values['fp']:3} "
            f"FN={values['fn']:3} TN={values['tn']:3}"
        )

    missed = [row for row in details if row["outcome"] == "FN"]
    false_positives = [row for row in details if row["outcome"] == "FP"]
    if missed:
        print("\nMissed cases:")
        for row in missed:
            print(f"  {row['case_id']} ({row['category']}) -> {row['file']}")
    if false_positives:
        print("\nFalse-positive cases:")
        for row in false_positives:
            print(f"  {row['case_id']} ({row['category']}) -> {row['file']}")
    if not missed and not false_positives:
        print("\nAll labelled cases matched expected outcomes.")

    print(f"\nReport: {REPORT}")
    return 0 if not missed and not false_positives else 1


if __name__ == "__main__":
    raise SystemExit(main())
