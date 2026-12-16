#!/usr/bin/env python3
"""Compare SecretSentry, Gitleaks, and TruffleHog against one labelled corpus.

Run from backend:
  python tools/benchmark/compare_scanners.py

Optional paths:
  python tools/benchmark/compare_scanners.py --benchmark-dir tools/benchmark
"""
from __future__ import annotations

import argparse
import json
import re
from collections import defaultdict
from pathlib import Path
from typing import Any


def read_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8-sig"))


def norm_path(value: str) -> str:
    value = value.replace("\\", "/")
    value = re.sub(r"/+", "/", value)
    return value.lstrip("./").lower()


def map_path_to_case(path_value: str, cases: dict[str, dict]) -> str | None:
    candidate = norm_path(path_value)
    matches = [
        case_id for case_id, item in cases.items()
        if candidate == norm_path(item["path"])
        or candidate.endswith("/" + norm_path(item["path"]))
    ]
    if len(matches) == 1:
        return matches[0]
    # Basename fallback only when it is unique in the manifest.
    basename = candidate.rsplit("/", 1)[-1]
    matches = [
        case_id for case_id, item in cases.items()
        if norm_path(item["path"]).rsplit("/", 1)[-1] == basename
    ]
    return matches[0] if len(matches) == 1 else None


def load_gitleaks(path: Path) -> list[str]:
    data = read_json(path)
    return [str(x.get("File", "")) for x in data if isinstance(x, dict) and x.get("File")]


def load_trufflehog(path: Path) -> list[str]:
    raw = path.read_bytes()
    text = raw.decode("utf-16") if raw.startswith((b"\xff\xfe", b"\xfe\xff")) else raw.decode("utf-8-sig")
    paths = []
    for line in text.splitlines():
        if not line.strip():
            continue
        item = json.loads(line)
        try:
            file_path = item["SourceMetadata"]["Data"]["Filesystem"]["file"]
        except (KeyError, TypeError):
            continue
        paths.append(str(file_path))
    return paths


def metrics(cases: dict[str, dict], detected: set[str]) -> dict[str, Any]:
    tp = fp = fn = tn = 0
    by_category: dict[str, dict[str, int]] = defaultdict(lambda: {"positive": 0, "detected": 0, "missed": 0, "negative": 0, "false_positives": 0})
    missed, false_positive = [], []
    for case_id, item in cases.items():
        expected = bool(item["expected_detection"])
        hit = case_id in detected
        category = item.get("category", "uncategorized")
        row = by_category[category]
        if expected:
            row["positive"] += 1
            if hit:
                tp += 1
                row["detected"] += 1
            else:
                fn += 1
                row["missed"] += 1
                missed.append(case_id)
        else:
            row["negative"] += 1
            if hit:
                fp += 1
                row["false_positives"] += 1
                false_positive.append(case_id)
            else:
                tn += 1
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    return {
        "TP": tp, "FP": fp, "FN": fn, "TN": tn,
        "precision": precision, "recall": recall, "f1": f1,
        "missed_cases": missed, "false_positive_cases": false_positive,
        "by_category": dict(sorted(by_category.items())),
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--benchmark-dir", type=Path, default=Path(__file__).resolve().parent)
    args = parser.parse_args()
    root = args.benchmark_dir.resolve()
    secret = read_json(root / "secretsentry-results.json")
    # The SecretSentry benchmark report carries the full 200-case labelled
    # ground truth. The standalone manifest may describe only the 100-case
    # baseline corpus, so derive case labels and paths from this report.
    cases = {
        item["case_id"]: {
            "path": item["file"],
            "expected_detection": bool(item["expected_detection"]),
            "category": item.get("category", "uncategorized"),
        }
        for item in secret["details"]
    }
    gitleaks_paths = load_gitleaks(root / "gitleaks-200-results.json")
    truffle_paths = load_trufflehog(root / "trufflehog-200-results.jsonl")

    raw = {
        "SecretSentry": {d["case_id"] for d in secret["details"] if d.get("detected")},
        "Gitleaks": set(),
        "TruffleHog": set(),
    }
    unmapped = {"Gitleaks": [], "TruffleHog": []}
    for scanner, paths in (("Gitleaks", gitleaks_paths), ("TruffleHog", truffle_paths)):
        for path in paths:
            case_id = map_path_to_case(path, cases)
            if case_id is None:
                unmapped[scanner].append(path)
            else:
                raw[scanner].add(case_id)

    report = {
        "corpus": {"cases": len(cases), "positives": sum(bool(x["expected_detection"]) for x in cases.values()),
                   "negatives": sum(not bool(x["expected_detection"]) for x in cases.values())},
        "scanners": {name: metrics(cases, hits) for name, hits in raw.items()},
        "unmapped_findings": unmapped,
        "runtime_notes": {
            "SecretSentry": secret.get("runtime_scope", "Not supplied"),
            "Gitleaks": "Reported filesystem scan time; includes scanner-specific filesystem traversal.",
            "TruffleHog": "Reported filesystem scan time; includes scanner-specific filesystem traversal.",
            "warning": "Runtime scopes are not equivalent. Do not rank speed from these numbers as a controlled benchmark."
        },
        "history": secret.get("history_evaluation", {}),
    }
    json_path = root / "scanner-comparison-results.json"
    md_path = root / "scanner-comparison-report.md"
    json_path.write_text(json.dumps(report, indent=2), encoding="utf-8")

    lines = [
        "# Secret scanner comparison",
        "",
        f"Corpus: {report['corpus']['cases']} cases ({report['corpus']['positives']} positive, {report['corpus']['negatives']} negative).",
        "",
        "| Scanner | TP | FP | FN | TN | Precision | Recall | F1 |",
        "|---|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for name, m in report["scanners"].items():
        lines.append(f"| {name} | {m['TP']} | {m['FP']} | {m['FN']} | {m['TN']} | {m['precision']:.1%} | {m['recall']:.1%} | {m['f1']:.1%} |")
    lines += ["", "## Category results", ""]
    for name, m in report["scanners"].items():
        lines += [f"### {name}", "", "| Category | Positives | Detected | Missed | Negatives | False positives |",
                  "|---|---:|---:|---:|---:|---:|"]
        for category, row in m["by_category"].items():
            lines.append(f"| {category} | {row['positive']} | {row['detected']} | {row['missed']} | {row['negative']} | {row['false_positives']} |")
        lines += ["", f"Missed cases: {', '.join(m['missed_cases']) or 'None'}",
                  f"False-positive cases: {', '.join(m['false_positive_cases']) or 'None'}", ""]
    lines += ["## Interpretation notes", "",
              "- A case counts as detected if at least one finding maps to its labelled file.",
              "- Findings are scored at case level, not by raw finding count; multiple findings in one file count as one detected case.",
              "- Unmapped findings are excluded from TP/FP/FN/TN and listed in the JSON report.",
              "- SecretSentry runtime is detector-only; Gitleaks and TruffleHog timings include filesystem scanning. Runtime is not an apples-to-apples comparison.",
              "- The corpus contains synthetic invalid fixtures. These scores do not establish real-world detection accuracy.",
              "- Historical Git detection is reported separately and is not included in current-tree corpus metrics.", ""]
    md_path.write_text("\n".join(lines), encoding="utf-8")
    print(f"Comparison written: {json_path}")
    print(f"Report written:     {md_path}")
    for name, m in report["scanners"].items():
        print(f"{name:12} TP={m['TP']} FP={m['FP']} FN={m['FN']} TN={m['TN']} "
              f"Precision={m['precision']:.3f} Recall={m['recall']:.3f} F1={m['f1']:.3f}")
    for name, paths in unmapped.items():
        print(f"{name} unmapped findings: {len(paths)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
