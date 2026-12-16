"""Benchmark AWS credential pairing classification without running a repository scan.

Run from the backend directory:
    python tools/benchmark/aws_pairing_benchmark.py

This evaluates assess_aws_credential() directly. It does NOT measure secret detection,
Git-history scanning, API behavior, or end-to-end scan performance.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

BACKEND_ROOT = Path(__file__).resolve().parents[2]
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))

from app.detection.aws_credentials import (  # noqa: E402
    COMPLETE_CREDENTIAL_PAIR,
    IDENTIFIER_ONLY,
    PAIRING_UNASSESSED,
    SECRET_COMPONENT_ONLY,
    assess_aws_credential,
)

AWS_ID = "AKIA" + "A1B2C3D4E5F6G7H8"
AWS_SECRET = "aB3dE5gH7jK9mN2pQ4rS6tU8vW0xY1zA2bC4dE6f"


def assignment(rule_id: str, value: str) -> str:
    if rule_id == "SEC-RULE-AWS-ID-001":
        return f"aws_access_key_id = {value}"
    return f"aws_secret_access_key = {value}"


def target_result(
    content: str,
    rule_id: str,
    value: str,
    *,
    is_historical: bool = False,
) -> str:
    offset = content.find(value)
    if offset < 0:
        raise ValueError(f"Target value not found in fixture for {rule_id}")
    return assess_aws_credential(
        content, offset, rule_id, is_historical=is_historical
    )


def make_case(
    case_id: str,
    category: str,
    content: str,
    targets: list[dict[str, str]],
    *,
    is_historical: bool = False,
    score: bool = True,
    note: str = "",
) -> dict[str, Any]:
    results = []
    for target in targets:
        actual = target_result(
            content,
            target["rule_id"],
            target["value"],
            is_historical=is_historical,
        )
        results.append(
            {
                "component": target["component"],
                "expected": target["expected"],
                "actual": actual,
                "passed": actual == target["expected"],
            }
        )
    return {
        "case_id": case_id,
        "category": category,
        "scored": score,
        "note": note,
        "results": results,
    }


def main() -> int:
    id_line = assignment("SEC-RULE-AWS-ID-001", AWS_ID)
    secret_line = assignment("SEC-RULE-AWS-001", AWS_SECRET)

    cases = [
        make_case(
            "ini_id_only",
            "supported_ini",
            "[default]\n" + id_line + "\nregion = ap-south-1\n",
            [{"component": "access_key_id", "rule_id": "SEC-RULE-AWS-ID-001",
              "value": AWS_ID, "expected": IDENTIFIER_ONLY}],
            note="An ID without a nearby secret key remains identifier-only.",
        ),
        make_case(
            "ini_secret_only",
            "supported_ini",
            "[default]\n" + secret_line + "\nregion = ap-south-1\n",
            [{"component": "secret_access_key", "rule_id": "SEC-RULE-AWS-001",
              "value": AWS_SECRET, "expected": SECRET_COMPONENT_ONLY}],
            note="A secret key without a nearby ID remains a standalone component.",
        ),
        make_case(
            "ini_same_profile_pair",
            "supported_ini",
            "[default]\n" + id_line + "\n" + secret_line + "\n",
            [
                {"component": "access_key_id", "rule_id": "SEC-RULE-AWS-ID-001",
                 "value": AWS_ID, "expected": COMPLETE_CREDENTIAL_PAIR},
                {"component": "secret_access_key", "rule_id": "SEC-RULE-AWS-001",
                 "value": AWS_SECRET, "expected": COMPLETE_CREDENTIAL_PAIR},
            ],
            note="Both components in the same profile should be classified as a pair.",
        ),
        make_case(
            "ini_different_profiles",
            "supported_ini",
            "[profile-a]\n" + id_line + "\n\n[profile-b]\n" + secret_line + "\n",
            [
                {"component": "access_key_id", "rule_id": "SEC-RULE-AWS-ID-001",
                 "value": AWS_ID, "expected": IDENTIFIER_ONLY},
                {"component": "secret_access_key", "rule_id": "SEC-RULE-AWS-001",
                 "value": AWS_SECRET, "expected": SECRET_COMPONENT_ONLY},
            ],
            note="INI section headers must prevent cross-profile pairing.",
        ),
        make_case(
            "ini_too_far_apart",
            "supported_ini",
            "[default]\n" + id_line + "\nregion = ap-south-1\n"
            "output = json\ncli_pager =\n" + secret_line + "\n",
            [
                {"component": "access_key_id", "rule_id": "SEC-RULE-AWS-ID-001",
                 "value": AWS_ID, "expected": IDENTIFIER_ONLY},
                {"component": "secret_access_key", "rule_id": "SEC-RULE-AWS-001",
                 "value": AWS_SECRET, "expected": SECRET_COMPONENT_ONLY},
            ],
            note="Components beyond the configured three-line distance should not pair.",
        ),
        make_case(
            "historical_single_added_line",
            "historical_uncertainty",
            id_line,
            [{"component": "access_key_id", "rule_id": "SEC-RULE-AWS-ID-001",
              "value": AWS_ID, "expected": PAIRING_UNASSESSED}],
            is_historical=True,
            note="A single historical added line cannot establish whether a counterpart exists.",
        ),
        make_case(
            "json_separate_objects_probe",
            "unsupported_boundary_probe",
            '{\n  "profile_a": {\n    "aws_access_key_id": "' + AWS_ID
            + '"\n  },\n  "profile_b": {\n    "aws_secret_access_key": "' + AWS_SECRET
            + '"\n  }\n}\n',
            [
                {"component": "access_key_id", "rule_id": "SEC-RULE-AWS-ID-001",
                 "value": AWS_ID, "expected": IDENTIFIER_ONLY},
                {"component": "secret_access_key", "rule_id": "SEC-RULE-AWS-001",
                 "value": AWS_SECRET, "expected": SECRET_COMPONENT_ONLY},
            ],
            score=False,
            note="Probe only: current helper has INI section boundaries, not JSON object-scope parsing.",
        ),
        make_case(
            "yaml_separate_objects_probe",
            "unsupported_boundary_probe",
            "profile_a:\n  aws_access_key_id: " + AWS_ID
            + "\nprofile_b:\n  aws_secret_access_key: " + AWS_SECRET + "\n",
            [
                {"component": "access_key_id", "rule_id": "SEC-RULE-AWS-ID-001",
                 "value": AWS_ID, "expected": IDENTIFIER_ONLY},
                {"component": "secret_access_key", "rule_id": "SEC-RULE-AWS-001",
                 "value": AWS_SECRET, "expected": SECRET_COMPONENT_ONLY},
            ],
            score=False,
            note="Probe only: current helper does not parse YAML mapping scopes.",
        ),
    ]

    scored = [r for c in cases if c["scored"] for r in c["results"]]
    passed = sum(r["passed"] for r in scored)
    failed = len(scored) - passed
    probes = [r for c in cases if not c["scored"] for r in c["results"]]
    probe_failures = [r for r in probes if not r["passed"]]

    report = {
        "benchmark": "SecretSentry AWS credential pairing classification",
        "scope": (
            "Direct unit-level assessment of AWS pairing metadata. "
            "Does not measure secret detection, repository scans, Git history, API behavior, or runtime."
        ),
        "scored_cases": len(scored),
        "scored_passed": passed,
        "scored_failed": failed,
        "scored_accuracy": round(passed / len(scored), 4) if scored else None,
        "boundary_probe_results": len(probes),
        "boundary_probe_failures": len(probe_failures),
        "cases": cases,
    }

    output = BACKEND_ROOT / "tools" / "benchmark" / "aws-pairing-results.json"
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(report, indent=2), encoding="utf-8")

    print("AWS pairing classification benchmark")
    print(f"Scored results: {passed}/{len(scored)} passed; {failed} failed")
    print(f"Scored accuracy: {report['scored_accuracy']:.1%}")
    print(
        f"Boundary probes: {len(probe_failures)}/{len(probes)} failed "
        "(reported separately; excluded from scored accuracy)"
    )
    print("\nCase results:")
    for case in cases:
        label = "SCORED" if case["scored"] else "BOUNDARY PROBE"
        print(f"\n[{label}] {case['case_id']}")
        for result in case["results"]:
            status = "PASS" if result["passed"] else "FAIL"
            print(
                f"  {status}: {result['component']} "
                f"expected={result['expected']} actual={result['actual']}"
            )
        if case["note"]:
            print(f"  Note: {case['note']}")
    print(f"\nJSON report: {output}")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
