from __future__ import annotations

from uuid import uuid4

from app.detection.deduplication import DeduplicationEngine


def _occurrence(presence: str = "CURRENT_HEAD") -> dict:
    return {
        "occurrence_id": uuid4(),
        "file_path": "config.py",
        "line_number": 4,
        "commit_hash": "abc123",
        "commit_date": "2026-01-01T00:00:00Z",
        "commit_author": "Test <test@example.local>",
        "presence": presence,
        "context_lines": [],
    }


def test_specific_provider_rule_upgrades_generic_finding() -> None:
    engine = DeduplicationEngine(salt=b"x" * 32)
    secret = "ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"

    engine.add_occurrence(
        secret,
        "ghp_********789",
        _occurrence(),
        rule_id="SEC-RULE-GEN-001",
        rule_name="Generic API Key",
        category="SECRET_KEY",
        severity="HIGH",
        confidence="MEDIUM",
    )
    engine.add_occurrence(
        secret,
        "ghp_********789",
        _occurrence(),
        rule_id="SEC-RULE-GH-001",
        rule_name="GitHub Personal Access Token (classic)",
        category="SECRET_KEY",
        severity="CRITICAL",
        confidence="HIGH",
    )

    finding = engine.get_findings()[0]
    assert len(engine.get_findings()) == 1
    assert finding["rule_id"] == "SEC-RULE-GH-001"
    assert finding["rule_name"] == "GitHub Personal Access Token (classic)"
    assert finding["severity"] == "CRITICAL"
    assert finding["confidence"] == "HIGH"
    assert finding["total_occurrences"] == 2


def test_generic_rule_cannot_downgrade_specific_provider_rule() -> None:
    engine = DeduplicationEngine(salt=b"x" * 32)
    secret = "ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"

    engine.add_occurrence(
        secret,
        "ghp_********789",
        _occurrence(),
        rule_id="SEC-RULE-GH-001",
        rule_name="GitHub Personal Access Token (classic)",
        category="SECRET_KEY",
        severity="CRITICAL",
        confidence="HIGH",
    )
    engine.add_occurrence(
        secret,
        "ghp_********789",
        _occurrence(),
        rule_id="SEC-RULE-GEN-001",
        rule_name="Generic API Key",
        category="SECRET_KEY",
        severity="HIGH",
        confidence="MEDIUM",
    )

    finding = engine.get_findings()[0]
    assert finding["rule_id"] == "SEC-RULE-GH-001"
    assert finding["severity"] == "CRITICAL"
    assert finding["confidence"] == "HIGH"
    assert finding["total_occurrences"] == 2


def test_duplicate_matches_do_not_artificially_increase_confidence() -> None:
    engine = DeduplicationEngine(salt=b"x" * 32)
    secret = "generic-secret-value-123456"

    for _ in range(3):
        engine.add_occurrence(
            secret,
            "gene********456",
            _occurrence(),
            rule_id="SEC-RULE-GEN-001",
            rule_name="Generic API Key",
            category="SECRET_KEY",
            severity="HIGH",
            confidence="MEDIUM",
        )

    finding = engine.get_findings()[0]
    assert finding["total_occurrences"] == 3
    assert finding["confidence"] == "MEDIUM"


def test_presence_change_reclassifies_generic_finding() -> None:
    engine = DeduplicationEngine(salt=b"x" * 32)
    secret = "generic-secret-value-123456"

    engine.add_occurrence(
        secret,
        "gene********456",
        _occurrence("CURRENT_HEAD"),
        rule_id="SEC-RULE-GEN-001",
        rule_name="Generic API Key",
        category="SECRET_KEY",
        severity="HIGH",
        confidence="MEDIUM",
    )
    engine.add_occurrence(
        secret,
        "gene********456",
        _occurrence("HISTORICAL_ONLY"),
        rule_id="SEC-RULE-GEN-001",
        rule_name="Generic API Key",
        category="SECRET_KEY",
        severity="MEDIUM",
        confidence="MEDIUM",
    )

    finding = engine.get_findings()[0]
    assert finding["presence"] == "BOTH_CURRENT_AND_HISTORICAL"
    assert finding["severity"] == "HIGH"
    assert finding["confidence"] == "MEDIUM"
    assert finding["total_occurrences"] == 2


def test_scan_report_uses_upgraded_detector_metadata() -> None:
    from app.services.scan_service import ScanService

    service = ScanService(uuid4())
    secret = "ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
    generic_occurrence = _occurrence()
    fingerprint, _ = service.detection_engine.dedup.add_occurrence(
        secret,
        "ghp_********789",
        generic_occurrence,
        rule_id="SEC-RULE-GEN-001",
        rule_name="Generic API Key",
        category="SECRET_KEY",
        severity="HIGH",
        confidence="MEDIUM",
    )
    snapshot = {
        "internal_fingerprint": fingerprint,
        "rule_id": "SEC-RULE-GEN-001",
        "rule_name": "Generic API Key",
        "detector_category": "SECRET_KEY",
        "severity": "HIGH",
        "confidence": "MEDIUM",
        "presence": "CURRENT_HEAD",
        "occurrences": [generic_occurrence],
        "total_occurrences": 1,
        "remediation": {},
    }

    service.detection_engine.dedup.add_occurrence(
        secret,
        "ghp_********789",
        _occurrence(),
        rule_id="SEC-RULE-GH-001",
        rule_name="GitHub Personal Access Token (classic)",
        category="SECRET_KEY",
        severity="CRITICAL",
        confidence="HIGH",
    )

    report = service._consolidate_findings([snapshot])
    assert len(report) == 1
    assert report[0]["rule_id"] == "SEC-RULE-GH-001"
    assert report[0]["rule_name"] == "GitHub Personal Access Token (classic)"
    assert report[0]["severity"] == "CRITICAL"
    assert report[0]["confidence"] == "HIGH"
    assert report[0]["total_occurrences"] == 2
    assert "GitHub PATs" in report[0]["remediation"]["priority_1_revocation"]
