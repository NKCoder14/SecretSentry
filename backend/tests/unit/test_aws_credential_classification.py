from datetime import UTC, datetime

from app.api.schemas import Finding
from app.detection.engine import DetectionEngine
from app.detection.aws_credentials import (
    COMPLETE_CREDENTIAL_PAIR,
    IDENTIFIER_ONLY,
    PAIRING_UNASSESSED,
    SECRET_COMPONENT_ONLY,
)


def _scan(content: str, *, historical: bool = False) -> list[dict]:
    return DetectionEngine(salt=b"aws-assessment-test-salt").scan_content(
        content=content,
        file_path="config/aws.env",
        commit_hash="a" * 40,
        author="Test Author",
        email="test@example.invalid",
        commit_date=datetime(2026, 1, 1, tzinfo=UTC),
        is_historical=historical,
    )


def test_aws_access_key_id_alone_is_labeled_identifier_only():
    findings = _scan('AWS_ACCESS_KEY_ID="AKIA1234567890ABCDEF"')
    aws_id = next(f for f in findings if f["rule_id"] == "SEC-RULE-AWS-ID-001")
    assert aws_id["detector_category"] == "IDENTIFIER"
    assert aws_id["credential_assessment"] == IDENTIFIER_ONLY
    assert aws_id["severity"].value == "MEDIUM"


def test_aws_secret_key_alone_is_labeled_secret_component_only():
    secret = "AbCdEfGhIjKlMnOpQrStUvWxYz1234567890ABCD"
    findings = _scan(f'AWS_SECRET_ACCESS_KEY="{secret}"')
    aws_secret = next(
        f for f in findings
        if f["rule_id"] in {"SEC-RULE-AWS-001", "SEC-RULE-AWS-002"}
    )
    assert aws_secret["detector_category"] == "SECRET_KEY"
    assert aws_secret["credential_assessment"] == SECRET_COMPONENT_ONLY


def test_adjacent_explicit_aws_id_and_secret_are_assessed_as_pair_without_merging():
    secret = "AbCdEfGhIjKlMnOpQrStUvWxYz1234567890ABCD"
    findings = _scan(
        'AWS_ACCESS_KEY_ID="AKIA1234567890ABCDEF"\n'
        f'AWS_SECRET_ACCESS_KEY="{secret}"\n'
    )
    aws_findings = [f for f in findings if f["rule_id"].startswith("SEC-RULE-AWS")]
    assert len(aws_findings) == 2
    assert {f["credential_assessment"] for f in aws_findings} == {
        COMPLETE_CREDENTIAL_PAIR
    }
    assert len({f["internal_fingerprint"] for f in aws_findings}) == 2
    assert {f["detector_category"].value for f in aws_findings} == {
        "IDENTIFIER", "SECRET_KEY"
    }


def test_unrelated_aws_credentials_far_apart_are_not_paired():
    secret = "AbCdEfGhIjKlMnOpQrStUvWxYz1234567890ABCD"
    content = (
        'AWS_ACCESS_KEY_ID="AKIA1234567890ABCDEF"\n'
        "note_1=one\nnote_2=two\nnote_3=three\nnote_4=four\n"
        f'AWS_SECRET_ACCESS_KEY="{secret}"'
    )
    findings = _scan(content)
    aws_findings = [f for f in findings if f["rule_id"].startswith("SEC-RULE-AWS")]
    assert len(aws_findings) == 2
    assert {f["credential_assessment"] for f in aws_findings} == {
        IDENTIFIER_ONLY, SECRET_COMPONENT_ONLY
    }


def test_credentials_in_different_ini_profiles_are_not_paired():
    secret = "AbCdEfGhIjKlMnOpQrStUvWxYz1234567890ABCD"
    content = (
        "[default]\n"
        'aws_access_key_id = "AKIA1234567890ABCDEF"\n'
        "[profile production]\n"
        f'aws_secret_access_key = "{secret}"\n'
    )
    findings = _scan(content)
    aws_findings = [f for f in findings if f["rule_id"].startswith("SEC-RULE-AWS")]
    assert len(aws_findings) == 2
    assert {f["credential_assessment"] for f in aws_findings} == {
        IDENTIFIER_ONLY, SECRET_COMPONENT_ONLY
    }


def test_credentials_in_same_ini_profile_are_paired():
    secret = "AbCdEfGhIjKlMnOpQrStUvWxYz1234567890ABCD"
    content = (
        "[default]\n"
        'aws_access_key_id = "AKIA1234567890ABCDEF"\n'
        f'aws_secret_access_key = "{secret}"\n'
    )
    findings = _scan(content)
    aws_findings = [f for f in findings if f["rule_id"].startswith("SEC-RULE-AWS")]
    assert len(aws_findings) == 2
    assert {f["credential_assessment"] for f in aws_findings} == {
        COMPLETE_CREDENTIAL_PAIR
    }


def test_historical_single_line_does_not_claim_identifier_is_unpaired():
    findings = _scan('AWS_ACCESS_KEY_ID="AKIA1234567890ABCDEF"', historical=True)
    aws_id = next(f for f in findings if f["rule_id"] == "SEC-RULE-AWS-ID-001")
    assert aws_id["credential_assessment"] == PAIRING_UNASSESSED


def test_api_finding_schema_exposes_credential_assessment():
    assert Finding.model_fields["credential_assessment"].default == "NOT_APPLICABLE"


def test_deduplicated_finding_upgrades_when_pair_evidence_appears():
    from uuid import uuid4

    from app.detection.deduplication import DeduplicationEngine

    engine = DeduplicationEngine(salt=b"aws-assessment-dedup-salt")
    occurrence = {
        "occurrence_id": uuid4(),
        "file_path": "config/aws.env",
        "line_number": 1,
        "commit_hash": "a" * 40,
        "commit_date": datetime(2026, 1, 1, tzinfo=UTC),
        "commit_author": "Test Author",
        "presence": "CURRENT_HEAD",
        "context_lines": [],
    }
    secret = "AKIA1234567890ABCDEF"
    args = dict(
        secret=secret,
        masked_value="AKIA**************",
        occurrence=occurrence,
        rule_id="SEC-RULE-AWS-ID-001",
        rule_name="AWS Access Key ID",
        category="IDENTIFIER",
        severity="MEDIUM",
        confidence="HIGH",
    )
    engine.add_occurrence(**args, credential_assessment=IDENTIFIER_ONLY)
    engine.add_occurrence(**args, credential_assessment=COMPLETE_CREDENTIAL_PAIR)
    assert engine.get_findings()[0]["credential_assessment"] == COMPLETE_CREDENTIAL_PAIR


def test_api_serializer_preserves_aws_credential_assessment():
    from uuid import uuid4

    from app.api.routes import _serialize_finding

    finding = _serialize_finding({
        "finding_id": uuid4(),
        "rule_id": "SEC-RULE-AWS-ID-001",
        "rule_name": "AWS Access Key ID",
        "detector_category": "IDENTIFIER",
        "credential_assessment": COMPLETE_CREDENTIAL_PAIR,
        "severity": "MEDIUM",
        "confidence": "HIGH",
        "presence": "CURRENT_HEAD",
        "masked_value": "AKIA**************",
        "total_occurrences": 0,
        "occurrences": [],
        "remediation": {},
    })
    assert finding.credential_assessment == COMPLETE_CREDENTIAL_PAIR
