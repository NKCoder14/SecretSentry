from datetime import UTC, datetime
from types import SimpleNamespace
from uuid import uuid4
import asyncio
import json

from app.api import routes
from app.api.schemas import JobSummary, JobStatus
from app.detection.aws_credentials import (
    COMPLETE_CREDENTIAL_PAIR,
    IDENTIFIER_ONLY,
    PAIRING_UNASSESSED,
    SECRET_COMPONENT_ONLY,
)
from app.detection.engine import DetectionEngine
from app.services.scan_service import ScanService


AWS_ID = "AKIA1234567890ABCDEF"
AWS_SECRET = "AbCdEfGhIjKlMnOpQrStUvWxYz1234567890ABCD"
NOW = datetime.now(UTC)


def scan(content: str, *, historical: bool = False, engine=None):
    engine = engine or DetectionEngine(salt=b"integration-assessment-salt")
    return engine.scan_content(
        content=content,
        file_path="config/aws.env",
        commit_hash="a" * 40,
        author="Integration Test",
        email="test@example.invalid",
        commit_date=NOW,
        is_historical=historical,
    )


def test_current_head_pair_assessment_survives_scan_service_consolidation():
    service = ScanService(uuid4())
    content = (
        f'AWS_ACCESS_KEY_ID="{AWS_ID}"\n'
        f'AWS_SECRET_ACCESS_KEY="{AWS_SECRET}"\n'
    )
    initial = scan(content, engine=service.detection_engine)

    consolidated = service._consolidate_findings(initial)
    aws_findings = [
        finding for finding in consolidated
        if finding["rule_id"].startswith("SEC-RULE-AWS")
    ]

    assert len(aws_findings) == 2
    assert {finding["credential_assessment"] for finding in aws_findings} == {
        COMPLETE_CREDENTIAL_PAIR
    }
    assert len({finding["internal_fingerprint"] for finding in aws_findings}) == 2
    # detector_category is stored as a string in the internal finding dictionary.
    assert {finding["detector_category"] for finding in aws_findings} == {
        "IDENTIFIER", "SECRET_KEY"
    }


def test_historical_single_added_line_remains_pairing_unassessed():
    findings = scan(
        f'AWS_ACCESS_KEY_ID="{AWS_ID}"',
        historical=True,
    )
    aws_id = next(
        finding for finding in findings
        if finding["rule_id"] == "SEC-RULE-AWS-ID-001"
    )
    assert aws_id["credential_assessment"] == PAIRING_UNASSESSED


def test_repeated_same_aws_identifier_counts_distinct_locations_only():
    engine = DetectionEngine(salt=b"repeat-assessment-salt")
    single_location = f'AWS_ACCESS_KEY_ID="{AWS_ID}"'

    first = scan(single_location, engine=engine)
    repeated_scan = scan(single_location, engine=engine)

    assert len(first) == 1
    assert repeated_scan == []

    # The same identifier at a second physical source location is a real
    # occurrence and must still be counted, even though the secret is the same.
    two_locations = f'{single_location}\n{single_location}'
    additional_location_scan = scan(two_locations, engine=engine)
    assert additional_location_scan == []

    final = engine.dedup.get_findings()
    assert len(final) == 1
    assert final[0]["credential_assessment"] == IDENTIFIER_ONLY
    assert final[0]["total_occurrences"] == 2
    assert len(final[0]["occurrences"]) == 2


def test_api_serializer_preserves_assessment_and_excludes_internal_secret_fields():
    findings = scan(
        f'AWS_ACCESS_KEY_ID="{AWS_ID}"',
    )
    aws_id = next(
        finding for finding in findings
        if finding["rule_id"] == "SEC-RULE-AWS-ID-001"
    )

    serialized = routes._serialize_finding(aws_id).model_dump(mode="json")
    assert serialized["credential_assessment"] == IDENTIFIER_ONLY
    assert "raw_secret" not in serialized
    assert "internal_fingerprint" not in serialized
    assert AWS_ID not in json.dumps(serialized)


def test_completed_scan_poll_response_preserves_credential_assessment(monkeypatch):
    findings = scan(f'AWS_ACCESS_KEY_ID="{AWS_ID}"')
    job_id = uuid4()
    job = SimpleNamespace(
        job_id=job_id,
        status=JobStatus.COMPLETED,
        scan_outcome="FINDINGS_DETECTED",
        error_message=None,
        error_code=None,
        progress_stage="Completed",
        progress_current=1,
        progress_total=1,
        created_at=NOW,
        started_at=NOW,
        completed_at=NOW,
        findings=findings,
        commits_scanned=1,
        historical_cutoff_reached=False,
        files_scanned=1,
        file_count_cap_reached=False,
        historical_hunks_scanned=0,
        historical_data_cap_reached=False,
        skipped_files=[],
    )
    monkeypatch.setattr(routes.job_manager, "get_job", lambda requested_id: job)

    response = asyncio.run(routes.get_scan_status(job_id))

    # A valid, non-expired completed job returns the JobStatusResponse model.
    assert response.findings is not None
    aws_id_finding = next(
        finding for finding in response.findings
        if finding.rule_id == "SEC-RULE-AWS-ID-001"
    )
    assert aws_id_finding.credential_assessment == IDENTIFIER_ONLY


def _completed_status_response(assessment: str):
    finding = routes.Finding(
        finding_id=uuid4(),
        rule_id="SEC-RULE-AWS-ID-001",
        rule_name="AWS Access Key ID",
        detector_category="IDENTIFIER",
        credential_assessment=assessment,
        severity="MEDIUM",
        confidence="HIGH",
        presence="CURRENT_HEAD",
        masked_value="AKIA**************",
        total_occurrences=1,
        occurrences=[],
        remediation=routes.Remediation(
            priority_1_revocation="Revoke it",
            priority_2_audit="Audit usage",
            priority_3_history="Review history",
            priority_4_prevention="Use managed credentials",
        ),
    )
    return SimpleNamespace(
        status=JobStatus.COMPLETED,
        scan_outcome="FINDINGS_DETECTED",
        job_id=uuid4(),
        created_at=NOW,
        completed_at=NOW,
        summary=JobSummary(total_unique_findings=1, total_occurrences=1),
        findings=[finding],
    )


def test_json_export_preserves_assessment_without_raw_secret(monkeypatch):
    status_response = _completed_status_response(COMPLETE_CREDENTIAL_PAIR)
    monkeypatch.setattr(
        routes, "get_scan_status",
        lambda job_id: _async_value(status_response),
    )
    monkeypatch.setattr(
        routes.job_manager, "get_job",
        lambda job_id: SimpleNamespace(repository_url="https://github.com/example/repo"),
    )

    response = asyncio.run(
        routes.export_scan_report(status_response.job_id, format="json")
    )
    payload = json.loads(response.body)
    finding = payload["findings"][0]

    assert finding["credential_assessment"] == COMPLETE_CREDENTIAL_PAIR
    assert "raw_secret" not in finding
    assert "hmac_fingerprint" not in finding


def test_markdown_export_displays_credential_assessment(monkeypatch):
    status_response = _completed_status_response(SECRET_COMPONENT_ONLY)
    monkeypatch.setattr(
        routes, "get_scan_status",
        lambda job_id: _async_value(status_response),
    )
    monkeypatch.setattr(
        routes.job_manager, "get_job",
        lambda job_id: SimpleNamespace(repository_url="https://github.com/example/repo"),
    )

    response = asyncio.run(
        routes.export_scan_report(status_response.job_id, format="markdown")
    )
    markdown = response.body.decode("utf-8")
    assert "**Credential Assessment:** `SECRET_COMPONENT_ONLY`" in markdown


async def _async_value(value):
    return value
