from __future__ import annotations
import logging
from datetime import UTC, datetime
from typing import Any
from uuid import UUID, uuid4
from fastapi import APIRouter, Query, status
from fastapi.responses import JSONResponse, Response
from app.api.schemas import (CancelResponse, ErrorCode, ErrorResponse, Finding, JobStatus, JobStatusResponse, Occurrence, Presence, Remediation, ScanRequest, ScanResponse, Severity)
from app.core.job_manager import job_manager
from app.services.scan_service import scan_repository
from app.utils.security import validate_github_url
from config.settings import ERROR_HTTP_STATUS, ERROR_MESSAGES, settings

logger = logging.getLogger("secretsentry.api")

router = APIRouter()

def create_error_response(error_code: ErrorCode, job_id: UUID | None = None) -> JSONResponse:
    """Create a standardized error response."""
    http_status = ERROR_HTTP_STATUS.get(error_code, 500)
    message = ERROR_MESSAGES.get(error_code, "An unknown error occurred")

    response_data = {"error_code": error_code, "message": message}
    if job_id:
        response_data["job_id"] = str(job_id)
    headers = {}
    if error_code == ErrorCode.ERR_SERVER_BUSY:
        headers["Retry-After"] = "30"
    return JSONResponse( status_code=http_status, content=response_data, headers=headers)


def job_to_response(job: JobStatusResponse) -> JobStatusResponse:
    """Convert internal job data to API response model."""
    return job


def _get(obj: dict | Any, key: str, default: Any = None) -> Any:
    """Safely get a value from a dict or object attribute."""
    if isinstance(obj, dict):
        return obj.get(key, default)
    return getattr(obj, key, default)


def _get_list(obj: dict | Any, key: str) -> list:
    """Safely get a list from a dict or object attribute."""
    val = _get(obj, key, [])
    return val if isinstance(val, list) else []


def _serialize_occurrence(o: dict | Any) -> Occurrence:
    """Serialize an occurrence (dict or object) to Occurrence model."""
    return Occurrence(
        occurrence_id=_get(o, "occurrence_id"),
        file_path=_get(o, "file_path", ""),
        line_number=_get(o, "line_number"),
        commit_hash=_get(o, "commit_hash", ""),
        commit_date=_get(o, "commit_date"),
        commit_author=_get(o, "commit_author", ""),
        presence=_get(o, "presence", Presence.CURRENT_HEAD),
        context_lines=_get_list(o, "context_lines"),
    )


def _serialize_remediation(r: dict | Any) -> Remediation:
    """Serialize remediation (dict or object) to Remediation model."""
    return Remediation(
        priority_1_revocation=_get(r, "priority_1_revocation", ""),
        priority_2_audit=_get(r, "priority_2_audit", ""),
        priority_3_history=_get(r, "priority_3_history", ""),
        priority_4_prevention=_get(r, "priority_4_prevention", ""),
    )


def _serialize_finding(f: dict | Any) -> Finding:
    """Serialize a finding (dict or object) to Finding model."""
    occurrences = [_serialize_occurrence(o) for o in _get_list(f, "occurrences")]
    remediation = _serialize_remediation(_get(f, "remediation", {}))

    return Finding(
        finding_id=_get(f, "finding_id"),
        rule_id=_get(f, "rule_id", ""),
        rule_name=_get(f, "rule_name", ""),
        detector_category=_get(f, "detector_category", ""),
        credential_assessment=_get(f, "credential_assessment", "NOT_APPLICABLE"),
        severity=_get(f, "severity", Severity.LOW),
        confidence=_get(f, "confidence", "LOW"),
        presence=_get(f, "presence", Presence.CURRENT_HEAD),
        masked_value=_get(f, "masked_value", ""),
        total_occurrences=_get(f, "total_occurrences", len(occurrences)),
        occurrences=occurrences,
        remediation=remediation,
    )


@router.post(
    "/scans",
    response_model=ScanResponse,
    status_code=status.HTTP_202_ACCEPTED,
    responses={
        400: {"model": ErrorResponse, "description": "Invalid URL"},
        404: {"model": ErrorResponse, "description": "Repository not found"},
        403: {"model": ErrorResponse, "description": "GitHub API rate limited"},
        422: {"model": ErrorResponse, "description": "Storage limit exceeded"},
        429: {"model": ErrorResponse, "description": "Too many concurrent scans"},
    },
)
async def create_scan(request: ScanRequest):
    """Initiate a new scan for a public GitHub repository."""
    url = str(request.repository_url)
    is_valid, error_msg = validate_github_url(url)
    if not is_valid:
        logger.warning(f"Invalid URL submitted: {url}")
        return create_error_response(ErrorCode.ERR_INVALID_URL)
    existing_job = job_manager.find_active_job_for_url(url)
    if existing_job:
        logger.info(f"Returning existing job {existing_job.job_id} for URL: {url}")
        return ScanResponse(
            job_id=existing_job.job_id,
            status=JobStatus.QUEUED,
            message="Scan job already in progress for this repository.",
            created_at=existing_job.created_at,
            poll_url=f"/api/v1/scans/{existing_job.job_id}",
        )
    if job_manager.active_job_count() >= settings.max_concurrent_scans:
        logger.warning("Concurrency limit reached, rejecting new scan")
        return create_error_response(ErrorCode.ERR_SERVER_BUSY)
    job_id = uuid4()
    job = job_manager.create_job(job_id=job_id, repository_url=url)
    logger.info(f"Created scan job {job_id} for {url}")

    import asyncio
    asyncio.create_task(run_scan_job(job_id))
    return ScanResponse(
        job_id=job_id,
        status=JobStatus.QUEUED,
        message="Scan job successfully queued.",
        created_at=job.created_at,
        poll_url=f"/api/v1/scans/{job_id}",
    )


async def run_scan_job(job_id: UUID):
    """Background task to execute the scan."""
    try:
        await scan_repository(job_id)
    except Exception as e:
        logger.exception(f"Scan job {job_id} failed with exception: {e}")
        job_manager.fail_job(job_id, ErrorCode.ERR_INTERNAL_FAILURE, str(e))


@router.get(
    "/scans/{job_id}",
    response_model=JobStatusResponse,
    responses={
        404: {"model": ErrorResponse, "description": "Job not found"},
        410: {"model": ErrorResponse, "description": "Job expired"},
    },
)


async def get_scan_status(job_id: UUID):
    """Get the current status and results of a scan job."""
    job = job_manager.get_job(job_id)
    if not job:
        return create_error_response(ErrorCode.ERR_JOB_NOT_FOUND, job_id)
    if job.completed_at:
        from config.settings import settings
        elapsed = (datetime.now(UTC) - job.completed_at).total_seconds()
        if elapsed > settings.report_retention_seconds:
            job_manager.delete_job(job_id)
            return create_error_response(ErrorCode.ERR_JOB_EXPIRED, job_id)
    response = JobStatusResponse(
        job_id=job.job_id,
        status=job.status,
        scan_outcome=job.scan_outcome,
        message=job.error_message,
        progress_stage=job.progress_stage,
        progress_current=job.progress_current,
        progress_total=job.progress_total,
        created_at=job.created_at,
        started_at=job.started_at,
        completed_at=job.completed_at,
        error_code=job.error_code,
    )
    if job.status == JobStatus.COMPLETED and job.scan_outcome:
        from app.api.schemas import (
            JobSummary,
            Presence,
            Severity,
        )
        findings = [_serialize_finding(f) for f in job.findings]
        severity_counts: dict[Severity, int] = dict.fromkeys(Severity.all_values(), 0)
        presence_counts: dict[Presence, int] = dict.fromkeys(Presence.all_values(), 0)
        for f in job.findings:
            sev_str = _get(f, "severity")
            pres_str = _get(f, "presence")
            if isinstance(sev_str, str) and sev_str in Severity.__members__:
                severity_counts[Severity(sev_str)] = severity_counts.get(Severity(sev_str), 0) + 1
            elif sev_str in severity_counts:
                severity_counts[sev_str] = severity_counts.get(sev_str, 0) + 1

            if isinstance(pres_str, str) and pres_str in Presence.__members__:
                presence_counts[Presence(pres_str)] = presence_counts.get(Presence(pres_str), 0) + 1
            elif pres_str in presence_counts:
                presence_counts[pres_str] = presence_counts.get(pres_str, 0) + 1
        total_occurrences = sum(
            _get(f, "total_occurrences", len(_get_list(f, "occurrences")))
            for f in job.findings
        )
        elapsed = 0.0
        if job.started_at and job.completed_at:
            elapsed = (job.completed_at - job.started_at).total_seconds()
        response.summary = JobSummary(
            total_unique_findings=len(job.findings),
            total_occurrences=total_occurrences,
            severity_counts=severity_counts,
            presence_counts=presence_counts,
            commits_scanned=job.commits_scanned,
            historical_cutoff_reached=job.historical_cutoff_reached,
            files_scanned=job.files_scanned,
            file_count_cap_reached=job.file_count_cap_reached,
            historical_hunks_scanned=job.historical_hunks_scanned,
            historical_data_cap_reached=job.historical_data_cap_reached,
            skipped_files_count=len(job.skipped_files),
            skipped_files=job.skipped_files,
            elapsed_seconds=elapsed,
        )
        response.findings = findings
    return response


@router.post(
    "/scans/{job_id}/cancel",
    response_model=CancelResponse,
    responses={
        404: {"model": ErrorResponse, "description": "Job not found"},
        410: {"model": ErrorResponse, "description": "Job expired"},
    },
)
async def cancel_scan(job_id: UUID):
    """Request cancellation of a running or queued scan job."""
    job = job_manager.get_job(job_id)
    if not job:
        return create_error_response(ErrorCode.ERR_JOB_NOT_FOUND, job_id)

    # A terminal job cannot be cancelled again.
    if job.status in JobStatus.TERMINAL:
        return CancelResponse(
            job_id=job_id,
            status=job.status,
            cancellation_requested=False,
            message="Job is already in a terminal state.",
        )

    success = job_manager.cancel_job(job_id)

    # Re-read after the cancellation attempt because the worker may have
    # completed or acknowledged cancellation concurrently.
    job = job_manager.get_job(job_id)
    if not job:
        return create_error_response(ErrorCode.ERR_JOB_NOT_FOUND, job_id)

    if not success:
        return CancelResponse(
            job_id=job_id,
            status=job.status,
            cancellation_requested=False,
            message="Cancellation could not be requested.",
        )

    if job.status == JobStatus.CANCELLED:
        message = "Scan job has been cancelled."
    elif job.cancelled:
        message = "Cancellation requested; the scan will stop at a cancellation checkpoint."
    else:
        message = "Job is already in a terminal state."

    logger.info(
        "Cancellation request processed for job %s; status=%s",
        job_id,
        job.status,
    )

    return CancelResponse(
        job_id=job_id,
        status=job.status,
        cancellation_requested=job.cancelled,
        message=message,
    )


@router.get(
    "/scans/{job_id}/export",
    responses={
        200: {"description": "Downloadable report file (JSON or Markdown)"},
        400: {"model": ErrorResponse, "description": "Unsupported format or scan incomplete"},
        404: {"model": ErrorResponse, "description": "Job not found"},
        410: {"model": ErrorResponse, "description": "Job expired"},
    },
)
async def export_scan_report(
    job_id: UUID,
    format: str = Query("json", description="Export format: 'json' or 'markdown'"),
):
    """Export completed scan report in JSON or Markdown format."""
    normalized_format = format.lower().strip()
    if normalized_format not in ("json", "markdown", "md"):
        return JSONResponse(
            status_code=status.HTTP_400_BAD_REQUEST,
            content={
                "error_code": "ERR_INVALID_FORMAT",
                "message": f"Unsupported export format: '{format}'. Supported formats: 'json', 'markdown'.",
                "job_id": str(job_id),
            },
        )

    # Re-use status verification logic
    status_response = await get_scan_status(job_id)
    if isinstance(status_response, JSONResponse):
        # Already an error response (404, 410, etc.)
        return status_response

    if status_response.status != JobStatus.COMPLETED:
        return JSONResponse(
            status_code=status.HTTP_400_BAD_REQUEST,
            content={
                "error_code": "ERR_SCAN_NOT_COMPLETED",
                "message": f"Cannot export report for job in status '{status_response.status}'. Scan must be COMPLETED.",
                "job_id": str(job_id),
            },
        )

    job = job_manager.get_job(job_id)
    repo_url = job.repository_url if job else "Unknown Repository"

    if normalized_format == "json":
        # Export as sanitized JSON (Pydantic model dump excluding raw_secret, hmac_fingerprint)
        report_data = {
            "title": "SecretSentry Leaked-Secrets Scan Report",
            "repository_url": repo_url,
            "job_id": str(status_response.job_id),
            "status": status_response.status,
            "scan_outcome": status_response.scan_outcome,
            "created_at": status_response.created_at.isoformat() if status_response.created_at else None,
            "completed_at": status_response.completed_at.isoformat() if status_response.completed_at else None,
            "summary": status_response.summary.model_dump(mode="json") if status_response.summary else {},
            "findings": [f.model_dump(mode="json") for f in (status_response.findings or [])],
            "disclaimer": getattr(status_response.summary, "disclaimer", "All findings represent unverified potential exposures."),
        }
        import json
        json_content = json.dumps(report_data, indent=2)
        return Response(
            content=json_content,
            media_type="application/json",
            headers={
                "Content-Disposition": f'attachment; filename="secretsentry-report-{job_id}.json"'
            },
        )

    # Markdown export
    summary = status_response.summary
    findings = status_response.findings or []

    md_lines = [
        "# SecretSentry Scan Report",
        "",
        f"- **Repository:** `{repo_url}`",
        f"- **Job ID:** `{status_response.job_id}`",
        f"- **Scan Status:** `{status_response.status}`",
        f"- **Scan Outcome:** `{status_response.scan_outcome}`",
        f"- **Created At:** {status_response.created_at.strftime('%Y-%m-%d %H:%M:%S UTC') if status_response.created_at else 'N/A'}",
        f"- **Completed At:** {status_response.completed_at.strftime('%Y-%m-%d %H:%M:%S UTC') if status_response.completed_at else 'N/A'}",
        "",
        "## Summary Metrics",
        "",
        f"- **Total Unique Findings:** {summary.total_unique_findings if summary else 0}",
        f"- **Total Occurrences:** {summary.total_occurrences if summary else 0}",
        f"- **Files Scanned (HEAD):** {summary.files_scanned if summary else 0}",
        f"- **Commits Scanned:** {summary.commits_scanned if summary else 0}",
        f"- **Historical Hunks Scanned:** {summary.historical_hunks_scanned if summary else 0}",
        f"- **Skipped Files:** {summary.skipped_files_count if summary else 0}",
        "",
        "### Findings Breakdown by Severity",
        "",
    ]

    if summary and summary.severity_counts:
        for sev, count in summary.severity_counts.items():
            sev_name = sev.value if hasattr(sev, "value") else str(sev)
            md_lines.append(f"- **{sev_name}:** {count}")
    else:
        md_lines.append("- None")

    md_lines.extend([
        "",
        "### Findings Breakdown by Presence",
        "",
    ])

    if summary and summary.presence_counts:
        for pres, count in summary.presence_counts.items():
            pres_name = pres.value if hasattr(pres, "value") else str(pres)
            md_lines.append(f"- **{pres_name}:** {count}")
    else:
        md_lines.append("- None")

    md_lines.extend([
        "",
        "---",
        "",
        "## Detailed Findings",
        "",
    ])

    if not findings:
        md_lines.append("_No potential secrets detected._")
    else:
        for idx, f in enumerate(findings, 1):
            md_lines.extend([
                f"### {idx}. {f.rule_name} (`{f.rule_id}`)",
                "",
                f"- **Severity:** `{f.severity}`",
                f"- **Confidence:** `{f.confidence}`",
                f"- **Category:** `{f.detector_category}`",
                f"- **Credential Assessment:** `{f.credential_assessment}`",
                f"- **Presence:** `{f.presence}`",
                f"- **Masked Value:** `{f.masked_value}`",
                f"- **Occurrences Count:** {f.total_occurrences}",
                "",
                "#### Occurrences",
                "",
            ])
            for occ in f.occurrences:
                commit_short = occ.commit_hash[:8] if occ.commit_hash else "HEAD"
                md_lines.append(
                    f"- `{occ.file_path}` (Line {occ.line_number or 'N/A'}) - Commit: `{commit_short}` ({occ.presence})"
                )
                if occ.context_lines:
                    md_lines.append("  ```")
                    for cl in occ.context_lines:
                        md_lines.append(f"  {cl}")
                    md_lines.append("  ```")

            if f.remediation:
                md_lines.extend([
                    "",
                    "#### Remediation Guidance",
                    "",
                    f"1. **Revocation:** {f.remediation.priority_1_revocation}",
                    f"2. **Audit:** {f.remediation.priority_2_audit}",
                    f"3. **History Rewriting:** {f.remediation.priority_3_history}",
                    f"4. **Prevention:** {f.remediation.priority_4_prevention}",
                ])
            md_lines.append("")

    md_lines.extend([
        "---",
        "",
        "## Disclaimer",
        "",
        "All findings represent unverified potential exposures based on pattern and heuristic matching. A pattern match does NOT prove that a credential is active or valid.",
        "",
    ])

    markdown_content = "\n".join(md_lines)
    return Response(
        content=markdown_content,
        media_type="text/markdown",
        headers={
            "Content-Disposition": f'attachment; filename="secretsentry-report-{job_id}.md"'
        },
    )


@router.get("/scans")
async def list_scans():
    """List recent scan jobs stored in memory (newest first)."""
    from app.api.schemas import Presence, Severity

    jobs = job_manager.list_jobs()
    items = []
    for job in jobs:
        sev_counts = {s.value: 0 for s in Severity}
        pres_counts = {p.value: 0 for p in Presence}
        for f in job.findings:
            sev = _get(f, "severity")
            pres = _get(f, "presence")
            sev_key = sev.value if hasattr(sev, "value") else str(sev)
            pres_key = pres.value if hasattr(pres, "value") else str(pres)
            if sev_key in sev_counts:
                sev_counts[sev_key] += 1
            if pres_key in pres_counts:
                pres_counts[pres_key] += 1

        elapsed = 0.0
        if job.started_at and job.completed_at:
            elapsed = (job.completed_at - job.started_at).total_seconds()

        display_url = job.repository_url
        if display_url.startswith("file:///") and "synthetic_repo" in display_url:
            display_url = "synthetic-demo-repo (Built-in Fixture)"

        items.append({
            "job_id": str(job.job_id),
            "repository_url": display_url,
            "status": job.status.value if hasattr(job.status, "value") else str(job.status),
            "scan_outcome": job.scan_outcome.value if hasattr(job.scan_outcome, "value") else job.scan_outcome,
            "created_at": job.created_at.isoformat() if job.created_at else None,
            "completed_at": job.completed_at.isoformat() if job.completed_at else None,
            "total_unique_findings": len(job.findings),
            "severity_counts": sev_counts,
            "presence_counts": pres_counts,
            "elapsed_seconds": elapsed,
        })
    return {"scans": items, "total": len(items)}


@router.post(
    "/scans/demo",
    response_model=ScanResponse,
    status_code=status.HTTP_202_ACCEPTED,
)
async def create_demo_scan():
    """Initiate a real scan against the built-in synthetic Git repository."""
    from pathlib import Path
    import asyncio

    synthetic_path = Path(__file__).resolve().parent.parent.parent / "tests" / "fixtures" / "synthetic_repo"
    if not synthetic_path.exists() or not (synthetic_path / ".git").exists():
        return create_error_response(ErrorCode.ERR_REPO_NOT_FOUND)

    demo_uri = synthetic_path.resolve().as_uri()
    existing_job = job_manager.find_active_job_for_url(demo_uri)
    if existing_job:
        return ScanResponse(
            job_id=existing_job.job_id,
            status=JobStatus.QUEUED,
            message="Demo scan job already in progress.",
            created_at=existing_job.created_at,
            poll_url=f"/api/v1/scans/{existing_job.job_id}",
        )

    if job_manager.active_job_count() >= settings.max_concurrent_scans:
        return create_error_response(ErrorCode.ERR_SERVER_BUSY)

    job_id = uuid4()
    job = job_manager.create_job(job_id=job_id, repository_url=demo_uri)
    logger.info(f"Created demo scan job {job_id} for {demo_uri}")
    asyncio.create_task(run_scan_job(job_id))
    return ScanResponse(
        job_id=job_id,
        status=JobStatus.QUEUED,
        message="Demo scan job successfully queued against built-in synthetic repository.",
        created_at=job.created_at,
        poll_url=f"/api/v1/scans/{job_id}",
    )


@router.get("/settings")
async def get_engine_settings():
    """Return read-only server-enforced scanner governance limits."""
    return {
        "max_concurrent_scans": settings.max_concurrent_scans,
        "scan_timeout_seconds": settings.scan_timeout_seconds,
        "scratch_space_limit_mib": round(settings.scratch_storage_threshold_bytes / (1024 * 1024), 1),
        "git_clone_depth": settings.git_clone_depth,
        "max_head_files": settings.max_head_files,
        "max_blob_size_kib": round(settings.max_blob_size_bytes / 1024, 1),
        "max_historical_hunks": settings.max_historical_blocks,
        "report_retention_minutes": round(settings.report_retention_seconds / 60, 1),
        "mutable_via_ui": False,
        "note": "Governance limits are server-enforced via backend configuration for security and resource safety.",
    }
