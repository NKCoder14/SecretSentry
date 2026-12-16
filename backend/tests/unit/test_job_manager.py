from datetime import UTC, datetime
from uuid import uuid4

import pytest

from app.api.schemas import JobData
from app.core.job_manager import JobManager
from config.settings import ErrorCode, JobStatus, ScanOutcome


@pytest.fixture
def manager():
    return JobManager()


@pytest.fixture
def job(manager, sample_job_id, sample_repo_url):
    return manager.create_job(sample_job_id, sample_repo_url)


@pytest.mark.unit
def test_create_job_starts_queued(manager, sample_job_id, sample_repo_url):
    job = manager.create_job(sample_job_id, sample_repo_url)

    assert job.status == JobStatus.QUEUED
    assert job.repository_url == sample_repo_url
    assert job.ephemeral_salt is not None
    assert len(job.ephemeral_salt) == 32
    assert job.completed_at is None


@pytest.mark.unit
def test_get_missing_job_returns_none(manager):
    assert manager.get_job(uuid4()) is None


@pytest.mark.unit
def test_claim_job_uses_compare_and_swap(manager, job):
    assert manager.claim_job(
        job.job_id, JobStatus.QUEUED, JobStatus.VALIDATING
    ) is True

    # A second claim with the old expected state must fail.
    assert manager.claim_job(
        job.job_id, JobStatus.QUEUED, JobStatus.CLONING
    ) is False

    assert job.status == JobStatus.VALIDATING
    assert job.started_at is not None


@pytest.mark.unit
def test_transition_rejects_terminal_job(manager, job):
    assert manager.complete_job(
        job.job_id, ScanOutcome.CLEAN
    ) is True

    assert manager.transition_job(
        job.job_id, JobStatus.SCANNING_HEAD
    ) is False

    assert job.status == JobStatus.COMPLETED


@pytest.mark.unit
def test_update_progress_rejects_missing_and_terminal_jobs(manager, job):
    assert manager.update_progress(
        uuid4(), "Scanning", 1, 10
    ) is False

    assert manager.update_progress(
        job.job_id, "Scanning", 1, 10
    ) is True

    assert job.progress_stage == "Scanning"
    assert job.progress_current == 1
    assert job.progress_total == 10

    manager.complete_job(job.job_id, ScanOutcome.CLEAN)

    assert manager.update_progress(
        job.job_id, "Scanning", 2, 10
    ) is False


@pytest.mark.unit
def test_cancel_queued_job_immediately(manager, job):
    assert manager.cancel_job(job.job_id) is True

    assert job.status == JobStatus.CANCELLED
    assert job.cancelled is True
    assert job.scan_outcome == ScanOutcome.NOT_APPLICABLE
    assert job.error_code == ErrorCode.ERR_SCAN_CANCELLED
    assert job.completed_at is not None
    assert job.ephemeral_salt is None


@pytest.mark.unit
def test_cancel_active_job_sets_cancellation_flag(manager, job):
    manager.transition_job(job.job_id, JobStatus.CLONING)

    assert manager.cancel_job(job.job_id) is True

    # Active cancellation is cooperative: the worker must acknowledge it.
    assert job.cancelled is True
    assert job.status == JobStatus.CLONING


@pytest.mark.unit
def test_cancel_missing_job_returns_false(manager):
    assert manager.cancel_job(uuid4()) is False


@pytest.mark.unit
def test_complete_job_stores_results_and_clears_salt(manager, job):
    original_salt = job.ephemeral_salt

    assert manager.complete_job(
        job.job_id,
        ScanOutcome.FINDINGS_DETECTED,
        files_scanned=12,
        commits_scanned=5,
        historical_hunks_scanned=8,
        file_count_cap_reached=True,
    ) is True

    assert job.status == JobStatus.COMPLETED
    assert job.scan_outcome == ScanOutcome.FINDINGS_DETECTED
    assert job.completed_at is not None
    assert job.files_scanned == 12
    assert job.commits_scanned == 5
    assert job.historical_hunks_scanned == 8
    assert job.file_count_cap_reached is True
    assert job.ephemeral_salt is None
    assert original_salt is not None


@pytest.mark.unit
def test_fail_job_records_error_and_clears_salt(manager, job):
    assert manager.fail_job(
        job.job_id,
        ErrorCode.ERR_INTERNAL_FAILURE,
        "Internal test failure",
    ) is True

    assert job.status == JobStatus.FAILED
    assert job.error_code == ErrorCode.ERR_INTERNAL_FAILURE
    assert job.error_message == "Internal test failure"
    assert job.scan_outcome == ScanOutcome.NOT_APPLICABLE
    assert job.completed_at is not None
    assert job.ephemeral_salt is None


@pytest.mark.unit
def test_terminal_job_cannot_be_completed_or_failed_again(manager, job):
    assert manager.complete_job(
        job.job_id, ScanOutcome.CLEAN
    ) is True

    assert manager.fail_job(
        job.job_id,
        ErrorCode.ERR_INTERNAL_FAILURE,
        "Late failure",
    ) is False

    assert manager.complete_job(
        job.job_id, ScanOutcome.FINDINGS_DETECTED
    ) is False

    assert job.status == JobStatus.COMPLETED
    assert job.scan_outcome == ScanOutcome.CLEAN


@pytest.mark.unit
def test_active_cancelled_job_cannot_be_completed(manager, job):
    manager.transition_job(job.job_id, JobStatus.SCANNING_HISTORY)
    assert manager.cancel_job(job.job_id) is True

    # A cancellation request must not be overwritten by late completion.
    assert manager.complete_job(
        job.job_id, ScanOutcome.CLEAN
    ) is False

    assert job.cancelled is True
    assert job.status != JobStatus.COMPLETED


@pytest.mark.unit
def test_cancelled_error_must_not_be_reported_as_failure(manager, job):
    manager.transition_job(job.job_id, JobStatus.SCANNING_HEAD)

    assert manager.fail_job(
        job.job_id,
        ErrorCode.ERR_SCAN_CANCELLED,
        "Scan cancelled",
    ) is True

    assert job.status == JobStatus.CANCELLED
    assert job.error_code == ErrorCode.ERR_SCAN_CANCELLED
    assert job.scan_outcome == ScanOutcome.NOT_APPLICABLE