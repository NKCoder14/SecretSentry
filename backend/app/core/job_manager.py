
from __future__ import annotations

import asyncio
import logging
import secrets
import threading
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any
from uuid import UUID

from config.settings import settings

if TYPE_CHECKING:
    from app.api.schemas import ErrorCode, JobData, JobStatus, ScanOutcome

logger = logging.getLogger("secretsentry.job_manager")


class JobManager:
    """Thread-safe in-memory job store with CAS state transitions."""

    def __init__(self) -> None:
        self._jobs: dict[UUID, JobData] = {}
        self._lock = threading.RLock()
        self._cleaner_task: asyncio.Task | None = None
        self._shutdown = False

    def create_job(self, job_id: UUID, repository_url: str) -> JobData:
        """Create a new job in QUEUED state."""
        from app.api.schemas import JobData, JobStatus

        with self._lock:
            ephemeral_salt = secrets.token_bytes(32)
            job = JobData(
                job_id=job_id,
                repository_url=repository_url,
                status=JobStatus.QUEUED,
                created_at=datetime.now(UTC),
                ephemeral_salt=ephemeral_salt,
            )
            self._jobs[job_id] = job
            logger.debug("Created job %s in QUEUED state", job_id)
            return job

    def find_active_job_for_url(self, url: str) -> JobData | None:
        """Find an active (non-terminal) job for the given URL."""
        from app.api.schemas import JobStatus

        with self._lock:
            for job in self._jobs.values():
                if (
                    job.repository_url == url
                    and job.status not in JobStatus.TERMINAL
                ):
                    return job
            return None

    def claim_job(
        self,
        job_id: UUID,
        expected_status: JobStatus,
        new_status: JobStatus,
    ) -> bool:
        """Atomically claim a job using Compare-And-Swap.

        Returns True if transition succeeded, False otherwise.
        """
        from app.api.schemas import JobStatus

        with self._lock:
            job = self._jobs.get(job_id)
            if not job:
                return False

            if job.status != expected_status:
                return False

            job.status = new_status

            if new_status == JobStatus.VALIDATING:
                job.started_at = datetime.now(UTC)

            logger.debug(
                "CAS: Job %s %s -> %s",
                job_id,
                expected_status,
                new_status,
            )
            return True

    def transition_job(self, job_id: UUID, new_status: JobStatus) -> bool:
        """Transition job to a new active state."""
        from app.api.schemas import JobStatus

        with self._lock:
            job = self._jobs.get(job_id)

            if not job:
                return False

            if job.status in JobStatus.TERMINAL:
                return False

            job.status = new_status
            logger.debug("Transition: Job %s -> %s", job_id, new_status)
            return True

    def update_progress(
        self,
        job_id: UUID,
        stage: str,
        current: int,
        total: int,
    ) -> bool:
        """Update job progress."""
        from app.api.schemas import JobStatus

        with self._lock:
            job = self._jobs.get(job_id)

            if not job or job.status in JobStatus.TERMINAL:
                return False

            job.progress_stage = stage
            job.progress_current = current
            job.progress_total = total
            return True

    def set_process_pid(self, job_id: UUID, pid: int) -> bool:
        """Record the process PID for cancellation."""
        with self._lock:
            job = self._jobs.get(job_id)

            if not job:
                return False

            job.process_pid = pid
            return True

    def set_scratch_dir(self, job_id: UUID, path: str) -> bool:
        """Record the scratch directory path."""
        with self._lock:
            job = self._jobs.get(job_id)

            if not job:
                return False

            job.scratch_dir = path
            return True

    def complete_job(
        self,
        job_id: UUID,
        scan_outcome: ScanOutcome,
        findings: list[Any] = None,
        skipped_files: list[Any] = None,
        files_scanned: int = 0,
        commits_scanned: int = 0,
        historical_hunks_scanned: int = 0,
        file_count_cap_reached: bool = False,
        historical_cutoff_reached: bool = False,
        historical_data_cap_reached: bool = False,
    ) -> bool:
        """Mark job as completed with results."""
        from app.api.schemas import JobStatus

        with self._lock:
            job = self._jobs.get(job_id)

            if not job:
                return False

            # Do not allow completion after cancellation was requested.
            if job.status in JobStatus.TERMINAL or job.cancelled:
                logger.info(
                    "Completion rejected for job %s: terminal or cancellation requested",
                    job_id,
                )
                return False

            job.status = JobStatus.COMPLETED
            job.scan_outcome = scan_outcome
            job.completed_at = datetime.now(UTC)

            if findings:
                job.findings = findings

            if skipped_files:
                job.skipped_files = skipped_files

            job.files_scanned = files_scanned
            job.commits_scanned = commits_scanned
            job.historical_hunks_scanned = historical_hunks_scanned
            job.file_count_cap_reached = file_count_cap_reached
            job.historical_cutoff_reached = historical_cutoff_reached
            job.historical_data_cap_reached = historical_data_cap_reached
            job.ephemeral_salt = None

            logger.debug(
                "Job %s completed with outcome %s",
                job_id,
                scan_outcome,
            )
            return True

    def fail_job(
        self,
        job_id: UUID,
        error_code: ErrorCode,
        message: str,
    ) -> bool:
        """Mark job as failed or cancelled."""
        from app.api.schemas import ErrorCode, JobStatus, ScanOutcome

        with self._lock:
            job = self._jobs.get(job_id)

            if not job:
                return False

            if job.status in JobStatus.TERMINAL:
                return False

            if error_code == ErrorCode.ERR_SCAN_CANCELLED:
                job.status = JobStatus.CANCELLED
                job.cancelled = True
            else:
                job.status = JobStatus.FAILED

            job.scan_outcome = ScanOutcome.NOT_APPLICABLE
            job.error_code = error_code
            job.error_message = message
            job.completed_at = datetime.now(UTC)
            job.ephemeral_salt = None

            logger.debug(
                "Job %s finished with status %s: %s",
                job_id,
                job.status,
                error_code,
            )
            return True

    def cancel_job(self, job_id: UUID) -> bool:
        """Cancel a job using CAS to prevent race conditions.

        For QUEUED jobs: atomically transition to CANCELLED before worker claims it.
        For active jobs: mark as cancelled; worker checks and terminates.
        """
        from app.api.schemas import ErrorCode, JobStatus, ScanOutcome
        from config.settings import ERROR_MESSAGES

        with self._lock:
            job = self._jobs.get(job_id)

            if not job:
                return False

            if job.status in JobStatus.TERMINAL:
                return True

            if job.status == JobStatus.QUEUED:
                job.status = JobStatus.CANCELLED
                job.scan_outcome = ScanOutcome.NOT_APPLICABLE
                job.error_code = ErrorCode.ERR_SCAN_CANCELLED
                job.error_message = ERROR_MESSAGES.get(
                    ErrorCode.ERR_SCAN_CANCELLED
                )
                job.completed_at = datetime.now(UTC)
                job.cancelled = True
                job.ephemeral_salt = None

                logger.info(
                    "Job %s cancelled while QUEUED (CAS)",
                    job_id,
                )
                return True

            if job.status in JobStatus.CANCELLABLE:
                job.cancelled = True
                logger.info(
                    "Job %s marked for cancellation in state %s",
                    job_id,
                    job.status,
                )
                return True

            return False

    def get_job(self, job_id: UUID) -> JobData | None:
        """Get job by ID."""
        with self._lock:
            return self._jobs.get(job_id)

    def active_job_count(self) -> int:
        """Count of non-terminal jobs."""
        from app.api.schemas import JobStatus

        with self._lock:
            return sum(
                1
                for job in self._jobs.values()
                if job.status not in JobStatus.TERMINAL
            )

    def list_jobs(self) -> list[JobData]:
        """Return all stored jobs sorted by creation time (newest first)."""
        with self._lock:
            return sorted(
                self._jobs.values(),
                key=lambda job: job.created_at,
                reverse=True,
            )

    def delete_job(self, job_id: UUID) -> bool:
        """Delete job from store."""
        with self._lock:
            if job_id in self._jobs:
                del self._jobs[job_id]
                return True

            return False

    async def cleanup_expired_jobs(self) -> int:
        """Remove jobs older than retention period. Returns count deleted."""
        with self._lock:
            now = datetime.now(UTC)

            expired = [
                job_id
                for job_id, job in self._jobs.items()
                if job.completed_at
                and (
                    now - job.completed_at
                ).total_seconds() > settings.report_retention_seconds
            ]

            for job_id in expired:
                del self._jobs[job_id]

            if expired:
                logger.info(
                    "Retention cleaner removed %s expired jobs",
                    len(expired),
                )

            return len(expired)

    async def start_cleaner(self, interval: int = 60) -> None:
        """Start the background retention cleaner."""
        self._shutdown = False

        while not self._shutdown:
            try:
                await self.cleanup_expired_jobs()
            except Exception as exc:
                logger.error("Retention cleaner error: %s", exc)

            await asyncio.sleep(interval)

    def stop_cleaner(self) -> None:
        """Signal cleaner to stop."""
        self._shutdown = True

    async def shutdown(self) -> None:
        """Shutdown and cancel all active jobs."""
        from app.api.schemas import JobStatus, ScanOutcome

        self.stop_cleaner()

        with self._lock:
            for job in self._jobs.values():
                if job.status not in JobStatus.TERMINAL:
                    job.status = JobStatus.CANCELLED
                    job.cancelled = True
                    job.scan_outcome = ScanOutcome.NOT_APPLICABLE
                    job.completed_at = datetime.now(UTC)


job_manager = JobManager()

_cleaner_task: asyncio.Task | None = None


async def start_retention_cleaner() -> None:
    """Start the background retention cleaner task."""
    global _cleaner_task

    if _cleaner_task is None or _cleaner_task.done():
        _cleaner_task = asyncio.create_task(job_manager.start_cleaner())
        logger.info("Retention cleaner task started")


async def stop_retention_cleaner() -> None:
    """Stop the background retention cleaner task."""
    global _cleaner_task

    job_manager.stop_cleaner()

    if _cleaner_task and not _cleaner_task.done():
        _cleaner_task.cancel()

        try:
            await _cleaner_task
        except asyncio.CancelledError:
            pass

    _cleaner_task = None
    logger.info("Retention cleaner task stopped")
