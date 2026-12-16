from __future__ import annotations
import asyncio
import logging
from pathlib import Path
from uuid import UUID
from app.core.cleanup import get_scratch_size, purge_directory
from app.core.job_manager import job_manager
from config.settings import ERROR_MESSAGES, settings

logger = logging.getLogger("secretsentry.storage_monitor")


async def storage_monitor_task(scratch_dir: Path, job_id: UUID, interval_ms: int = 500) -> None:
    """Monitor scratch directory size and terminate job if threshold exceeded.

    This is a monitored threshold, NOT a hard cap. Overshoot between checks is possible.
    """
    from app.api.schemas import ErrorCode, JobStatus
    threshold = settings.scratch_storage_threshold_bytes
    interval = interval_ms / 1000.0
    try:
        while True:
            await asyncio.sleep(interval)
            job = job_manager.get_job(job_id)
            if not job or job.status in JobStatus.TERMINAL:
                break
            size = get_scratch_size(scratch_dir)
            if size > threshold:
                logger.warning(
                    f"Storage threshold exceeded for job {job_id}: "
                    f"{size} bytes > {threshold} bytes (150 MiB)"
                )
                job_manager.fail_job(
                    job_id,
                    ErrorCode.ERR_STORAGE_EXCEEDED,
                    ERROR_MESSAGES[ErrorCode.ERR_STORAGE_EXCEEDED],
                )
                purge_directory(scratch_dir)
                break
    except asyncio.CancelledError:
        pass
    except Exception as e:
        logger.error(f"Storage monitor error for job {job_id}: {e}")


async def start_storage_monitor(scratch_dir: Path, job_id: UUID) -> asyncio.Task:
    """Start the storage monitor background task."""
    task = asyncio.create_task(
        storage_monitor_task(scratch_dir, job_id, settings.scratch_monitor_interval_ms)
    )
    return task


async def stop_storage_monitor(task: asyncio.Task) -> None:
    """Stop the storage monitor task."""
    if not task.done():
        task.cancel()
        try:
            await task
        except asyncio.CancelledError:
            pass