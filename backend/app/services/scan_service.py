"""Scan service - Business logic for repository scanning."""

from __future__ import annotations

import asyncio
import logging
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING
from uuid import UUID

from app.core.cleanup import scratch_directory
from app.core.git_ops import (
    clone_repository,
    get_commit_log,
    list_head_files,
    verify_repository_accessible,
)
from app.core.job_manager import job_manager
from app.core.storage_monitor import start_storage_monitor, stop_storage_monitor
from app.detection.engine import DetectionEngine, scan_content, scan_file
from config.settings import ERROR_MESSAGES, PRIVATE_KEY_HEADER, settings

if TYPE_CHECKING:
    from app.api.schemas import ScanOutcome

logger = logging.getLogger("secretsentry.scan_service")


class ScanService:
    """Service for executing repository scans."""

    def __init__(self, job_id: UUID):
        self.job_id = job_id
        self.scratch_dir: Path | None = None
        self.start_time: float = 0
        self.cancelled = False
        self.detection_engine = DetectionEngine()

    async def run(self, repository_url: str) -> None:
        """Execute the full scan workflow."""
        from app.api.schemas import ErrorCode, JobStatus

        self.start_time = time.monotonic()

        # Claim job (CAS from QUEUED to VALIDATING)
        if not job_manager.claim_job(self.job_id, JobStatus.QUEUED, JobStatus.VALIDATING):
            logger.warning(f"Job {self.job_id} could not be claimed (already taken or cancelled)")
            return

        job = job_manager.get_job(self.job_id)
        if not job or job.cancelled:
            logger.info(f"Job {self.job_id} cancelled before validation")
            return

        try:
            # Phase 1: Validate repository
            await self._update_progress("Validating Repository", 0, 1)
            accessible, error_code = verify_repository_accessible(repository_url)
            if not accessible:
                job_manager.fail_job(
                    self.job_id, 
                    error_code or ErrorCode.ERR_REPO_NOT_FOUND,
                    ERROR_MESSAGES.get(error_code, "Repository not accessible")
                )
                return

            # Phase 2: Clone
            await self._update_progress("Retrieving Working Tree & History", 0, 1)
            if not job_manager.transition_job(self.job_id, JobStatus.CLONING):
                return

            with scratch_directory() as scratch:
                self.scratch_dir = scratch
                job_manager.set_scratch_dir(self.job_id, str(scratch))

                monitor_task = await start_storage_monitor(scratch, self.job_id)

                try:
                    success, error = clone_repository(repository_url, scratch, settings.git_clone_depth)
                    if not success:
                        await stop_storage_monitor(monitor_task)
                        job_manager.fail_job(
                            self.job_id, 
                            error or ErrorCode.ERR_REPO_NOT_FOUND,
                            ERROR_MESSAGES.get(error, "Clone failed")
                        )
                        return

                    job = job_manager.get_job(self.job_id)
                    if job and job.cancelled:
                        await stop_storage_monitor(monitor_task)
                        job_manager.fail_job(
                            self.job_id, 
                            ErrorCode.ERR_SCAN_CANCELLED,
                            ERROR_MESSAGES[ErrorCode.ERR_SCAN_CANCELLED]
                        )
                        return

                    # Phase 3: Scan HEAD
                    if not job_manager.transition_job(self.job_id, JobStatus.SCANNING_HEAD):
                        await stop_storage_monitor(monitor_task)
                        return

                    head_findings, head_skipped, files_scanned = await self._scan_head(scratch)

                    job = job_manager.get_job(self.job_id)
                    if job and job.cancelled:
                        await stop_storage_monitor(monitor_task)
                        job_manager.fail_job(
                            self.job_id, 
                            ErrorCode.ERR_SCAN_CANCELLED,
                            ERROR_MESSAGES[ErrorCode.ERR_SCAN_CANCELLED]
                        )
                        return

                    # Phase 4: Scan History
                    if not job_manager.transition_job(self.job_id, JobStatus.SCANNING_HISTORY):
                        await stop_storage_monitor(monitor_task)
                        return

                    hist_findings, hist_skipped, commits_scanned, hunks_scanned = await self._scan_history(scratch)

                    await stop_storage_monitor(monitor_task)

                    job = job_manager.get_job(self.job_id)
                    if job and job.cancelled:
                        job_manager.fail_job(
                            self.job_id, 
                            ErrorCode.ERR_SCAN_CANCELLED,
                            ERROR_MESSAGES[ErrorCode.ERR_SCAN_CANCELLED]
                        )
                        return

                    # Phase 5: Compile Report
                    if not job_manager.transition_job(self.job_id, JobStatus.COMPILING_REPORT):
                        return

                    await self._update_progress("Finalizing Report", 0, 1)

                    all_findings = self._consolidate_findings(head_findings + hist_findings)
                    all_skipped = head_skipped + hist_skipped

                    outcome = self._determine_outcome(all_findings, all_skipped)

                    job = job_manager.get_job(self.job_id)
                    if job:
                        job.files_scanned = files_scanned
                        job.commits_scanned = commits_scanned
                        job.historical_hunks_scanned = hunks_scanned

                    file_count_cap_reached = files_scanned >= settings.max_head_files
                    historical_cutoff_reached = commits_scanned >= settings.max_commits

                    job_manager.complete_job(
                        self.job_id,
                        outcome,
                        findings=all_findings,
                        skipped_files=all_skipped,
                        files_scanned=files_scanned,
                        commits_scanned=commits_scanned,
                        historical_hunks_scanned=hunks_scanned,
                        file_count_cap_reached=file_count_cap_reached,
                        historical_cutoff_reached=historical_cutoff_reached,
                        historical_data_cap_reached=any(
                            item.reason in {"HISTORICAL_BLOCK_CAP", "HISTORICAL_BYTES_CAP"}
                            for item in hist_skipped
                        ),
                    )

                    logger.info(f"Scan job {self.job_id} completed with outcome {outcome}")

                except Exception:
                    await stop_storage_monitor(monitor_task)
                    raise

        except asyncio.CancelledError:
            logger.info(f"Scan job {self.job_id} cancelled")
            from app.api.schemas import ErrorCode
            job_manager.fail_job(
                self.job_id, 
                ErrorCode.ERR_SCAN_CANCELLED,
                ERROR_MESSAGES[ErrorCode.ERR_SCAN_CANCELLED]
            )
        except Exception as e:
            logger.exception(f"Scan job {self.job_id} failed: {e}")
            from app.api.schemas import ErrorCode
            job_manager.fail_job(self.job_id, ErrorCode.ERR_INTERNAL_FAILURE, str(e))

    async def _scan_head(self, scratch_dir: Path) -> tuple[list, list, int]:
        """Scan files in HEAD."""
        from app.api.schemas import SkippedFile

        files = list_head_files(scratch_dir, settings.max_head_files)

        findings = []
        skipped = []
        files_scanned = 0

        for i, file_info in enumerate(files):
            job = job_manager.get_job(self.job_id)
            if job and job.cancelled:
                break

            await self._update_progress("Analyzing Current Files (HEAD)", i + 1, len(files))

            if file_info.get("skip_reason"):
                skipped.append(SkippedFile(
                    path=file_info["path"],
                    reason=file_info["skip_reason"],
                    size_bytes=file_info["size_bytes"] or None,
                ))
                continue

            file_findings = scan_file(
                scratch_dir / file_info["path"], 
                file_info["path"], 
                engine=self.detection_engine
            )
            findings.extend(file_findings)
            files_scanned += 1

            if files_scanned >= settings.max_head_files:
                break

        return findings, skipped, files_scanned

    async def _scan_history(self, scratch_dir: Path) -> tuple[list, list, int, int]:
        """Scan added lines from bounded Git history across all fetched refs."""
        from app.api.schemas import SkippedFile

        commits = get_commit_log(scratch_dir, settings.max_commits)

        findings = []
        skipped = []
        commits_scanned = 0
        hunks_scanned = 0
        block_count = 0
        byte_count = 0
        stop_history = False

        for i, commit in enumerate(commits):
            job = job_manager.get_job(self.job_id)
            if job and job.cancelled:
                break

            await self._update_progress("Scanning Commit Diffs", i + 1, len(commits))

            for file_diff in commit.get("files", []):
                # Structured Git parsing preserves hunk boundaries. Retain a
                # fallback for legacy parser results and existing integrations.
                hunks = file_diff.get("hunks") or [{
                    "added_lines": file_diff.get("added_lines", []),
                    "added_line_numbers": file_diff.get("added_line_numbers", []),
                }]

                for hunk in hunks:
                    added_lines = hunk.get("added_lines", [])
                    if not added_lines:
                        continue

                    if block_count >= settings.max_historical_blocks:
                        skipped.append(SkippedFile(
                            path=file_diff["path"],
                            reason="HISTORICAL_BLOCK_CAP",
                            size_bytes=None,
                        ))
                        stop_history = True
                        break

                    diff_size = len("\n".join(added_lines).encode("utf-8"))
                    if byte_count + diff_size > settings.max_historical_diff_bytes:
                        skipped.append(SkippedFile(
                            path=file_diff["path"],
                            reason="HISTORICAL_BYTES_CAP",
                            size_bytes=diff_size,
                        ))
                        stop_history = True
                        break

                    line_numbers = hunk.get("added_line_numbers", [])
                    for line_index, line in enumerate(added_lines):
                        line_number = (
                            line_numbers[line_index]
                            if line_index < len(line_numbers)
                            else None
                        )
                        file_findings = scan_content(
                            line,
                            file_diff["path"],
                            commit["hash"],
                            commit["author"],
                            commit["email"],
                            datetime.fromtimestamp(commit["date"], tz=UTC),
                            is_historical=True,
                            engine=self.detection_engine,
                            line_number=line_number,
                        )
                        findings.extend(file_findings)

                    # Scan multiline private keys within their own diff hunk,
                    # not across unrelated hunks from the same file.
                    private_key_index = next(
                        (index for index, line in enumerate(added_lines)
                         if PRIVATE_KEY_HEADER in line),
                        None,
                    )
                    if private_key_index is not None:
                        block_lines = added_lines[private_key_index:]
                        block_line_numbers = line_numbers[private_key_index:]
                        block_line_number = (
                            block_line_numbers[0] if block_line_numbers else None
                        )
                        block_findings = scan_content(
                            "\n".join(block_lines),
                            file_diff["path"],
                            commit["hash"],
                            commit["author"],
                            commit["email"],
                            datetime.fromtimestamp(commit["date"], tz=UTC),
                            is_historical=True,
                            engine=self.detection_engine,
                            line_number=block_line_number,
                        )
                        findings.extend(block_findings)

                    block_count += 1
                    hunks_scanned += 1
                    byte_count += diff_size

                if stop_history:
                    break

            commits_scanned += 1
            if stop_history:
                break

        return findings, skipped, commits_scanned, hunks_scanned

    def _consolidate_findings(self, findings: list[dict]) -> list[dict]:
        """Return one up-to-date report entry per deduplicated secret.

        DetectionEngine returns a snapshot when a secret is first found. Later
        occurrences update the deduplication store, so scalar fields in that
        first snapshot (especially total_occurrences and presence) can become
        stale. Reconcile them once scanning is complete.
        """
        consolidated: dict[str, dict] = {}
        final_state = {
            item["internal_fingerprint"]: item
            for item in self.detection_engine.dedup.get_findings()
        }

        for finding in findings:
            fingerprint = finding.get("internal_fingerprint")
            if not fingerprint or fingerprint not in final_state:
                continue

            if fingerprint not in consolidated:
                consolidated[fingerprint] = dict(finding)

            current = final_state[fingerprint]
            report_item = consolidated[fingerprint]
            report_item["occurrences"] = list(current["occurrences"])
            report_item["total_occurrences"] = len(current["occurrences"])
            report_item["presence"] = current["presence"]
            report_item["rule_id"] = current["rule_id"]
            report_item["rule_name"] = current["rule_name"]
            report_item["detector_category"] = current["category"]
            report_item["credential_assessment"] = current.get("credential_assessment", "NOT_APPLICABLE")
            report_item["severity"] = current["severity"]
            report_item["confidence"] = current["confidence"]

            # Rule metadata may have been upgraded after a later, more specific
            # detector matched the same secret. Keep remediation aligned with it.
            from app.detection.classification import get_remediation_text
            from config.settings import DetectorCategory, Presence

            try:
                category = DetectorCategory(current["category"])
                presence = Presence(current["presence"])
                report_item["remediation"] = get_remediation_text(
                    current["rule_id"], category, presence
                )
            except (KeyError, TypeError, ValueError):
                # Preserve the original remediation if legacy metadata is incomplete.
                pass

        return list(consolidated.values())

    def _determine_outcome(self, findings: list, skipped: list) -> ScanOutcome:
        """Determine scan outcome based on findings and skipped files."""
        from app.api.schemas import ScanOutcome, SkipReason

        partial_triggers = {
            SkipReason.OVERSIZED_BLOB,
            SkipReason.UNSUPPORTED_ENCODING,
            SkipReason.READ_ERROR,
            "HISTORICAL_BLOCK_CAP",
            "HISTORICAL_BYTES_CAP",
        }

        has_partial = any(s.reason in partial_triggers for s in skipped)

        if findings:
            return ScanOutcome.PARTIAL_COVERAGE if has_partial else ScanOutcome.FINDINGS_DETECTED
        return ScanOutcome.PARTIAL_COVERAGE if has_partial else ScanOutcome.CLEAN

    async def _update_progress(self, stage: str, current: int, total: int) -> None:
        """Update job progress."""
        job_manager.update_progress(self.job_id, stage, current, total)
        await asyncio.sleep(0.01)


async def run_scan_with_timeout(job_id: UUID, repository_url: str) -> None:
    """Run scan with hard timeout enforcement."""
    from app.api.schemas import ErrorCode

    service = ScanService(job_id)

    try:
        await asyncio.wait_for(
            service.run(repository_url),
            timeout=settings.scan_timeout_seconds,
        )
    except TimeoutError:
        logger.warning(f"Scan job {job_id} timed out after {settings.scan_timeout_seconds}s")
        job_manager.fail_job(job_id, ErrorCode.ERR_SCAN_TIMEOUT,
                           ERROR_MESSAGES[ErrorCode.ERR_SCAN_TIMEOUT])


async def scan_repository(job_id: UUID) -> None:
    """Public entry point for scanning a repository."""
    job = job_manager.get_job(job_id)
    if not job:
        logger.error(f"Job {job_id} not found")
        return

    await run_scan_with_timeout(job_id, job.repository_url)