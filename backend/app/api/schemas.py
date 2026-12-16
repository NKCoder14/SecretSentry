from __future__ import annotations
from datetime import datetime
from typing import Literal
from uuid import UUID
from pydantic import BaseModel, ConfigDict, Field, HttpUrl, field_validator
from config.settings import (DISCLAIMER, Confidence, DetectorCategory, ErrorCode, JobStatus, Presence, ScanOutcome, Severity, SkipReason)
from app.utils.security import validate_github_url

JobStatusLiteral = Literal[
    JobStatus.QUEUED, JobStatus.VALIDATING, JobStatus.CLONING,
    JobStatus.SCANNING_HEAD, JobStatus.SCANNING_HISTORY,
    JobStatus.COMPILING_REPORT, JobStatus.COMPLETED, JobStatus.FAILED, JobStatus.CANCELLED
]

ScanOutcomeLiteral = Literal[
    ScanOutcome.CLEAN, ScanOutcome.FINDINGS_DETECTED,
    ScanOutcome.PARTIAL_COVERAGE, ScanOutcome.NOT_APPLICABLE
]

ErrorCodeLiteral = Literal[
    ErrorCode.ERR_INVALID_URL, ErrorCode.ERR_REPO_NOT_FOUND,
    ErrorCode.ERR_API_RATE_LIMITED, ErrorCode.ERR_GIT_TRANSPORT_RATE_LIMITED,
    ErrorCode.ERR_SERVER_BUSY, ErrorCode.ERR_STORAGE_EXCEEDED,
    ErrorCode.ERR_SCAN_TIMEOUT, ErrorCode.ERR_SCAN_CANCELLED,
    ErrorCode.ERR_INTERNAL_FAILURE, ErrorCode.ERR_JOB_NOT_FOUND,
    ErrorCode.ERR_JOB_EXPIRED
]

SeverityLiteral = Literal[
    Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM,
    Severity.LOW, Severity.INFORMATIONAL
]

ConfidenceLiteral = Literal[Confidence.HIGH, Confidence.MEDIUM, Confidence.LOW]

PresenceLiteral = Literal[
    Presence.CURRENT_HEAD, Presence.HISTORICAL_ONLY, Presence.BOTH_CURRENT_AND_HISTORICAL
]

DetectorCategoryLiteral = Literal[
    DetectorCategory.SECRET_KEY, DetectorCategory.IDENTIFIER,
    DetectorCategory.SENSITIVE_FILE, DetectorCategory.HIGH_ENTROPY
]

SkipReasonLiteral = Literal[
    SkipReason.BINARY_MEDIA, SkipReason.OVERSIZED_BLOB,
    SkipReason.UNSUPPORTED_ENCODING, SkipReason.READ_ERROR
]

CredentialAssessmentLiteral = Literal[
    "NOT_APPLICABLE", "IDENTIFIER_ONLY", "SECRET_COMPONENT_ONLY",
    "COMPLETE_CREDENTIAL_PAIR", "PAIRING_UNASSESSED"
]


class ScanRequest(BaseModel):
    """Request to initiate a new scan."""
    repository_url: HttpUrl = Field(
        ...,
        description="Canonical HTTPS GitHub repository URL",
        examples=["https://github.com/octocat/Hello-World"],
    )

    @field_validator("repository_url", mode="before")
    @classmethod
    def validate_url_format(cls, v: str | HttpUrl) -> str:
        """Ensure URL is a string for regex validation."""
        return str(v)


class ScanResponse(BaseModel):
    """Response after initiating a scan."""
    job_id: UUID
    status: JobStatusLiteral = JobStatus.QUEUED
    message: str = "Scan job successfully queued."
    created_at: datetime
    poll_url: str


class ErrorResponse(BaseModel):
    """Standard error response."""
    error_code: ErrorCodeLiteral
    message: str
    job_id: UUID | None = None


class JobSummary(BaseModel):
    """Summary metrics for a completed scan."""
    total_unique_findings: int = 0
    total_occurrences: int = 0
    severity_counts: dict[SeverityLiteral, int] = Field(default_factory=dict)
    presence_counts: dict[PresenceLiteral, int] = Field(default_factory=dict)
    commits_scanned: int = 0
    historical_cutoff_reached: bool = False
    files_scanned: int = 0
    file_count_cap_reached: bool = False
    historical_hunks_scanned: int = 0
    historical_data_cap_reached: bool = False
    skipped_files_count: int = 0
    skipped_files: list[SkippedFile] = Field(default_factory=list)
    elapsed_seconds: float = 0.0
    disclaimer: str = DISCLAIMER


class SkippedFile(BaseModel):
    """A file that was skipped during scanning."""
    path: str
    reason: SkipReasonLiteral
    size_bytes: int | None = None


class JobStatusResponse(BaseModel):
    """Response for job status polling."""
    job_id: UUID
    status: JobStatusLiteral
    scan_outcome: ScanOutcomeLiteral | None = None
    message: str | None = None
    progress_stage: str | None = None
    progress_current: int = 0
    progress_total: int = 0
    created_at: datetime
    started_at: datetime | None = None
    completed_at: datetime | None = None
    summary: JobSummary | None = None
    findings: list[Finding] | None = None
    error_code: ErrorCodeLiteral | None = None


class Occurrence(BaseModel):
    """A specific occurrence of a secret in the repository."""
    occurrence_id: UUID
    file_path: str
    line_number: int | None = None
    commit_hash: str
    commit_date: datetime
    commit_author: str
    presence: PresenceLiteral
    context_lines: list[str] = Field(default_factory=list)


class Remediation(BaseModel):
    """Prioritized remediation guidance for a finding."""
    priority_1_revocation: str
    priority_2_audit: str
    priority_3_history: str
    priority_4_prevention: str


class Finding(BaseModel):
    """A deduplicated secret finding with all occurrences."""
    finding_id: UUID
    rule_id: str
    rule_name: str
    detector_category: DetectorCategoryLiteral
    credential_assessment: CredentialAssessmentLiteral = "NOT_APPLICABLE"
    severity: SeverityLiteral
    confidence: ConfidenceLiteral
    presence: PresenceLiteral
    masked_value: str
    total_occurrences: int
    occurrences: list[Occurrence]
    remediation: Remediation


class CancelResponse(BaseModel):
    """Response for a scan cancellation request."""
    job_id: UUID
    status: JobStatusLiteral
    cancellation_requested: bool = False
    message: str


class ExportRequest(BaseModel):
    """Request to export scan results."""
    format: Literal["json", "markdown"] = "json"


class InternalFinding(BaseModel):
    """Internal finding with raw secret for deduplication (never serialized)."""
    finding_id: UUID
    rule_id: str
    rule_name: str
    detector_category: DetectorCategoryLiteral
    credential_assessment: CredentialAssessmentLiteral = "NOT_APPLICABLE"
    severity: SeverityLiteral
    confidence: ConfidenceLiteral
    presence: PresenceLiteral
    raw_secret: str  
    masked_value: str
    occurrences: list[Occurrence]
    remediation: Remediation
    hmac_fingerprint: str

    model_config = ConfigDict(frozen=False)


class JobData(BaseModel):
    """Internal job data structure (stored in memory)."""
    job_id: UUID
    repository_url: str
    status: JobStatusLiteral
    scan_outcome: ScanOutcomeLiteral | None = None
    created_at: datetime
    started_at: datetime | None = None
    completed_at: datetime | None = None
    progress_stage: str | None = None
    progress_current: int = 0
    progress_total: int = 0
    ephemeral_salt: bytes | None = None
    findings: list[InternalFinding] = Field(default_factory=list)
    skipped_files: list[SkippedFile] = Field(default_factory=list)
    error_code: ErrorCodeLiteral | None = None
    error_message: str | None = None
    cancelled: bool = False
    process_pid: int | None = None
    scratch_dir: str | None = None
    files_scanned: int = 0
    commits_scanned: int = 0
    historical_hunks_scanned: int = 0
    file_count_cap_reached: bool = False
    historical_cutoff_reached: bool = False
    historical_data_cap_reached: bool = False

    model_config = ConfigDict(arbitrary_types_allowed=True)