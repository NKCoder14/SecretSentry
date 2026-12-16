"""SecretSentry configuration and constants.

All resource limits use exact binary units (IEC) as specified in PRD/SRS.
1 MiB = 1,048,576 bytes
100 MiB = 104,857,600 bytes
150 MiB = 157,286,400 bytes
"""

from __future__ import annotations

import os
import re
from enum import Enum
from pathlib import Path
from typing import Final

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Application settings loaded from environment variables."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
    )

    # Application
    app_host: str = "127.0.0.1"
    app_port: int = 8000
    app_debug: bool = True

    # Scan Limits (exact binary values per specification)
    scan_timeout_seconds: int = 180
    max_concurrent_scans: int = 2
    max_commits: int = 500
    max_head_files: int = 2000
    max_blob_size_bytes: int = 1_048_576  # 1 MiB
    max_historical_blocks: int = 2000
    max_historical_diff_bytes: int = 104_857_600  # 100 MiB
    scratch_storage_threshold_bytes: int = 157_286_400  # 150 MiB
    scratch_monitor_interval_ms: int = 500
    report_retention_seconds: int = 3600  # 60 minutes

    # Git Configuration
    git_clone_depth: int = 500
    git_allow_protocol: str = "https"

    # Security
    secret_key: str = ""


# Global settings instance
settings = Settings()

# ─── Constants ────────────────────────────────────────────────────────────────

# URL Validation
GITHUB_URL_PATTERN: Final[re.Pattern] = re.compile(
    r"^https://github\.com/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+(?:\.git)?$"
)

# Job Execution Status (Technical Lifecycle)
class JobStatus(str, Enum):
    QUEUED = "QUEUED"
    VALIDATING = "VALIDATING"
    CLONING = "CLONING"
    SCANNING_HEAD = "SCANNING_HEAD"
    SCANNING_HISTORY = "SCANNING_HISTORY"
    COMPILING_REPORT = "COMPILING_REPORT"
    COMPLETED = "COMPLETED"
    FAILED = "FAILED"
    CANCELLED = "CANCELLED"

    # Class-level sets for backward compatibility
    TERMINAL = {COMPLETED, FAILED, CANCELLED}
    ACTIVE = {VALIDATING, CLONING, SCANNING_HEAD, SCANNING_HISTORY, COMPILING_REPORT}
    CANCELLABLE = {QUEUED, VALIDATING, CLONING, SCANNING_HEAD, SCANNING_HISTORY, COMPILING_REPORT}
    ALL = {QUEUED, VALIDATING, CLONING, SCANNING_HEAD, SCANNING_HISTORY, COMPILING_REPORT, COMPLETED, FAILED, CANCELLED}

    @property
    def is_terminal(self) -> bool:
        return self in JobStatus.TERMINAL

    @property
    def is_active(self) -> bool:
        return self in JobStatus.ACTIVE

    @property
    def is_cancellable(self) -> bool:
        return self in JobStatus.CANCELLABLE


# Scan Outcome (Informational Assessment)
class ScanOutcome(str, Enum):
    CLEAN = "CLEAN"
    FINDINGS_DETECTED = "FINDINGS_DETECTED"
    PARTIAL_COVERAGE = "PARTIAL_COVERAGE"
    NOT_APPLICABLE = "NOT_APPLICABLE"


# Error Codes
class ErrorCode(str, Enum):
    ERR_INVALID_URL = "ERR_INVALID_URL"
    ERR_REPO_NOT_FOUND = "ERR_REPO_NOT_FOUND"
    ERR_API_RATE_LIMITED = "ERR_API_RATE_LIMITED"
    ERR_GIT_TRANSPORT_RATE_LIMITED = "ERR_GIT_TRANSPORT_RATE_LIMITED"
    ERR_SERVER_BUSY = "ERR_SERVER_BUSY"
    ERR_STORAGE_EXCEEDED = "ERR_STORAGE_EXCEEDED"
    ERR_SCAN_TIMEOUT = "ERR_SCAN_TIMEOUT"
    ERR_SCAN_CANCELLED = "ERR_SCAN_CANCELLED"
    ERR_INTERNAL_FAILURE = "ERR_INTERNAL_FAILURE"
    ERR_JOB_NOT_FOUND = "ERR_JOB_NOT_FOUND"
    ERR_JOB_EXPIRED = "ERR_JOB_EXPIRED"


# HTTP Status Mapping
ERROR_HTTP_STATUS: Final[dict[ErrorCode, int]] = {
    ErrorCode.ERR_INVALID_URL: 400,
    ErrorCode.ERR_REPO_NOT_FOUND: 404,
    ErrorCode.ERR_API_RATE_LIMITED: 403,
    ErrorCode.ERR_GIT_TRANSPORT_RATE_LIMITED: 429,
    ErrorCode.ERR_SERVER_BUSY: 429,
    ErrorCode.ERR_STORAGE_EXCEEDED: 422,
    ErrorCode.ERR_SCAN_TIMEOUT: 408,
    ErrorCode.ERR_SCAN_CANCELLED: 200,
    ErrorCode.ERR_INTERNAL_FAILURE: 500,
    ErrorCode.ERR_JOB_NOT_FOUND: 404,
    ErrorCode.ERR_JOB_EXPIRED: 410,
}

# User-facing error messages
ERROR_MESSAGES: Final[dict[ErrorCode, str]] = {
    ErrorCode.ERR_INVALID_URL: (
        "Please enter a valid canonical HTTPS GitHub repository URL "
        "(e.g., https://github.com/owner/repo) without credentials or parameters."
    ),
    ErrorCode.ERR_REPO_NOT_FOUND: (
        "Repository not found or private. SecretSentry only scans publicly accessible GitHub repositories."
    ),
    ErrorCode.ERR_API_RATE_LIMITED: (
        "GitHub REST API rate limit encountered. Please try again shortly."
    ),
    ErrorCode.ERR_GIT_TRANSPORT_RATE_LIMITED: (
        "GitHub Git network transport rate limit or clone rejection encountered. Please retry shortly."
    ),
    ErrorCode.ERR_SERVER_BUSY: (
        "Server is busy. Maximum concurrent scans (2) reached. Please try again later."
    ),
    ErrorCode.ERR_STORAGE_EXCEEDED: (
        "Repository size exceeded the 150 MiB temporary storage limit during retrieval. Scan aborted."
    ),
    ErrorCode.ERR_SCAN_TIMEOUT: (
        "Scan exceeded the 180-second time limit and was terminated."
    ),
    ErrorCode.ERR_SCAN_CANCELLED: (
        "Scan job was cancelled by user. Ephemeral resources have been purged."
    ),
    ErrorCode.ERR_INTERNAL_FAILURE: (
        "An internal error occurred. Please try again or contact support."
    ),
    ErrorCode.ERR_JOB_NOT_FOUND: "Scan job not found.",
    ErrorCode.ERR_JOB_EXPIRED: "Scan job has expired (60-minute retention limit).",
}


# HTTP Status Mapping
ERROR_HTTP_STATUS: Final[dict[str, int]] = {
    ErrorCode.ERR_INVALID_URL: 400,
    ErrorCode.ERR_REPO_NOT_FOUND: 404,
    ErrorCode.ERR_API_RATE_LIMITED: 403,
    ErrorCode.ERR_GIT_TRANSPORT_RATE_LIMITED: 429,
    ErrorCode.ERR_SERVER_BUSY: 429,
    ErrorCode.ERR_STORAGE_EXCEEDED: 422,
    ErrorCode.ERR_SCAN_TIMEOUT: 408,
    ErrorCode.ERR_SCAN_CANCELLED: 200,
    ErrorCode.ERR_INTERNAL_FAILURE: 500,
    ErrorCode.ERR_JOB_NOT_FOUND: 404,
    ErrorCode.ERR_JOB_EXPIRED: 410,
}

# User-facing error messages
ERROR_MESSAGES: Final[dict[str, str]] = {
    ErrorCode.ERR_INVALID_URL: (
        "Please enter a valid canonical HTTPS GitHub repository URL "
        "(e.g., https://github.com/owner/repo) without credentials or parameters."
    ),
    ErrorCode.ERR_REPO_NOT_FOUND: (
        "Repository not found or private. SecretSentry only scans publicly accessible GitHub repositories."
    ),
    ErrorCode.ERR_API_RATE_LIMITED: (
        "GitHub REST API rate limit encountered. Please try again shortly."
    ),
    ErrorCode.ERR_GIT_TRANSPORT_RATE_LIMITED: (
        "GitHub Git network transport rate limit or clone rejection encountered. Please retry shortly."
    ),
    ErrorCode.ERR_SERVER_BUSY: (
        "Server is busy. Maximum concurrent scans (2) reached. Please try again later."
    ),
    ErrorCode.ERR_STORAGE_EXCEEDED: (
        "Repository size exceeded the 150 MiB temporary storage limit during retrieval. Scan aborted."
    ),
    ErrorCode.ERR_SCAN_TIMEOUT: (
        "Scan exceeded the 180-second time limit and was terminated."
    ),
    ErrorCode.ERR_SCAN_CANCELLED: (
        "Scan job was cancelled by user. Ephemeral resources have been purged."
    ),
    ErrorCode.ERR_INTERNAL_FAILURE: (
        "An internal error occurred. Please try again or contact support."
    ),
    ErrorCode.ERR_JOB_NOT_FOUND: "Scan job not found.",
    ErrorCode.ERR_JOB_EXPIRED: "Scan job has expired (60-minute retention limit).",
}

# Presence States
class Presence(str, Enum):
    CURRENT_HEAD = "CURRENT_HEAD"
    HISTORICAL_ONLY = "HISTORICAL_ONLY"
    BOTH_CURRENT_AND_HISTORICAL = "BOTH_CURRENT_AND_HISTORICAL"

    @classmethod
    def all_values(cls) -> set:
        return {cls.CURRENT_HEAD, cls.HISTORICAL_ONLY, cls.BOTH_CURRENT_AND_HISTORICAL}


# Severity Levels
class Severity(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFORMATIONAL = "INFORMATIONAL"

    @classmethod
    def all_values(cls) -> set:
        return {cls.CRITICAL, cls.HIGH, cls.MEDIUM, cls.LOW, cls.INFORMATIONAL}


# Detection Confidence
class Confidence(str, Enum):
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"


# Detector Categories
class DetectorCategory(str, Enum):
    SECRET_KEY = "SECRET_KEY"
    IDENTIFIER = "IDENTIFIER"
    SENSITIVE_FILE = "SENSITIVE_FILE"
    HIGH_ENTROPY = "HIGH_ENTROPY"


# Skip Reasons
class SkipReason(str, Enum):
    BINARY_MEDIA = "BINARY_MEDIA"
    OVERSIZED_BLOB = "OVERSIZED_BLOB"
    UNSUPPORTED_ENCODING = "UNSUPPORTED_ENCODING"
    READ_ERROR = "READ_ERROR"


# Progress Stages (for UI)
PROGRESS_STAGES: Final[list[str]] = [
    "Validating Repository",
    "Retrieving Working Tree & History",
    "Analyzing Current Files (HEAD)",
    "Scanning Commit Diffs",
    "Finalizing Report",
]

# Mandatory Disclaimer
DISCLAIMER: Final[str] = (
    "All findings represent unverified potential exposures based on pattern and heuristic matching. "
    "A pattern match does NOT prove that a credential is active or valid."
)

# Entropy Configuration
ENTROPY_MIN_LENGTH: Final[int] = 16
ENTROPY_MAX_LENGTH: Final[int] = 128
ENTROPY_BASE64_THRESHOLD: Final[float] = 3.20
ENTROPY_HEX_THRESHOLD: Final[float] = 3.00
ENTROPY_ASCII_MIN: Final[int] = 0x20
ENTROPY_ASCII_MAX: Final[int] = 0x7E

# Assignment context keywords for entropy candidate extraction
ENTROPY_KEYWORDS: Final[tuple[str, ...]] = (
    "key", "token", "secret", "password", "api", "auth", "cred"
)

# Masking Policy
MASK_ASTERISKS: Final[str] = "*" * 8
MASK_PRESERVE_PREFIX: Final[int] = 4
MASK_PRESERVE_SUFFIX: Final[int] = 3
MASK_MIN_LENGTH_FOR_PARTIAL: Final[int] = 8

# Private Key delimiters
PRIVATE_KEY_HEADER: Final[str] = "-----BEGIN"
PRIVATE_KEY_FOOTER: Final[str] = "-----END"
PRIVATE_KEY_MASKED_PLACEHOLDER: Final[str] = "[MASKED MULTILINE KEY MATERIAL]"

# Context lines for evidence
CONTEXT_LINES_BEFORE: Final[int] = 2
CONTEXT_LINES_AFTER: Final[int] = 2

# HMAC Deduplication
HMAC_SALT_BYTES: Final[int] = 32
HMAC_ALGORITHM: Final[str] = "sha256"

# Binary media extensions (skipped without triggering partial coverage)
BINARY_MEDIA_EXTENSIONS: Final[set[str]] = {
    ".png", ".jpg", ".jpeg", ".gif", ".bmp", ".tiff", ".webp", ".ico",
    ".pdf", ".zip", ".tar", ".gz", ".rar", ".7z", ".xz",
    ".exe", ".dll", ".so", ".dylib", ".wasm", ".bin",
    ".woff", ".woff2", ".ttf", ".eot", ".otf",
    ".mp3", ".mp4", ".avi", ".mov", ".mkv", ".webm",
    ".class", ".jar", ".war", ".ear",
    ".pyc", ".pyo", ".pyd",
}

# Sensitive filename patterns
SENSITIVE_FILENAME_PATTERNS: Final[list[re.Pattern]] = [
    re.compile(r"^\.env(\.local)?$"),
    re.compile(r"^credentials\.json$"),
    re.compile(r"^id_rsa(\.pub)?$"),
    re.compile(r"^id_ed25519(\.pub)?$"),
    re.compile(r"^id_ecdsa(\.pub)?$"),
]

# Lockfile patterns (inspected for tokens)
LOCKFILE_PATTERNS: Final[set[str]] = {
    "package-lock.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "Cargo.lock",
    "composer.lock",
    "Gemfile.lock",
    "poetry.lock",
    "Pipfile.lock",
    "requirements.txt",
    "requirements-dev.txt",
}

# Default temporary directory for scratch storage
DEFAULT_SCRATCH_BASE: Final[Path] = Path(
    os.environ.get("TMPDIR", os.environ.get("TEMP", "/tmp"))
)

# Git environment sanitization - variables to purge
GIT_ENV_VARS_TO_PURGE: Final[list[str]] = [
    "GIT_DIR",
    "GIT_WORK_TREE",
    "GIT_COMMON_DIR",
    "GIT_OBJECT_DIRECTORY",
    "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    "GIT_CONFIG_COUNT",
    "GIT_CONFIG_KEY_",
    "GIT_CONFIG_VALUE_",
    "GIT_CONFIG_PARAMETERS",
    "GIT_SSH_COMMAND",
    "GIT_EXTERNAL_DIFF",
    "GIT_EXEC_PATH",
    "GIT_OPTIONAL_LOCKS",
]

# Git environment overrides for subprocess
GIT_SUBPROCESS_ENV_OVERRIDES: Final[dict[str, str]] = {
    "GIT_ALLOW_PROTOCOL": "https",
    "GIT_TERMINAL_PROMPT": "0",
    "GIT_CONFIG_NOSYSTEM": "1",
    "GIT_CONFIG_GLOBAL": "/dev/null" if os.name != "nt" else "",
    "HOME": "/dev/null" if os.name != "nt" else "",
    "GIT_OPTIONAL_LOCKS": "0",
}

# Git config flags for every command
GIT_CONFIG_FLAGS: Final[list[str]] = [
    "-c", "credential.helper=",
    "-c", "core.askPass=",
    "-c", "diff.external=",
    "-c", "core.hooksPath=/dev/null",
]

# Context line count for evidence snippets
MAX_CONTEXT_LINES: Final[int] = 5  # 2 before + target + 2 after
