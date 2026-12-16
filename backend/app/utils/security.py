"""Security utilities: URL validation, environment sanitization, XSS protection."""

from __future__ import annotations

import html
import os
import re
import subprocess
import sys
from pathlib import Path

from config.settings import (
    GIT_CONFIG_FLAGS,
    GIT_SUBPROCESS_ENV_OVERRIDES,
    GITHUB_URL_PATTERN,
)

# ─── URL Validation ─────────────────────────────────────────────────────────

def validate_github_url(url: str) -> tuple[bool, str | None]:
    """Validate a GitHub URL against the canonical pattern.
    
    Args:
        url: The URL to validate.
        
    Returns:
        Tuple of (is_valid, error_message_if_invalid).
    """
    if not url or not isinstance(url, str):
        return False, "URL cannot be empty"

    url = url.strip()

    # Check for disallowed schemes
    disallowed_schemes = ("http://", "git://", "ssh://", "file://", "ext::")
    if any(url.startswith(scheme) for scheme in disallowed_schemes):
        return False, "Only HTTPS GitHub URLs are allowed"

    # Check for embedded credentials
    if "@" in url and "github.com" in url:
        # Pattern: https://user:pass@github.com/...
        if re.match(r"^https?://[^:]+:[^@]+@github\.com/", url):
            return False, "URL must not contain embedded credentials"
        # Pattern: https://user@github.com/...
        if re.match(r"^https?://[^@]+@github\.com/", url):
            return False, "URL must not contain embedded credentials"

    # Check for IP addresses
    if re.search(r"github\.com/\d+\.\d+\.\d+\.\d+", url):
        return False, "IP addresses not allowed in GitHub URLs"

    # Check for port numbers
    if re.search(r"github\.com:\d+/", url):
        return False, "Port numbers not allowed in GitHub URLs"

    # Check for query parameters or fragments
    if "?" in url or "#" in url:
        return False, "URL must not contain query parameters or fragments"

    # Validate against canonical pattern
    if not GITHUB_URL_PATTERN.match(url):
        return False, (
            "Invalid URL format. Must be a canonical HTTPS GitHub repository URL "
            "(e.g., https://github.com/owner/repo)"
        )

    return True, None


def normalize_github_url(url: str) -> str:
    """Normalize a GitHub URL to canonical form."""
    url = url.strip()
    # Remove trailing .git if present
    if url.endswith(".git"):
        url = url[:-4]
    # Ensure no trailing slash
    url = url.rstrip("/")
    return url


# ─── Git Environment Sanitization ───────────────────────────────────────────

def sanitize_git_environment() -> dict[str, str]:
    """Create a sanitized environment for Git subprocesses.
    
    Purges all inherited GIT_* variables and sets security overrides.
    Returns a new environment dict suitable for subprocess.Popen.
    """
    # Start with a clean environment
    env = {}

    # Copy only safe variables from parent
    safe_vars = {
        "PATH", "SYSTEMROOT", "SYSTEMDRIVE", "HOMEDRIVE", "HOMEPATH",
        "TEMP", "TMP", "TMPDIR", "USERPROFILE",
        "LANG", "LC_ALL", "LC_CTYPE",
    }

    for key, value in os.environ.items():
        if key in safe_vars:
            env[key] = value
        # Explicitly exclude all GIT_* variables
        elif not key.startswith("GIT_"):
            # Allow other non-GIT vars for compatibility
            env[key] = value

    # Apply security overrides
    for key, value in GIT_SUBPROCESS_ENV_OVERRIDES.items():
        if value:  # Skip empty values (e.g., Windows HOME)
            env[key] = value

    # Windows-specific: set HOME to isolated temp directory
    if sys.platform == "win32":
        temp_home = Path(tempfile.gettempdir()) / "secretsentry-git-home"
        temp_home.mkdir(exist_ok=True, mode=0o700)
        env["HOME"] = str(temp_home)
        env["GIT_CONFIG_GLOBAL"] = str(temp_home / ".gitconfig")
        # Create empty global config
        (temp_home / ".gitconfig").write_text("", encoding="utf-8")

    return env


def get_git_command_args(subcommand: list[str]) -> list[str]:
    """Build a secure git command argument list.
    
    Args:
        subcommand: Git subcommand and its arguments (e.g., ["clone", "--depth=500", "url", "dir"])
        
    Returns:
        Complete argument list for subprocess.Popen with shell=False.
    """
    return ["git"] + GIT_CONFIG_FLAGS + subcommand


# ─── Subprocess Execution ───────────────────────────────────────────────────

def run_git_command(
    args: list[str],
    cwd: Path | str | None = None,
    env: dict[str, str] | None = None,
    timeout: float | None = None,
    capture_output: bool = True,
) -> subprocess.CompletedProcess:
    """Execute a git command securely.
    
    Args:
        args: Command arguments (from get_git_command_args)
        cwd: Working directory
        env: Environment (will be sanitized if not provided)
        timeout: Timeout in seconds
        capture_output: Whether to capture stdout/stderr
        
    Returns:
        CompletedProcess result.
        
    Raises:
        subprocess.TimeoutExpired: If command exceeds timeout.
        subprocess.CalledProcessError: If command fails (check=True).
    """
    if env is None:
        env = sanitize_git_environment()

    # Ensure shell=False for security
    # Use explicit UTF-8 with replacement for invalid bytes to handle Windows
    return subprocess.run(
        args,
        cwd=cwd,
        env=env,
        timeout=timeout,
        capture_output=capture_output,
        encoding="utf-8",
        errors="replace",
        check=False,  # We'll handle return codes manually
        shell=False,
    )


# ─── XSS Protection ─────────────────────────────────────────────────────────

def html_escape(text: str | None) -> str:
    """Escape HTML special characters to prevent XSS."""
    if text is None:
        return ""
    return html.escape(str(text), quote=True)


def sanitize_for_display(text: str | None, max_length: int = 10000) -> str:
    """Sanitize text for safe display in HTML/JSON.
    
    Args:
        text: Input text
        max_length: Maximum allowed length (truncates if longer)
        
    Returns:
        Sanitized string safe for display.
    """
    if text is None:
        return ""

    # Truncate if too long
    if len(text) > max_length:
        text = text[:max_length] + "... [truncated]"

    # Escape HTML
    return html_escape(text)


def sanitize_path(path: str | Path) -> str:
    """Sanitize a file path for display (prevent path traversal display)."""
    path_str = str(path)
    # Normalize path separators
    path_str = path_str.replace("\\", "/")
    # Remove any directory traversal attempts in display
    parts = [p for p in path_str.split("/") if p and p != ".."]
    return "/".join(parts)


# ─── Path Safety ────────────────────────────────────────────────────────────

def is_path_within(root: Path, target: Path) -> bool:
    """Check if target path is within root directory (prevents path traversal)."""
    try:
        root_resolved = root.resolve()
        target_resolved = target.resolve()
        return target_resolved.is_relative_to(root_resolved)
    except (OSError, ValueError):
        return False


def safe_read_file(path: Path, max_size: int = 1_048_576) -> str | None:
    """Safely read a text file with size limit.
    
    Returns None if file is too large, not readable, or not text.
    """
    try:
        if not path.exists() or not path.is_file():
            return None

        stat = path.stat()
        if stat.st_size > max_size:
            return None

        # Try to read as UTF-8
        content = path.read_text(encoding="utf-8", errors="strict")
        return content
    except (UnicodeDecodeError, OSError, PermissionError):
        return None


# ─── Import tempfile at module level for Windows HOME ───────────────────────

import tempfile
