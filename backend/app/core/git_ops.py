from __future__ import annotations
import logging
import re
import subprocess
from pathlib import Path
from typing import Any
from app.utils.security import get_git_command_args, run_git_command
from config.settings import BINARY_MEDIA_EXTENSIONS, settings

logger = logging.getLogger("secretsentry.git_ops")


class GitError(Exception):
    """Git operation error with context."""
    def __init__(self, message: str, command: list[str] | None = None, returncode: int | None = None):
        super().__init__(message)
        self.command = command
        self.returncode = returncode


def clone_repository(url: str, target_dir: Path, depth: int = 500) -> tuple[bool, str | None]:
    """Clone a repository with bounded depth.
    
    Args:
        url: Repository URL (HTTPS GitHub URL or local file:// URI for demo fixture)
        target_dir: Target directory for clone
        depth: Clone depth (default 500 per spec)
        
    Returns:
        Tuple of (success, error_message_if_failed)
    """
    from app.utils.security import sanitize_git_environment

    # For local file:// URIs (demo fixture), use the filesystem path directly
    # and extend GIT_ALLOW_PROTOCOL to include 'file'.
    clone_source = url
    clone_env = None
    if url.startswith("file://"):
        from urllib.parse import urlparse, unquote
        parsed = urlparse(url)
        path_str = unquote(parsed.path).lstrip("/")
        local_path = Path(path_str)
        if not local_path.exists():
            return False, "ERR_REPO_NOT_FOUND"
        clone_source = str(local_path)
        # Allow 'file' protocol only for this local clone
        clone_env = sanitize_git_environment()
        clone_env["GIT_ALLOW_PROTOCOL"] = "https:file"

    args = get_git_command_args([
        "clone",
        f"--depth={depth}",
        # A depth-limited clone defaults to a single branch unless explicitly
        # disabled. Fetch every branch tip so --all history scans are meaningful.
        "--no-single-branch",
        "--no-recurse-submodules",
        clone_source,
        str(target_dir),
    ])
    try:
        result = run_git_command(
            args,
            env=clone_env,
            timeout=60,
            capture_output=True,
        )
        if result.returncode != 0:
            stderr = result.stderr.strip() if result.stderr else "Unknown error"
            logger.warning(f"Git clone failed: {stderr}")
            if "not found" in stderr.lower() or "could not read from remote" in stderr.lower():
                return False, "ERR_REPO_NOT_FOUND"
            if "rate limit" in stderr.lower() or "429" in stderr:
                return False, "ERR_GIT_TRANSPORT_RATE_LIMITED"
            return False, "ERR_REPO_NOT_FOUND"
        logger.info(f"Successfully cloned {url} to {target_dir}")
        return True, None
    except subprocess.TimeoutExpired:
        return False, "ERR_GIT_TRANSPORT_RATE_LIMITED"
    except Exception as e:
        logger.exception(f"Git clone exception: {e}")
        return False, "ERR_REPO_NOT_FOUND"


def get_default_branch(repo_dir: Path) -> str | None:
    """Get the default branch name of a cloned repository."""
    args = get_git_command_args(["symbolic-ref", "refs/remotes/origin/HEAD"])
    try:
        result = run_git_command(args, cwd=repo_dir, timeout=10)
        if result.returncode == 0 and result.stdout:
            ref = result.stdout.strip()
            if ref.startswith("refs/remotes/origin/"):
                return ref[len("refs/remotes/origin/"):]
    except Exception as e:
        logger.warning(f"Failed to get default branch: {e}")
    return "main"


def get_head_commit(repo_dir: Path) -> str | None:
    """Get the HEAD commit SHA."""
    args = get_git_command_args(["rev-parse", "HEAD"])
    try:
        result = run_git_command(args, cwd=repo_dir, timeout=10)
        if result.returncode == 0 and result.stdout:
            return result.stdout.strip()
    except Exception as e:
        logger.warning(f"Failed to get HEAD commit: {e}")
    return None


def list_head_files(repo_dir: Path, max_files: int = 2000) -> list[dict[str, Any]]:
    """List tracked text files in HEAD with size info.
    
    Returns list of dicts with: path, size_bytes, is_binary
    """
    args = get_git_command_args(["ls-files", "-z"])
    try:
        result = run_git_command(args, cwd=repo_dir, timeout=30)
        if result.returncode != 0:
            logger.warning("git ls-files failed")
            return []
        files = result.stdout.split("\x00") if result.stdout else []
        files = [f for f in files if f]
        file_info = []
        for rel_path in files[:max_files]:
            file_path = repo_dir / rel_path
            try:
                stat = file_path.stat()
                if stat.st_size > settings.max_blob_size_bytes:
                    file_info.append({
                        "path": rel_path,
                        "size_bytes": stat.st_size,
                        "is_binary": False,
                        "skip_reason": "OVERSIZED_BLOB",
                    })
                    continue
                is_binary = is_binary_file(file_path)
                file_info.append({
                    "path": rel_path,
                    "size_bytes": stat.st_size,
                    "is_binary": is_binary,
                    "skip_reason": "BINARY_MEDIA" if is_binary else None,
                })
            except (OSError, PermissionError):
                file_info.append({
                    "path": rel_path,
                    "size_bytes": 0,
                    "is_binary": True,
                    "skip_reason": "READ_ERROR",
                })
        return file_info
    except Exception as e:
        logger.exception(f"Failed to list HEAD files: {e}")
        return []


def is_binary_file(file_path: Path) -> bool:
    """Classify known binary formats and detect binary content safely.

    Decode as UTF-8 before evaluating printable characters so valid
    multibyte Unicode text is not mistaken for binary data.
    """
    if file_path.suffix.lower() in BINARY_MEDIA_EXTENSIONS:
        return True
    try:
        with file_path.open("rb") as file_handle:
            chunk = file_handle.read(8192)
        if not chunk:
            return False
        if b"\\x00" in chunk:
            return True
        try:
            decoded = chunk.decode("utf-8-sig", errors="strict")
        except UnicodeDecodeError:
            return True
        if not decoded:
            return False
        allowed_controls = {"\\t", "\\n", "\\r", "\\f", "\\b"}
        non_text = sum(
            1
            for character in decoded
            if not character.isprintable() and character not in allowed_controls
        )
        return non_text / len(decoded) > 0.30
    except OSError:
        return True


def get_file_content(repo_dir: Path, file_path: str) -> str | None:
    """Get content of a file from HEAD."""
    full_path = repo_dir / file_path
    if not full_path.exists() or not full_path.is_file():
        return None
    try:
        if full_path.stat().st_size > settings.max_blob_size_bytes:
            return None
    except OSError:
        return None
    try:
        return full_path.read_text(encoding="utf-8", errors="strict")
    except (UnicodeDecodeError, OSError):
        return None


def get_commit_log(
    repo_dir: Path,
    max_count: int = 500,
) -> list[dict[str, Any]]:
    """Get bounded patch history across all fetched refs.

    The structured NUL-delimited commit header avoids collisions when author
    names, email addresses, or subjects contain the legacy pipe delimiter.
    Zero-context patches keep the amount of parsed data bounded and make each
    added line's new-file line number unambiguous.
    """
    commit_format = "%x1eSSCOMMIT%x00%H%x00%an%x00%ae%x00%at%x00%s"
    args = get_git_command_args([
        "-c",
        "core.quotePath=false",
        "log",
        "--all",
        "--full-history",
        f"--max-count={max_count}",
        "--no-ext-diff",
        "--no-color",
        "-U0",
        f"--format={commit_format}",
        "--diff-filter=ACMR",
        "--",
    ])
    try:
        result = run_git_command(args, cwd=repo_dir, timeout=120)
        if result.returncode != 0:
            logger.warning(f"git log failed: {result.stderr}")
            return []
        return parse_git_log_output(result.stdout)
    except subprocess.TimeoutExpired:
        logger.warning("git log timed out")
        return []
    except Exception as e:
        logger.exception(f"git log exception: {e}")
        return []


def _decode_git_path(value: str) -> str | None:
    """Decode the destination path from a Git `+++` patch header."""
    import ast

    value = value.rstrip("\r")
    if value == "/dev/null":
        return None

    if value.startswith('"'):
        # Git quotes paths containing tabs/newlines/non-ASCII bytes using C
        # escapes. Python literal parsing handles the corresponding escapes.
        escaped = False
        closing_quote = None
        for index, character in enumerate(value[1:], start=1):
            if character == '"' and not escaped:
                closing_quote = index
                break
            if character == "\\" and not escaped:
                escaped = True
            else:
                escaped = False
        if closing_quote is None:
            return None
        try:
            value = ast.literal_eval(value[: closing_quote + 1])
        except (SyntaxError, ValueError):
            return None
    else:
        # Git separates optional timestamps from unquoted paths with a tab.
        value = value.split("\t", 1)[0]

    if value.startswith("b/"):
        value = value[2:]
    return value or None


def _parse_structured_git_log_output(output: str) -> list[dict[str, Any]]:
    """Parse Git patches emitted by get_commit_log, retaining hunk line data."""
    marker = "\x1eSSCOMMIT\x00"
    commits: list[dict[str, Any]] = []
    hunk_header = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@")

    for record in output.split(marker):
        if not record.strip("\r\n"):
            continue
        metadata, separator, patch = record.partition("\n")
        fields = metadata.lstrip("\r\n").split("\x00", 4)
        if len(fields) != 5:
            logger.warning("Skipping malformed structured Git commit header")
            continue

        commit_hash, author, email, timestamp, subject = fields
        if not commit_hash or not all(c in "0123456789abcdef" for c in commit_hash.lower()):
            logger.warning("Skipping Git commit with invalid SHA")
            continue

        try:
            commit_date = int(timestamp)
        except ValueError:
            commit_date = 0

        commit: dict[str, Any] = {
            "hash": commit_hash,
            "author": author,
            "email": email,
            "date": commit_date,
            "subject": subject,
            "files": [],
        }
        current_file: dict[str, Any] | None = None
        current_hunk: dict[str, Any] | None = None
        next_new_line: int | None = None

        for line in patch.splitlines():
            if line.startswith("diff --git "):
                current_file = None
                current_hunk = None
                next_new_line = None
                continue

            if line.startswith("+++ ") and current_hunk is None:
                path = _decode_git_path(line[4:])
                if path is None:
                    current_file = None
                    current_hunk = None
                    continue
                current_file = {
                    "path": path,
                    "added_lines": [],
                    "added_line_numbers": [],
                    "deleted_lines": [],
                    "hunks": [],
                }
                commit["files"].append(current_file)
                current_hunk = None
                next_new_line = None
                continue

            if line.startswith("@@"):
                match = hunk_header.match(line)
                if not match or current_file is None:
                    current_hunk = None
                    next_new_line = None
                    continue
                next_new_line = int(match.group(1))
                current_hunk = {
                    "added_lines": [],
                    "added_line_numbers": [],
                    "new_start_line": next_new_line,
                }
                current_file["hunks"].append(current_hunk)
                continue

            if current_hunk is None or current_file is None:
                continue

            if line.startswith("+"):
                added_line = line[1:]
                current_hunk["added_lines"].append(added_line)
                current_hunk["added_line_numbers"].append(next_new_line)
                current_file["added_lines"].append(added_line)
                current_file["added_line_numbers"].append(next_new_line)
                if next_new_line is not None:
                    next_new_line += 1
            elif line.startswith(" "):
                if next_new_line is not None:
                    next_new_line += 1
            # Deleted lines do not advance the new-file line counter.

        commits.append(commit)

    return commits


def parse_git_log_output(output: str | None) -> list[dict[str, Any]]:
    """Parse structured Git output, retaining a legacy parser for old callers."""
    if not output:
        return []
    if "\x1eSSCOMMIT\x00" in output:
        return _parse_structured_git_log_output(output)

    # Backward-compatible parser for older fixtures and stored test output.
    commits = []
    current_commit = None
    current_file = None
    in_diff = False
    for line in output.split("\n"):
        if "|" in line and line.count("|") >= 4:
            parts = line.split("|", 4)
            if 6 <= len(parts[0]) <= 40 and all(c in "0123456789abcdef" for c in parts[0].lower()):
                if current_commit:
                    commits.append(current_commit)
                current_commit = {
                    "hash": parts[0],
                    "author": parts[1],
                    "email": parts[2],
                    "date": int(parts[3]) if parts[3].isdigit() else 0,
                    "subject": parts[4] if len(parts) > 4 else "",
                    "files": [],
                }
                current_file = None
                in_diff = False
                continue
        if line.startswith("diff --git "):
            in_diff = True
            # Legacy fixture format has no +++ header, so retain its simple path extraction.
            parts = line.split(" ")
            if len(parts) >= 4:
                path = parts[3][2:] if parts[3].startswith("b/") else parts[3]
                current_file = {
                    "path": path,
                    "added_lines": [],
                    "added_line_numbers": [],
                    "deleted_lines": [],
                    "hunks": [],
                }
                if current_commit:
                    current_commit["files"].append(current_file)
            continue
        if in_diff and current_file:
            if line.startswith("+") and not line.startswith("+++"):
                current_file["added_lines"].append(line[1:])
                current_file["added_line_numbers"].append(None)
            elif line.startswith("-") and not line.startswith("---"):
                current_file["deleted_lines"].append(line[1:])
    if current_commit:
        commits.append(current_commit)
    return commits


def verify_repository_accessible(url: str) -> tuple[bool, str | None]:
    """Verify repository is accessible via git ls-remote.
    
    For local file:// URIs (used by the built-in demo fixture), skip the
    network check and validate the path directly — GIT_ALLOW_PROTOCOL=https
    would otherwise block the file protocol.
    
    Returns (accessible, error_code_if_not).
    """
    if url.startswith("file://"):
        # Trusted local path — convert URI to path and check for .git
        from urllib.parse import urlparse, unquote
        parsed = urlparse(url)
        local_path = Path(unquote(parsed.path.lstrip("/")))
        # On Windows the path starts like /D:/..., strip the leading slash
        if not local_path.exists():
            # Try with the raw path string for Windows drive letters
            path_str = parsed.path.lstrip("/")
            local_path = Path(path_str)
        if local_path.exists() and (local_path / ".git").exists():
            return True, None
        return False, "ERR_REPO_NOT_FOUND"

    args = get_git_command_args(["ls-remote", "--heads", url])
    try:
        result = run_git_command(args, timeout=15)
        if result.returncode == 0:
            return True, None
        stderr = result.stderr.strip() if result.stderr else ""
        if "not found" in stderr.lower() or "could not read" in stderr.lower():
            return False, "ERR_REPO_NOT_FOUND"
        if "rate limit" in stderr.lower() or "429" in stderr:
            return False, "ERR_GIT_TRANSPORT_RATE_LIMITED"
        return False, "ERR_REPO_NOT_FOUND"
    except subprocess.TimeoutExpired:
        return False, "ERR_GIT_TRANSPORT_RATE_LIMITED"
    except Exception as e:
        logger.exception(f"ls-remote failed: {e}")
        return False, "ERR_REPO_NOT_FOUND"