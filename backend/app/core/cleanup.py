from __future__ import annotations
import contextlib
import logging
import os
import shutil
import stat
import time
import uuid
from collections.abc import Generator
from pathlib import Path
from config.settings import DEFAULT_SCRATCH_BASE

logger = logging.getLogger("secretsentry.cleanup")

_MAX_CLEANUP_RETRIES = 5
_CLEANUP_RETRY_DELAY = 0.2 


def _on_windows_readonly(func, path, exc_info=None) -> None:
    """Error handler for shutil.rmtree to handle read-only files on Windows."""
    try:
        os.chmod(path, stat.S_IWRITE | stat.S_IWUSR)
        func(path)
    except Exception:
        pass


class ScratchDirectory:
    """Context manager for isolated scratch directory with guaranteed cleanup.

    Creates a unique temporary directory with restrictive permissions (0700 on POSIX)
    and ensures it's deleted on exit, even if an exception occurs.
    """

    def __init__(self, prefix: str = "secretsentry-") -> None:
        self.prefix = prefix
        self.path: Path | None = None
        self._created = False


    def __enter__(self) -> Path:
        """Create and return the scratch directory path."""
        unique_id = uuid.uuid4().hex[:12]
        dir_name = f"{self.prefix}{unique_id}"
        self.path = DEFAULT_SCRATCH_BASE / dir_name
        self.path.mkdir(parents=True, exist_ok=False, mode=0o700)
        self._created = True
        logger.debug(f"Created scratch directory: {self.path}")
        return self.path


    def __exit__(
        self,
        exc_type: type[BaseException] | None = None,
        exc_val: BaseException | None = None,
        exc_tb: object | None = None,
    ) -> None:
        """Clean up the scratch directory."""
        if self.path and self._created:
            self.cleanup()


    def cleanup(self) -> bool:
        """Force cleanup of the scratch directory with retries for Windows file locking.

        Returns:
            True if cleanup succeeded, False otherwise.
        """
        if not self.path or not self._created:
            return True

        for attempt in range(_MAX_CLEANUP_RETRIES):
            try:
                if self.path.exists():
                    shutil.rmtree(self.path, onerror=_on_windows_readonly)
                    if not self.path.exists():
                        logger.debug(f"Cleaned up scratch directory: {self.path}")
                        self._created = False
                        return True
                    logger.debug(
                        f"Scratch directory still exists after cleanup attempt "
                        f"{attempt + 1}/{_MAX_CLEANUP_RETRIES}: {self.path}"
                    )
                else:
                    self._created = False
                    return True
            except Exception as e:
                logger.debug(f"Cleanup attempt {attempt + 1} failed: {e}")

            if attempt < _MAX_CLEANUP_RETRIES - 1:
                time.sleep(_CLEANUP_RETRY_DELAY * (attempt + 1)) 
        try:
            if self.path.exists():
                shutil.rmtree(self.path, onerror=_on_windows_readonly)
                if not self.path.exists():
                    self._created = False
                    return True
        except Exception as e:
            logger.error(f"Failed to cleanup scratch directory {self.path}: {e}")
            return False
        logger.warning(f"Scratch directory still exists after {attempt + 1} cleanup attempts: {self.path}")
        return False


@contextlib.contextmanager
def scratch_directory(prefix: str = "secretsentry-") -> Generator[Path, None, None]:
    """Context manager for creating and cleaning up a scratch directory.

    Usage:
        with scratch_directory() as scratch_path:
            # Use scratch_path for git clone, etc.
            pass
        # Automatically cleaned up on exit
    """
    scratch = ScratchDirectory(prefix)
    try:
        yield scratch.__enter__()
    finally:
        scratch.__exit__(None, None, None)


def get_scratch_size(path: Path) -> int:
    """Calculate total size of scratch directory in bytes.

    Does not follow symlinks to avoid escaping the scratch directory.
    """
    total = 0
    try:
        for entry in os.scandir(path):
            if entry.is_file(follow_symlinks=False):
                total += entry.stat(follow_symlinks=False).st_size
            elif entry.is_dir(follow_symlinks=False):
                total += get_scratch_size(Path(entry.path))
    except (OSError, PermissionError):
        pass
    return total


def purge_directory(path: Path) -> bool:
    """Forcefully purge a directory and all contents with retries for Windows.

    Used for emergency cleanup on cancellation/timeout.
    """
    for attempt in range(_MAX_CLEANUP_RETRIES):
        try:
            if path.exists():
                shutil.rmtree(path, onerror=_on_windows_readonly)
                if not path.exists():
                    return True
        except Exception as e:
            logger.debug(f"Purge attempt {attempt + 1} failed: {e}")

        if attempt < _MAX_CLEANUP_RETRIES - 1:
            time.sleep(_CLEANUP_RETRY_DELAY * (attempt + 1))

    try:
        if path.exists():
            shutil.rmtree(path, onerror=_on_windows_readonly)
            return not path.exists()
    except Exception as e:
        logger.error(f"Failed to purge directory {path}: {e}")
    return False