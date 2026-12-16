"""Pytest configuration and fixtures."""

from __future__ import annotations

import asyncio
import os
import shutil
import tempfile
from pathlib import Path
from uuid import uuid4

import pytest
from httpx import ASGITransport, AsyncClient

from app.core.job_manager import job_manager
from app.main import app


@pytest.fixture(scope="session")
def event_loop():
    """Create event loop for async tests."""
    loop = asyncio.get_event_loop_policy().new_event_loop()
    yield loop
    loop.close()


@pytest.fixture(scope="function")
async def async_client():
    """Async HTTP client for testing."""
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        yield client


@pytest.fixture(scope="function")
def temp_dir():
    """Create a temporary directory for tests."""
    tmp = Path(tempfile.mkdtemp(prefix="secretsentry-test-"))
    yield tmp
    shutil.rmtree(tmp, ignore_errors=True)


@pytest.fixture(scope="function")
def clean_job_manager():
    """Ensure job manager is clean before and after tests."""
    # Clear all jobs
    with job_manager._lock:
        job_manager._jobs.clear()
    yield job_manager
    # Cleanup after
    with job_manager._lock:
        job_manager._jobs.clear()


@pytest.fixture
def sample_job_id():
    """Generate a sample job ID."""
    return uuid4()


@pytest.fixture
def sample_repo_url():
    """Sample valid GitHub URL."""
    return "https://github.com/octocat/Hello-World"


@pytest.fixture
def invalid_repo_urls():
    """List of invalid GitHub URLs for testing."""
    return [
        "not-a-url",
        "http://github.com/owner/repo",
        "git://github.com/owner/repo",
        "ssh://git@github.com/owner/repo",
        "https://user:pass@github.com/owner/repo",
        "https://github.com/owner/repo?param=value",
        "https://github.com/owner/repo#fragment",
        "https://github.com/192.168.1.1/repo",
        "https://github.com:8080/owner/repo",
        "",
    ]


@pytest.fixture
def valid_repo_urls():
    """List of valid GitHub URLs for testing."""
    return [
        "https://github.com/octocat/Hello-World",
        "https://github.com/owner/repo",
        "https://github.com/user-name/repo_name",
        "https://github.com/owner/repo.git",
        "https://github.com/org-name/repo-name-123",
    ]


# ─── Test Markers ──────────────────────────────────────────────────────────

def pytest_configure(config):
    """Register custom markers."""
    config.addinivalue_line("markers", "unit: Unit tests")
    config.addinivalue_line("markers", "integration: Integration tests")
    config.addinivalue_line("markers", "slow: Slow tests")
    config.addinivalue_line("markers", "security: Security-focused tests")


# ─── Environment Setup ─────────────────────────────────────────────────────

@pytest.fixture(autouse=True, scope="session")
def setup_test_env():
    """Set up test environment variables."""
    os.environ["APP_DEBUG"] = "true"
    os.environ["SCAN_TIMEOUT_SECONDS"] = "180"
    os.environ["MAX_CONCURRENT_SCANS"] = "2"
    yield
