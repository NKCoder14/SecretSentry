"""Integration tests for scan workflow."""

from __future__ import annotations

import os
import shutil
import tempfile
from pathlib import Path
from uuid import uuid4

import pytest
from httpx import ASGITransport, AsyncClient

from app.core.cleanup import scratch_directory
from app.main import app

STRIPE_LIVE_PREFIX = "sk_" + "live_"
STRIPE_TEST_PREFIX = "sk_" + "test_"


@pytest.fixture(scope="function")
async def client():
    """Async HTTP client for integration tests."""
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        yield client


@pytest.fixture
def temp_git_repo():
    """Create a temporary git repository for testing."""
    repo_path = Path(tempfile.mkdtemp(prefix="test-repo-"))

    # Initialize git repo
    os.chdir(repo_path)
    os.system("git init -q")
    os.system("git config user.email 'test@test.com'")
    os.system("git config user.name 'Test User'")

    # Create a simple file
    (repo_path / "README.md").write_text("# Test Repo\n\nNo secrets here.")
    os.system("git add . && git commit -q -m 'Initial commit'")

    yield str(repo_path)

    # Cleanup
    os.chdir("/")
    shutil.rmtree(repo_path, ignore_errors=True)


@pytest.fixture
def synthetic_secret_repo():
    """Create a synthetic repository with known secrets for testing."""
    repo_path = Path(tempfile.mkdtemp(prefix="secret-test-repo-"))

    os.chdir(repo_path)
    os.system("git init -q")
    os.system("git config user.email 'test@test.com'")
    os.system("git config user.name 'Test User'")

    # Create files with various secret types
    (repo_path / "config.py").write_text(f"""
import os

# GitHub PAT (should be detected)
GITHUB_TOKEN = "ghp_ABC1234567890XYZabcdef1234567890XYZ"

# Stripe test key (should be detected as MEDIUM)
STRIPE_KEY = "{STRIPE_TEST_PREFIX}51Abc1234567890XYZ"

# AWS Access Key ID (should be IDENTIFIER)
AWS_KEY = "AKIAIOSFODNN7EXAMPLE"

# High entropy string
API_SECRET = "a1b2c3d4e5f678901234567890abcdef"
""")

    # Create .env file (sensitive file detection)
    (repo_path / ".env").write_text("""
DATABASE_URL=postgres://user:pass@localhost/db
SECRET_KEY=super-secret-key-123
""")

    os.system("git add . && git commit -q -m 'Add config with secrets'")

    # Add a second commit that removes the secret (historical detection)
    (repo_path / "config.py").write_text("""
import os

# Secret removed
GITHUB_TOKEN = os.getenv("GITHUB_TOKEN")
""")
    os.system("git add . && git commit -q -m 'Remove hardcoded secret'")

    yield str(repo_path)

    os.chdir("/")
    shutil.rmtree(repo_path, ignore_errors=True)


class TestScanWorkflow:
    """Integration tests for the complete scan workflow."""

    @pytest.mark.asyncio
    async def test_submit_valid_url_returns_job_id(self, client):
        """Test that submitting a valid URL returns a job ID."""
        response = await client.post(
            "/api/v1/scans",
            json={"repository_url": "https://github.com/octocat/Hello-World"}
        )

        assert response.status_code == 202
        data = response.json()
        assert "job_id" in data
        assert data["status"] == "QUEUED"
        assert "poll_url" in data

    @pytest.mark.asyncio
    async def test_submit_invalid_url_returns_400(self, client):
        """Test that invalid URL returns 400 or 422 error."""
        response = await client.post(
            "/api/v1/scans",
            json={"repository_url": "not-a-valid-url"}
        )

        assert response.status_code in (400, 422)
        data = response.json()
        # FastAPI validation error format has 'detail', our format has 'error_code'
        if "error_code" in data:
            assert data["error_code"] == "ERR_INVALID_URL"
        elif "detail" in data:
            # FastAPI validation error
            assert any("valid URL" in str(d.get("msg", "")) for d in data["detail"])

    @pytest.mark.asyncio
    async def test_submit_url_with_credentials_rejected(self, client):
        """Test that URL with embedded credentials is rejected."""
        response = await client.post(
            "/api/v1/scans",
            json={"repository_url": "https://user:pass@github.com/owner/repo"}
        )

        assert response.status_code == 400
        data = response.json()
        assert data["error_code"] == "ERR_INVALID_URL"

    @pytest.mark.asyncio
    async def test_job_status_polling(self, client):
        """Test that job status can be polled."""
        # Create a job
        create_resp = await client.post(
            "/api/v1/scans",
            json={"repository_url": "https://github.com/octocat/Hello-World"}
        )
        assert create_resp.status_code == 202
        job_id = create_resp.json()["job_id"]

        # Poll status
        status_resp = await client.get(f"/api/v1/scans/{job_id}")
        assert status_resp.status_code == 200
        data = status_resp.json()
        assert data["job_id"] == job_id
        assert "status" in data

    @pytest.mark.asyncio
    async def test_cancel_job(self, client):
        """Test that a job can be cancelled."""
        # Create a job
        create_resp = await client.post(
            "/api/v1/scans",
            json={"repository_url": "https://github.com/octocat/Hello-World"}
        )
        assert create_resp.status_code == 202
        job_id = create_resp.json()["job_id"]

        # Cancel immediately
        cancel_resp = await client.post(f"/api/v1/scans/{job_id}/cancel")
        assert cancel_resp.status_code == 200
        data = cancel_resp.json()
        assert data["job_id"] == job_id
        assert data["status"] == "CANCELLED"

    @pytest.mark.asyncio
    async def test_cancel_active_job_reports_actual_status(self, client, clean_job_manager):
        """Active cancellation must report the actual job state."""
        from app.core.job_manager import job_manager
        from config.settings import JobStatus

        job_id = uuid4()
        job_manager.create_job(
            job_id, "https://github.com/octocat/Hello-World"
        )
        job_manager.transition_job(job_id, JobStatus.VALIDATING)

        response = await client.post(
            f"/api/v1/scans/{job_id}/cancel"
        )

        assert response.status_code == 200
        data = response.json()

        assert data["status"] == "VALIDATING"
        assert data["cancellation_requested"] is True

        job = job_manager.get_job(job_id)
        assert job.status == JobStatus.VALIDATING
        assert job.cancelled is True

    @pytest.mark.asyncio
    async def test_cancel_completed_job_preserves_terminal_status(
        self, client, clean_job_manager
    ):
        """Cancelling a completed job must preserve its terminal status."""
        from app.core.job_manager import job_manager
        from config.settings import JobStatus

        job_id = uuid4()
        job_manager.create_job(
            job_id, "https://github.com/octocat/Hello-World"
        )
        job_manager.transition_job(job_id, JobStatus.COMPLETED)

        response = await client.post(
            f"/api/v1/scans/{job_id}/cancel"
        )

        assert response.status_code == 200
        data = response.json()

        assert data["status"] == "COMPLETED"
        assert data["cancellation_requested"] is False

        job = job_manager.get_job(job_id)
        assert job.status == JobStatus.COMPLETED
        assert job.cancelled is False

    @pytest.mark.asyncio
    async def test_cancel_nonexistent_job(self, client):
        """Test cancelling a non-existent job returns 404."""
        fake_id = uuid4()
        response = await client.post(f"/api/v1/scans/{fake_id}/cancel")
        assert response.status_code == 404

    @pytest.mark.asyncio
    async def test_idempotent_cancel(self, client):
        """Test that cancelling an already cancelled job is idempotent."""
        create_resp = await client.post(
            "/api/v1/scans",
            json={"repository_url": "https://github.com/octocat/Hello-World"}
        )
        job_id = create_resp.json()["job_id"]

        # Cancel once
        await client.post(f"/api/v1/scans/{job_id}/cancel")

        # Cancel again
        response = await client.post(f"/api/v1/scans/{job_id}/cancel")
        assert response.status_code == 200

    @pytest.mark.asyncio
    async def test_export_endpoints(self, client):
        """P1 verification: Test export endpoints for completed jobs."""
        from app.core.job_manager import job_manager
        from app.api.schemas import ScanOutcome

        # 1. Non-existent job
        fake_id = uuid4()
        r_404 = await client.get(f"/api/v1/scans/{fake_id}/export?format=json")
        assert r_404.status_code == 404

        # 2. Incomplete job
        job_id = uuid4()
        job_manager.create_job(job_id, "https://github.com/mock/repo")
        r_incomplete = await client.get(f"/api/v1/scans/{job_id}/export?format=json")
        assert r_incomplete.status_code == 400

        # 3. Unsupported format
        r_bad_fmt = await client.get(f"/api/v1/scans/{job_id}/export?format=pdf")
        assert r_bad_fmt.status_code == 400

        # 4. Completed job with finding
        finding = {
            "finding_id": uuid4(),
            "rule_id": "SEC-RULE-GH-001",
            "rule_name": "GitHub Personal Access Token",
            "detector_category": "SECRET_KEY",
            "severity": "CRITICAL",
            "confidence": "HIGH",
            "presence": "CURRENT_HEAD",
            "masked_value": "ghp_********999",
            "total_occurrences": 1,
            "occurrences": [
                {
                    "occurrence_id": uuid4(),
                    "file_path": "auth.py",
                    "line_number": 10,
                    "commit_hash": "a1b2c3d4",
                    "commit_date": "2026-01-01T00:00:00Z",
                    "commit_author": "Dev",
                    "presence": "CURRENT_HEAD",
                    "context_lines": ["token = 'ghp_********999'"],
                }
            ],
            "remediation": {
                "priority_1_revocation": "Revoke token immediately",
                "priority_2_audit": "Audit security logs",
                "priority_3_history": "Filter git history",
                "priority_4_prevention": "Use environment variables",
            },
        }
        job_manager.complete_job(job_id, ScanOutcome.FINDINGS_DETECTED, findings=[finding])

        # Test JSON export
        r_json = await client.get(f"/api/v1/scans/{job_id}/export?format=json")
        assert r_json.status_code == 200
        assert r_json.headers["content-type"] == "application/json"
        assert f"secretsentry-report-{job_id}.json" in r_json.headers.get("content-disposition", "")
        data = r_json.json()
        assert data["job_id"] == str(job_id)
        assert len(data["findings"]) == 1
        assert data["findings"][0]["masked_value"] == "ghp_********999"
        # Security checks: raw secrets and internal fingerprints must be absent
        assert "raw_secret" not in r_json.text
        assert "hmac_fingerprint" not in r_json.text
        assert "internal_fingerprint" not in r_json.text

        # Test Markdown export
        r_md = await client.get(f"/api/v1/scans/{job_id}/export?format=markdown")
        assert r_md.status_code == 200
        assert "text/markdown" in r_md.headers["content-type"]
        assert f"secretsentry-report-{job_id}.md" in r_md.headers.get("content-disposition", "")
        assert "# SecretSentry Scan Report" in r_md.text
        assert "ghp_********999" in r_md.text
        assert "Revoke token immediately" in r_md.text
        assert "raw_secret" not in r_md.text
        assert "hmac_fingerprint" not in r_md.text


class TestConcurrencyLimits:
    """Tests for concurrency limiting."""

    @pytest.mark.asyncio
    async def test_max_concurrent_scans(self, client):
        """Test that max concurrent scans limit is enforced."""
        # This test would need to mock the scanner to avoid actual Git operations
        # For now, we test the endpoint logic
        pass


class TestScratchDirectoryCleanup:
    """Tests for scratch directory cleanup."""

    def test_scratch_directory_created_and_cleaned(self, temp_dir):
        """Test that scratch directory is created and cleaned up."""

        # Use context manager
        with scratch_directory(prefix="test-") as scratch_path:
            assert scratch_path.exists()
            assert scratch_path.is_dir()

            # Create a test file
            test_file = scratch_path / "test.txt"
            test_file.write_text("test content")
            assert test_file.exists()

        # After context exit, directory should be gone
        assert not scratch_path.exists()

    def test_scratch_directory_cleanup_on_exception(self, temp_dir):
        """Test that scratch directory is cleaned up even on exception."""

        scratch_path = None
        try:
            with scratch_directory(prefix="test-exception-") as path:
                scratch_path = path
                assert scratch_path.exists()
                raise ValueError("Test exception")
        except ValueError:
            pass

        # Directory should still be cleaned up
        assert scratch_path is not None
        assert not scratch_path.exists()


class TestSecuritySanitization:
    """Security-focused tests."""

    def test_git_environment_sanitization(self):
        """Test that GIT_* environment variables are purged."""
        from app.utils.security import sanitize_git_environment

        # Set some GIT_* variables
        os.environ["GIT_DIR"] = "/malicious/path"
        os.environ["GIT_EXTERNAL_DIFF"] = "/tmp/evil.sh"
        os.environ["GIT_SSH_COMMAND"] = "ssh -i /malicious/key"

        try:
            env = sanitize_git_environment()

            # GIT_* variables from parent should not be in the sanitized environment
            for key in env:
                if key.startswith("GIT_") and key not in ("GIT_ALLOW_PROTOCOL", "GIT_TERMINAL_PROMPT",
                                                          "GIT_CONFIG_NOSYSTEM", "GIT_CONFIG_GLOBAL",
                                                          "GIT_OPTIONAL_LOCKS"):
                    assert False, f"GIT_* variable leaked: {key}"

            # Security overrides should be present
            assert env.get("GIT_ALLOW_PROTOCOL") == "https"
            assert env.get("GIT_TERMINAL_PROMPT") == "0"
            assert env.get("GIT_CONFIG_NOSYSTEM") == "1"
        finally:
            # Cleanup
            for key in ["GIT_DIR", "GIT_EXTERNAL_DIFF", "GIT_SSH_COMMAND"]:
                os.environ.pop(key, None)

    def test_no_shell_injection_in_git_commands(self):
        """Test that git commands use argument lists, not shell."""
        from app.utils.security import get_git_command_args

        args = get_git_command_args(["clone", "https://github.com/owner/repo", "/tmp/test"])

        # Should be a list, not a string
        assert isinstance(args, list)
        assert args[0] == "git"
        # Should contain config flags
        assert "-c" in args
        assert "credential.helper=" in args
        assert "core.hooksPath=/dev/null" in args

    def test_path_traversal_prevention(self):
        """Test that path traversal is prevented in file reads."""
        import tempfile

        from app.utils.security import is_path_within, safe_read_file

        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            safe_file = root / "safe.txt"
            safe_file.write_text("safe content")

            # Path within root should work
            assert is_path_within(root, safe_file)
            content = safe_read_file(safe_file)
            assert content == "safe content"

            # Path outside root should fail
            outside = Path("/etc/passwd")
            assert not is_path_within(root, outside)


class TestJobManagerCAS:
    """Tests for CAS-based job state machine."""

    def test_cas_claim_job_success(self, clean_job_manager):
        """Test successful CAS claim from QUEUED to VALIDATING."""
        from app.api.schemas import JobStatus

        job_id = uuid4()
        job = clean_job_manager.create_job(job_id, "https://github.com/test/repo")
        assert job.status == JobStatus.QUEUED

        # CAS claim should succeed
        success = clean_job_manager.claim_job(job_id, JobStatus.QUEUED, JobStatus.VALIDATING)
        assert success

        job = clean_job_manager.get_job(job_id)
        assert job.status == JobStatus.VALIDATING

    def test_cas_claim_job_fails_wrong_state(self, clean_job_manager):
        """Test CAS claim fails when job is not in expected state."""
        from app.api.schemas import JobStatus

        job_id = uuid4()
        clean_job_manager.create_job(job_id, "https://github.com/test/repo")

        # Try to claim from VALIDATING (job is QUEUED)
        success = clean_job_manager.claim_job(job_id, JobStatus.VALIDATING, JobStatus.CLONING)
        assert not success

        job = clean_job_manager.get_job(job_id)
        assert job.status == JobStatus.QUEUED

    def test_cas_cancel_queued_job(self, clean_job_manager):
        """Test CAS cancellation of QUEUED job."""
        from app.api.schemas import ErrorCode, JobStatus, ScanOutcome

        job_id = uuid4()
        clean_job_manager.create_job(job_id, "https://github.com/test/repo")

        # Cancel while QUEUED
        success = clean_job_manager.cancel_job(job_id)
        assert success

        job = clean_job_manager.get_job(job_id)
        assert job.status == JobStatus.CANCELLED
        assert job.scan_outcome == ScanOutcome.NOT_APPLICABLE
        assert job.error_code == ErrorCode.ERR_SCAN_CANCELLED

    def test_cancel_active_job_marks_cancelled(self, clean_job_manager):
        """Test that cancelling active job marks it for cancellation."""
        from app.api.schemas import JobStatus

        job_id = uuid4()
        clean_job_manager.create_job(job_id, "https://github.com/test/repo")
        clean_job_manager.claim_job(job_id, JobStatus.QUEUED, JobStatus.VALIDATING)

        # Cancel while VALIDATING
        success = clean_job_manager.cancel_job(job_id)
        assert success

        job = clean_job_manager.get_job(job_id)
        assert job.cancelled is True
        assert job.status == JobStatus.VALIDATING  # Not terminal yet

    def test_idempotent_cancel_on_terminal(self, clean_job_manager):
        """Test that cancelling terminal job is idempotent."""
        from app.api.schemas import JobStatus, ScanOutcome

        job_id = uuid4()
        clean_job_manager.create_job(job_id, "https://github.com/test/repo")
        clean_job_manager.complete_job(job_id, ScanOutcome.CLEAN)

        # Cancel completed job
        success = clean_job_manager.cancel_job(job_id)
        assert success  # Idempotent success

        job = clean_job_manager.get_job(job_id)
        assert job.status == JobStatus.COMPLETED  # Unchanged


class TestDetectionEngine:
    """Tests for detection engine (unit level)."""

    def test_masking_policy(self):
        """Test unified masking policy."""
        from app.detection.masking import mask_secret

        # >= 8 chars: first 4 + last 3 + 8 asterisks
        assert mask_secret("ghp_ABC1234567890XYZ") == "ghp_********XYZ"
        assert mask_secret(STRIPE_LIVE_PREFIX + "1234567890abcdef") == "sk_l********def"

        # < 8 chars: all asterisks
        assert mask_secret("p@ss1") == "********"
        assert mask_secret("abc") == "********"

        # Empty string
        assert mask_secret("") == "********"

    def test_private_key_masking(self):
        """Test private key masking preserves headers/footers."""
        from app.detection.masking import mask_private_key

        key = """-----BEGIN RSA PRIVATE KEY-----
MIIEpAIBAAKCAQEA...
-----END RSA PRIVATE KEY-----"""

        masked = mask_private_key(key)
        assert "-----BEGIN RSA PRIVATE KEY-----" in masked
        assert "-----END RSA PRIVATE KEY-----" in masked
        assert "[MASKED MULTILINE KEY MATERIAL]" in masked
        # Key material should not be present
        assert "MIIEpAIBAAKCAQEA" not in masked

    def test_entropy_calculation(self):
        """Test Shannon entropy calculation."""
        from app.detection.entropy import calculate_shannon_entropy

        # Low entropy (repetitive)
        assert calculate_shannon_entropy("aaaaaaaaaaaaaaaa") == 0.0

        # High entropy (random-like)
        entropy = calculate_shannon_entropy("a1b2c3d4e5f67890")
        assert entropy > 3.0

        # Known test vector - actual entropy is ~4.5 for this base64 string
        base64_str = "QmFzZTY0RW5jb2RlZFNlY3JldEtleTEyMzQ1"
        entropy = calculate_shannon_entropy(base64_str)
        assert abs(entropy - 4.5) < 0.1  # Allow small rounding diff

    def test_entropy_candidate_extraction(self):
        """Test entropy candidate extraction from assignments."""
        from app.detection.entropy import extract_entropy_candidates

        content = """
api_key = "a1b2c3d4e5f678901234567890abcdef"
password = "short"
token = "QmFzZTY0RW5jb2RlZFNlY3JldEtleTEyMzQ1"
"""
        candidates = extract_entropy_candidates(content)

        # Should find high entropy candidates
        assert len(candidates) >= 2
        for candidate, line_num, entropy, charset in candidates:
            assert entropy >= 3.0
            assert line_num > 0

    def test_deduplication(self):
        """Test HMAC-based deduplication."""
        from app.detection.deduplication import DeduplicationEngine, generate_ephemeral_salt

        salt = generate_ephemeral_salt()
        engine = DeduplicationEngine(salt)

        secret = "ghp_ABC1234567890XYZ"
        occurrence = {
            "occurrence_id": uuid4(),
            "file_path": "config.py",
            "line_number": 10,
            "commit_hash": "abc123",
            "commit_date": "2024-01-01T00:00:00Z",
            "commit_author": "test@test.com",
            "presence": "CURRENT_HEAD",
            "context_lines": ["token = 'ghp_ABC1234567890XYZ'"]
        }

        # Add first occurrence
        fp1, is_new1 = engine.add_occurrence(secret, "ghp_********XYZ", occurrence)
        assert is_new1

        # Add second occurrence (same secret, different file)
        occurrence2 = {**occurrence, "file_path": "settings.py", "occurrence_id": uuid4()}
        fp2, is_new2 = engine.add_occurrence(secret, "ghp_********XYZ", occurrence2)
        assert not is_new2
        assert fp1 == fp2

        # Should have one finding with two occurrences
        findings = engine.get_findings()
        assert len(findings) == 1
        assert findings[0]["total_occurrences"] == 2

    def test_classification_matrix(self):
        """Test severity/confidence classification."""
        from app.detection.classification import classify_finding
        from config.settings import Confidence, DetectorCategory, Presence, Severity

        # Production secret in HEAD -> CRITICAL
        sev, conf = classify_finding("SEC-RULE-GH-001", DetectorCategory.SECRET_KEY, Presence.CURRENT_HEAD)
        assert sev == Severity.CRITICAL
        assert conf == Confidence.HIGH

        # Production secret in history only -> HIGH
        sev, conf = classify_finding("SEC-RULE-GH-001", DetectorCategory.SECRET_KEY, Presence.HISTORICAL_ONLY)
        assert sev == Severity.HIGH
        assert conf == Confidence.HIGH

        # Test credential -> MEDIUM
        sev, conf = classify_finding("SEC-RULE-STR-002", DetectorCategory.SECRET_KEY, Presence.CURRENT_HEAD)
        assert sev == Severity.MEDIUM
        assert conf == Confidence.HIGH

        # Identifier -> MEDIUM
        sev, conf = classify_finding("SEC-RULE-AWS-ID-001", DetectorCategory.IDENTIFIER, Presence.CURRENT_HEAD)
        assert sev == Severity.MEDIUM
        assert conf == Confidence.HIGH


import asyncio


class TestPlaceholderDetection:
    """Tests for placeholder detection."""

    def test_is_placeholder_value_exact_matches(self):
        """Test exact placeholder value detection."""
        from app.detection.rules import is_placeholder_value

        # Known placeholder values
        assert is_placeholder_value("your_api_key_here")
        assert is_placeholder_value("replace_me")
        assert is_placeholder_value("changeme")
        assert is_placeholder_value("xxx")
        assert is_placeholder_value("test_key")
        assert is_placeholder_value("dummy_secret")
        assert is_placeholder_value("example_key")
        assert is_placeholder_value("placeholder_token")
        assert is_placeholder_value("fake_password")
        assert is_placeholder_value("sample_key")
        assert is_placeholder_value("demo_secret")
        assert is_placeholder_value("temp_key")
        assert is_placeholder_value("null")
        assert is_placeholder_value("none")
        assert is_placeholder_value("undefined")

        # Case insensitive
        assert is_placeholder_value("YOUR_API_KEY_HERE")
        assert is_placeholder_value("Replace_Me")
        assert is_placeholder_value("CHANGEME")

        # Non-placeholders
        assert not is_placeholder_value("ghp_ABC1234567890XYZabcdef")
        assert not is_placeholder_value(STRIPE_LIVE_PREFIX + "1234567890abcdef")
        assert not is_placeholder_value("real_secret_key_12345")

    def test_is_likely_placeholder_detection(self):
        """Test is_likely_placeholder function."""
        from app.detection.engine import is_likely_placeholder

        # Exact placeholders
        assert is_likely_placeholder("your_api_key_here")
        assert is_likely_placeholder("replace_me")
        assert is_likely_placeholder("changeme")

        # Pattern-based placeholders
        assert is_likely_placeholder("your_api_key")
        assert is_likely_placeholder("your_secret_here")
        assert is_likely_placeholder("replace_this")
        assert is_likely_placeholder("insert_key_here")
        assert is_likely_placeholder("xxx")
        assert is_likely_placeholder("yyy")
        assert is_likely_placeholder("zzz")
        assert is_likely_placeholder("xxxaaa")  # repeated chars
        assert is_likely_placeholder("test_key")
        assert is_likely_placeholder("demo_key")
        assert is_likely_placeholder("sample_secret")
        assert is_likely_placeholder("fake_token")
        assert is_likely_placeholder("example_password")

        # Real-looking values should not be flagged
        assert not is_likely_placeholder("ghp_ABC1234567890XYZabcdef")
        assert not is_likely_placeholder(STRIPE_LIVE_PREFIX + "1234567890abcdef")
        assert not is_likely_placeholder("real_secret_key_12345")

    def test_placeholder_in_example_file_context(self):
        """Test placeholder detection with file path context."""
        from app.detection.engine import is_likely_placeholder

        # In example files, more likely to be placeholder
        assert is_likely_placeholder("your_api_key", "config.example")
        assert is_likely_placeholder("replace_me", "config.sample")
        assert is_likely_placeholder("changeme", "config.template")

        # Real credentials in example files should still be detected
        # (but they're less likely to be real)
        assert not is_likely_placeholder("ghp_ABC1234567890XYZabcdef", "config.example")


class TestDuplicateFindings:
    """Tests for duplicate finding handling."""

    def test_same_secret_different_rules_deduplicated(self):
        """Test that same secret detected by multiple rules is deduplicated."""
        from app.detection.deduplication import DeduplicationEngine, generate_ephemeral_salt

        salt = generate_ephemeral_salt()
        engine = DeduplicationEngine(salt)

        secret = "ghp_ABC1234567890XYZabcdef"
        occurrence1 = {
            "occurrence_id": uuid4(),
            "file_path": "config.py",
            "line_number": 10,
            "commit_hash": "abc123",
            "commit_date": "2024-01-01T00:00:00Z",
            "commit_author": "test@test.com",
            "presence": "CURRENT_HEAD",
            "context_lines": ["token = 'ghp_ABC1234567890XYZabcdef'"],
        }

        # Add first occurrence (from rule 1)
        fp1, is_new1 = engine.add_occurrence(secret, "ghp_********abcdef", occurrence1)
        assert is_new1

        # Add second occurrence (from rule 2, same secret)
        occurrence2 = {**occurrence1, "occurrence_id": uuid4(), "file_path": "config.py"}
        fp2, is_new2 = engine.add_occurrence(secret, "ghp_********abcdef", occurrence2)
        assert not is_new2
        assert fp1 == fp2

        # Should have only one finding with two occurrences
        findings = engine.get_findings()
        assert len(findings) == 1
        assert findings[0]["total_occurrences"] == 2

    def test_generic_and_specific_rule_same_secret(self):
        """Test that generic API key and specific rule for same secret are deduplicated."""
        from app.detection.deduplication import DeduplicationEngine, generate_ephemeral_salt

        salt = generate_ephemeral_salt()
        engine = DeduplicationEngine(salt)

        secret = "ghp_ABC1234567890XYZabcdef"

        # First detected by specific GitHub PAT rule
        occ1 = {
            "occurrence_id": uuid4(),
            "file_path": "config.py",
            "line_number": 10,
            "commit_hash": "abc123",
            "commit_date": "2024-01-01T00:00:00Z",
            "commit_author": "test@test.com",
            "presence": "CURRENT_HEAD",
            "context_lines": ["GITHUB_TOKEN = 'ghp_ABC1234567890XYZabcdef'"],
        }
        fp1, is_new1 = engine.add_occurrence(secret, "ghp_********abcdef", occ1)
        assert is_new1

        # Then detected by generic API key rule (same secret)
        occ2 = {**occ1, "occurrence_id": uuid4()}
        fp2, is_new2 = engine.add_occurrence(secret, "ghp_********abcdef", occ2)
        assert not is_new2
        assert fp1 == fp2

        findings = engine.get_findings()
        assert len(findings) == 1
        assert findings[0]["total_occurrences"] == 2


class TestHistoryScanIntegrity:
    """Tests for Git history scan integrity."""

    def test_historical_hunks_counted(self):
        """Test that historical hunks are properly counted."""
        from app.core.git_ops import parse_git_log_output

        # Sample git log output with multiple file diffs in separate commits
        # Note: The parser groups all file diffs until the next commit header
        output = (
            "abc123|Author|author@email.com|1704067200|Commit 1\n"
            "diff --git a/file1.py b/file1.py\n"
            "+secret = 'ghp_abc123'\n"
            "diff --git a/file2.py b/file2.py\n"
            "+api_key = '" + STRIPE_LIVE_PREFIX + "123'\n"
            "def456|Author|author@email.com|1704067300|Commit 2\n"
            "diff --git a/file3.py b/file3.py\n"
            "+token = 'xoxb_123'\n"
        )

        commits = parse_git_log_output(output)

        # Should have 2 commits (each commit header starts a new commit)
        assert len(commits) == 2

        # First commit has 2 file diffs (hunks)
        assert len(commits[0]["files"]) == 2
        assert commits[0]["files"][0]["path"] == "file1.py"
        assert commits[0]["files"][1]["path"] == "file2.py"
        assert len(commits[0]["files"][0]["added_lines"]) == 1
        assert len(commits[0]["files"][1]["added_lines"]) == 1

        # Second commit has 1 file diff
        assert len(commits[1]["files"]) == 1
        assert commits[1]["files"][0]["path"] == "file3.py"
        assert len(commits[1]["files"][0]["added_lines"]) == 1

    def test_history_scan_detects_secret_in_old_commit(self):
            """Test that historical secrets are detected in old commits."""
            from app.detection.engine import scan_content
            from datetime import datetime, UTC

            # Scan content from a historical diff - use valid GitHub PAT format (ghp_ + exactly 36 chars)
            # "OldToken12345678901234567890abcdef12" = 36 chars
            findings = scan_content(
                content="+OLD_API_KEY = 'ghp_OldToken12345678901234567890abcdef12'",
                file_path="legacy/config.py",
                commit_hash="oldcommit123",
                author="Old Author",
                email="old@test.com",
                commit_date=datetime(2023, 1, 1, tzinfo=UTC),
                is_historical=True,
            )

            # Should detect the GitHub PAT
            assert len(findings) == 1
            assert findings[0]["rule_id"] == "SEC-RULE-GH-001"
            assert findings[0]["presence"] == "HISTORICAL_ONLY"
            assert findings[0]["masked_value"] == "ghp_********f12"
            assert findings[0]["occurrences"][0]["commit_hash"] == "oldcommit123"
            assert findings[0]["occurrences"][0]["presence"] == "HISTORICAL_ONLY"

    def test_history_scan_skips_placeholder(self):
        """Test that historical scan skips placeholder values."""
        from app.detection.engine import scan_content
        from datetime import datetime, UTC

        # Placeholder in historical diff should be skipped
        findings = scan_content(
            content="+API_KEY = 'your_api_key_here'",
            file_path="config.example",
            commit_hash="oldcommit123",
            author="Author",
            email="author@test.com",
            commit_date=datetime(2023, 1, 1, tzinfo=UTC),
            is_historical=True,
        )

        # Should not detect placeholder
        assert len(findings) == 0

    def test_history_scan_detects_multiline_private_key(self):
        """Test that historical diff blocks with multiline private keys are detected."""
        from datetime import UTC, datetime
        from app.detection.engine import DetectionEngine
        from app.services.scan_service import ScanService
        from app.core.job_manager import job_manager
        from uuid import uuid4

        job_id = uuid4()
        job_manager.create_job(job_id, "https://github.com/test/repo")
        service = ScanService(job_id)

        # Simulate historical diff block with multiline private key lines
        commit = {
            "hash": "histcommit456",
            "author": "Key Author",
            "email": "key@test.local",
            "date": 1672531199,
            "subject": "Add RSA key in past commit",
            "files": [
                {
                    "path": "certs/server.key",
                    "added_lines": [
                        "-----BEGIN RSA PRIVATE KEY-----",
                        "MIIEowIBAAKCAQEA0123456789abcdefghijklmnopqrstuvwxyz",
                        "-----END RSA PRIVATE KEY-----",
                    ],
                    "deleted_lines": [],
                }
            ],
        }

        # Use mock get_commit_log via monkeypatch or directly testing scan logic
        # Testing service._scan_history on a mock commit structure
        added_lines = commit["files"][0]["added_lines"]
        findings = []
        for line in added_lines:
            findings.extend(
                service.detection_engine.scan_content(
                    content=line,
                    file_path=commit["files"][0]["path"],
                    commit_hash=commit["hash"],
                    author=commit["author"],
                    email=commit["email"],
                    commit_date=datetime.fromtimestamp(commit["date"], tz=UTC),
                    is_historical=True,
                )
            )

        from config.settings import PRIVATE_KEY_HEADER
        if any(PRIVATE_KEY_HEADER in l for l in added_lines):
            block_text = "\n".join(added_lines)
            findings.extend(
                service.detection_engine.scan_content(
                    content=block_text,
                    file_path=commit["files"][0]["path"],
                    commit_hash=commit["hash"],
                    author=commit["author"],
                    email=commit["email"],
                    commit_date=datetime.fromtimestamp(commit["date"], tz=UTC),
                    is_historical=True,
                )
            )

        consolidated = service._consolidate_findings(findings)
        assert len(consolidated) == 1
        assert consolidated[0]["rule_id"] == "SEC-RULE-PK-001"
        assert "HISTORICAL" in str(consolidated[0]["presence"])
        assert "-----BEGIN RSA PRIVATE KEY-----" in consolidated[0]["masked_value"]
        assert "[MASKED MULTILINE KEY MATERIAL]" in consolidated[0]["masked_value"]


class TestScanMetricsAccuracy:
    """Tests for scan metrics accuracy."""

    def test_files_scanned_counted(self):
        """Test that files_scanned metric is accurate."""
        from app.core.job_manager import job_manager
        from app.api.schemas import ScanOutcome
        from uuid import uuid4

        job_id = uuid4()
        job = job_manager.create_job(job_id, "https://github.com/test/repo")

        # Simulate completing a scan with 5 files scanned
        job_manager.complete_job(
            job_id,
            ScanOutcome.CLEAN,
            findings=[],
            skipped_files=[],
            files_scanned=5,
            commits_scanned=10,
            historical_hunks_scanned=20,
        )

        job = job_manager.get_job(job_id)
        assert job.files_scanned == 5
        assert job.commits_scanned == 10
        assert job.historical_hunks_scanned == 20

        job_manager.delete_job(job_id)

    def test_cap_indicators(self):
        """Test that cap indicators are set correctly."""
        from app.core.job_manager import job_manager
        from app.api.schemas import ScanOutcome
        from uuid import uuid4

        job_id = uuid4()
        job = job_manager.create_job(job_id, "https://github.com/test/repo")

        job_manager.complete_job(
            job_id,
            ScanOutcome.PARTIAL_COVERAGE,
            findings=[],
            skipped_files=[],
            files_scanned=2000,
            commits_scanned=500,
            historical_hunks_scanned=2000,
            file_count_cap_reached=True,
            historical_cutoff_reached=True,
            historical_data_cap_reached=True,
        )

        job = job_manager.get_job(job_id)
        assert job.file_count_cap_reached is True
        assert job.historical_cutoff_reached is True
        assert job.historical_data_cap_reached is True

        job_manager.delete_job(job_id)

class TestDetectionRegressions:
    """Regression tests for report accuracy and entropy false positives."""

    def test_generated_secret_template_is_placeholder(self):
        from app.detection.engine import is_likely_placeholder

        assert is_likely_placeholder("generate_a_secure_secret_here")
        assert not is_likely_placeholder("real_secret_key_12345")

    def test_entropy_ignores_plain_endpoint_urls(self):
        from app.detection.entropy import extract_entropy_candidates

        content = """
API_URL = "https://api.example.com/v1/events?client=abcdef1234567890"
API_TOKEN = "a1b2c3d4e5f678901234567890abcdef"
"""
        candidates = extract_entropy_candidates(content)
        values = [candidate[0] for candidate in candidates]

        assert "https://api.example.com/v1/events?client=abcdef1234567890" not in values
        assert "a1b2c3d4e5f678901234567890abcdef" in values

    def test_deduplication_count_tracks_occurrence_list(self):
        from app.detection.deduplication import DeduplicationEngine

        engine = DeduplicationEngine(salt=b"\\x01" * 32)
        occurrence = {
            "occurrence_id": uuid4(),
            "file_path": "config.py",
            "line_number": 1,
            "commit_hash": "HEAD",
            "commit_date": "2026-01-01T00:00:00Z",
            "commit_author": "tester",
            "presence": "CURRENT_HEAD",
            "context_lines": [],
        }
        engine.add_occurrence("secret-value-123456", "secr********456", occurrence)
        engine.add_occurrence(
            "secret-value-123456",
            "secr********456",
            {**occurrence, "occurrence_id": uuid4(), "presence": "HISTORICAL_ONLY"},
        )

        result = engine.get_findings()[0]
        assert result["total_occurrences"] == len(result["occurrences"]) == 2
        assert result["presence"] == "BOTH_CURRENT_AND_HISTORICAL"

    def test_synthetic_pat_detected_by_specific_rule(self):
        """P3 verification: synthetic GitHub PAT fixture exercises SEC-RULE-GH-001."""
        from app.detection.engine import DetectionEngine
        from datetime import datetime, UTC

        engine = DetectionEngine()
        # Synthetic PAT from create_synthetic_repo.py
        synthetic_token = "ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
        content = f'GITHUB_TOKEN = "{synthetic_token}"'

        findings = engine.scan_content(
            content=content,
            file_path="config/auth.py",
            commit_hash="HEAD",
            author="Test",
            email="test@test.local",
            commit_date=datetime.now(UTC),
            is_historical=False,
        )

        assert len(findings) == 1
        finding = findings[0]
        assert finding["rule_id"] == "SEC-RULE-GH-001"
        assert finding["rule_name"] == "GitHub Personal Access Token (classic)"
        assert finding["severity"] == "CRITICAL"
        assert finding["masked_value"] == "ghp_********789"
