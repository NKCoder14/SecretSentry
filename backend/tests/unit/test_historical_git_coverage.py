from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

from app.core.git_ops import get_commit_log


def _git(args: list[str], cwd: Path) -> str:
    result = subprocess.run(
        ["git", *args],
        cwd=cwd,
        check=True,
        capture_output=True,
        text=True,
    )
    return result.stdout.strip()


def _init_repo(path: Path) -> None:
    path.mkdir(parents=True, exist_ok=True)
    _git(["init", "-q", "-b", "main"], path)
    _git(["config", "user.name", "SecretSentry | Test Author"], path)
    _git(["config", "user.email", "test@example.invalid"], path)


def _commit_all(path: Path, message: str) -> str:
    _git(["add", "-A"], path)
    _git(["commit", "-q", "-m", message], path)
    return _git(["rev-parse", "HEAD"], path)


def test_history_includes_non_head_branch_and_preserves_path_and_line_numbers(
    tmp_path: Path,
) -> None:
    repo = tmp_path / "repo"
    _init_repo(repo)

    (repo / "README.md").write_text("base\n", encoding="utf-8")
    _commit_all(repo, "initial commit")

    _git(["checkout", "-q", "-b", "feature/secrets"], repo)
    spaced_dir = repo / "config with spaces-é"
    spaced_dir.mkdir()
    secret_file = spaced_dir / "credentials file.py"
    secret_file.write_text(
        "first = 1\nsecond = 2\nthird = 3\n"
        "GITHUB_TOKEN = 'ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789'\n",
        encoding="utf-8",
    )
    feature_sha = _commit_all(repo, "feature | adds test token")

    _git(["checkout", "-q", "main"], repo)

    commits = get_commit_log(repo, max_count=50)
    feature_commit = next((item for item in commits if item["hash"] == feature_sha), None)

    assert feature_commit is not None, "history scan omitted a non-HEAD branch commit"
    assert feature_commit["author"] == "SecretSentry | Test Author"
    assert feature_commit["subject"] == "feature | adds test token"

    file_diff = next(
        item for item in feature_commit["files"]
        if item["path"] == "config with spaces-é/credentials file.py"
    )
    assert file_diff["hunks"]
    assert file_diff["hunks"][0]["added_line_numbers"] == [1, 2, 3, 4]
    assert file_diff["hunks"][0]["added_lines"][3].startswith("GITHUB_TOKEN")


def test_history_parser_keeps_separate_hunks_and_absolute_line_numbers(
    tmp_path: Path,
) -> None:
    repo = tmp_path / "repo"
    _init_repo(repo)

    source = repo / "settings.py"
    source.write_text("\n".join(f"value_{i} = {i}" for i in range(1, 13)) + "\n", encoding="utf-8")
    _commit_all(repo, "initial file")

    lines = source.read_text(encoding="utf-8").splitlines()
    lines[2] = "API_TOKEN = 'first-change-value'"
    lines[9] = "ACCESS_TOKEN = 'second-change-value'"
    source.write_text("\n".join(lines) + "\n", encoding="utf-8")
    _commit_all(repo, "two separated edits")

    commits = get_commit_log(repo, max_count=50)
    changed_commit = next(item for item in commits if item["subject"] == "two separated edits")
    file_diff = next(item for item in changed_commit["files"] if item["path"] == "settings.py")

    assert len(file_diff["hunks"]) == 2
    assert [hunk["added_line_numbers"] for hunk in file_diff["hunks"]] == [[3], [10]]


def test_added_patch_line_starting_with_plus_plus_is_not_misread_as_path(
    tmp_path: Path,
) -> None:
    repo = tmp_path / "repo"
    _init_repo(repo)
    source = repo / "config.py"
    source.write_text("value = 1\n", encoding="utf-8")
    _commit_all(repo, "initial")

    source.write_text("value = 1\n+++ this is code, not a path\n", encoding="utf-8")
    _commit_all(repo, "add plus-prefixed content")

    commits = get_commit_log(repo, max_count=50)
    changed_commit = next(item for item in commits if item["subject"] == "add plus-prefixed content")
    file_diff = next(item for item in changed_commit["files"] if item["path"] == "config.py")
    assert file_diff["hunks"][0]["added_lines"] == ["+++ this is code, not a path"]


def test_git_clone_uses_all_branches_when_depth_is_bounded(monkeypatch, tmp_path: Path) -> None:
    from subprocess import CompletedProcess

    from app.core import git_ops

    captured: dict[str, list[str]] = {}

    def fake_run_git_command(args, **kwargs):
        captured["args"] = args
        return CompletedProcess(args=args, returncode=0, stdout="", stderr="")

    monkeypatch.setattr(git_ops, "run_git_command", fake_run_git_command)
    success, error = git_ops.clone_repository(
        "https://github.com/example/repository",
        tmp_path / "clone",
        depth=50,
    )

    assert success is True
    assert error is None
    assert "--no-single-branch" in captured["args"]
    assert "--single-branch" not in captured["args"]


def test_historical_detection_uses_absolute_file_line_number() -> None:
    from datetime import UTC, datetime

    from app.detection.engine import DetectionEngine

    engine = DetectionEngine()
    findings = engine.scan_content(
        content="GITHUB_TOKEN = 'ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789'",
        file_path="config.py",
        commit_hash="a" * 40,
        author="Test Author",
        email="test@example.invalid",
        commit_date=datetime(2026, 1, 1, tzinfo=UTC),
        is_historical=True,
        line_number=42,
    )

    assert findings
    assert findings[0]["occurrences"][0]["line_number"] == 42
    assert findings[0]["occurrences"][0]["context_lines"]


@pytest.mark.asyncio
async def test_history_service_forwards_hunk_line_numbers(monkeypatch, tmp_path: Path) -> None:
    from uuid import uuid4

    from app.services import scan_service
    from app.services.scan_service import ScanService

    captured_line_numbers: list[int | None] = []

    monkeypatch.setattr(
        scan_service,
        "get_commit_log",
        lambda *_args, **_kwargs: [{
            "hash": "b" * 40,
            "author": "Test Author",
            "email": "test@example.invalid",
            "date": 1_767_225_600,
            "files": [{
                "path": "config.py",
                "added_lines": ["GITHUB_TOKEN = 'dummy'"],
                "added_line_numbers": [24],
                "hunks": [{
                    "added_lines": ["GITHUB_TOKEN = 'dummy'"],
                    "added_line_numbers": [24],
                    "new_start_line": 24,
                }],
            }],
        }],
    )

    def fake_scan_content(*_args, **kwargs):
        captured_line_numbers.append(kwargs.get("line_number"))
        return []

    monkeypatch.setattr(scan_service, "scan_content", fake_scan_content)
    service = ScanService(uuid4())

    async def no_progress(*_args, **_kwargs):
        return None

    monkeypatch.setattr(service, "_update_progress", no_progress)
    await service._scan_history(tmp_path)

    assert captured_line_numbers == [24]
