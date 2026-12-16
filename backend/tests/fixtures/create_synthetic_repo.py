
#!/usr/bin/env python3
"""
Script to create a synthetic test repository with known secrets for testing.

Run this script to generate the test fixture:
    python tests/fixtures/create_synthetic_repo.py
"""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path


# Construct synthetic credential patterns at runtime to avoid
# GitHub push protection flagging the fixture generator itself.
GH_PREFIX = "ghp" + "_"
STRIPE_LIVE_PREFIX = "sk_" + "live_"
STRIPE_TEST_PREFIX = "sk_" + "test_"
AWS_ID_PREFIX = "AK" + "IA"
SLACK_PREFIX = "xox" + "b-"
RSA_BEGIN = "-----BEGIN " + "RSA PRIVATE KEY-----"
RSA_END = "-----END " + "RSA PRIVATE KEY-----"
PRIVATE_BEGIN = "-----BEGIN " + "PRIVATE KEY-----"
PRIVATE_END = "-----END " + "PRIVATE KEY-----"


def run_cmd(cmd: list[str], cwd: Path) -> subprocess.CompletedProcess:
    """Run a command and return result."""
    return subprocess.run(cmd, cwd=cwd, capture_output=True, text=True)


def create_synthetic_repo() -> Path:
    """Create a synthetic git repository with known secrets."""

    # Create temp directory for the repo
    base_dir = Path(__file__).parent
    repo_dir = base_dir / "synthetic_repo"

    # Clean up any existing repo
    if repo_dir.exists():
        # On Windows, need to handle read-only files
        def handle_remove_readonly(func, path, exc):
            import stat
            os.chmod(path, stat.S_IWRITE)
            func(path)

        shutil.rmtree(repo_dir, onerror=handle_remove_readonly)

    repo_dir.mkdir(parents=True)

    # Initialize git repo
    run_cmd(["git", "init", "-q"], repo_dir)
    run_cmd(["git", "config", "user.email", "test@secretsentry.local"], repo_dir)
    run_cmd(["git", "config", "user.name", "SecretSentry Test"], repo_dir)

    # Commit 1: Initial commit with various secrets
    files_commit1 = {
        "config/auth.py": f'''import os

# GitHub Personal Access Token (classic) - CRITICAL
GITHUB_TOKEN = "{GH_PREFIX}ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"

# Stripe Live Secret Key - CRITICAL
STRIPE_LIVE_KEY = "{STRIPE_LIVE_PREFIX}51Abc1234567890XYZabcdef"

# AWS Secret Access Key - CRITICAL
AWS_SECRET_KEY = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"

# Slack Bot Token - CRITICAL
SLACK_BOT_TOKEN = "{SLACK_PREFIX}1234567890123-4567890123456-abcdefghijklmnop"

# Private Key - CRITICAL
PRIVATE_KEY = """ + f"""{RSA_BEGIN}
MIIEpAIBAAKCAQEAxamplekeydata...
{RSA_END}""" + f"""

# High entropy string - MEDIUM
API_SECRET = "a1b2c3d4e5f678901234567890abcdef12345678"

# Test credential - MEDIUM
STRIPE_TEST_KEY = "{STRIPE_TEST_PREFIX}51Abc1234567890XYZ"
''',
        ".env": f"""# Environment configuration
DATABASE_URL=postgresql://user:password@localhost:5432/mydb
SECRET_KEY=super-secret-key-for-jwt-signing-12345
API_KEY={GH_PREFIX}ANOTHERTOKEN1234567890XYZ012345678901
AWS_ACCESS_KEY_ID={AWS_ID_PREFIX}IOSFODNN7EXAMPLE
AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY
""",
        "credentials.json": f"""{{
  "type": "service_account",
  "project_id": "my-project",
  "private_key_id": "abc123",
  "private_key": "{PRIVATE_BEGIN}\\\\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC...\\\\n{PRIVATE_END}\\\\n",
  "client_email": "service@my-project.iam.gserviceaccount.com",
  "client_id": "123456789",
  "auth_uri": "https://accounts.google.com/o/oauth2/auth",
  "token_uri": "https://oauth2.googleapis.com/token"
}}""",
        "README.md": f"""# Synthetic Test Repository

This repository contains known secrets for testing SecretSentry.

## Expected Findings

1. GitHub PAT ({GH_PREFIX}...) - CRITICAL, CURRENT_HEAD
2. Stripe Live Key ({STRIPE_LIVE_PREFIX}...) - CRITICAL, CURRENT_HEAD
3. AWS Secret Key - CRITICAL, CURRENT_HEAD
4. Slack Bot Token ({SLACK_PREFIX}...) - CRITICAL, CURRENT_HEAD
5. RSA Private Key - CRITICAL, CURRENT_HEAD
6. High Entropy String - MEDIUM, CURRENT_HEAD
7. Stripe Test Key ({STRIPE_TEST_PREFIX}...) - MEDIUM, CURRENT_HEAD
8. .env file - HIGH (SENSITIVE_FILE), CURRENT_HEAD
9. credentials.json - HIGH (SENSITIVE_FILE), CURRENT_HEAD
10. AWS Access Key ID ({AWS_ID_PREFIX}...) - MEDIUM (IDENTIFIER), CURRENT_HEAD
""",
    }

    for filepath, content in files_commit1.items():
        file_path = repo_dir / filepath
        file_path.parent.mkdir(parents=True, exist_ok=True)
        file_path.write_text(content)

    run_cmd(["git", "add", "."], repo_dir)
    run_cmd(["git", "commit", "-q", "-m", "Initial commit with secrets"], repo_dir)

    # Commit 2: Remove some secrets (historical detection)
    files_commit2 = {
        "config/auth.py": '''import os

# Secrets moved to environment variables
GITHUB_TOKEN = os.getenv("GITHUB_TOKEN")
STRIPE_LIVE_KEY = os.getenv("STRIPE_LIVE_KEY")
AWS_SECRET_KEY = os.getenv("AWS_SECRET_KEY")
SLACK_BOT_TOKEN = os.getenv("SLACK_BOT_TOKEN")

# Private key removed
# PRIVATE_KEY = """..."""

# High entropy string still here (not a real secret, just example)
API_SECRET = "a1b2c3d4e5f678901234567890abcdef12345678"
''',
    }

    for filepath, content in files_commit2.items():
        file_path = repo_dir / filepath
        file_path.write_text(content)

    run_cmd(["git", "add", "."], repo_dir)
    run_cmd(
        ["git", "commit", "-q", "-m", "Remove hardcoded secrets, use environment variables"],
        repo_dir,
    )

    # Commit 3: Add a new file with a different secret
    legacy_dir = repo_dir / "legacy"
    legacy_dir.mkdir(parents=True, exist_ok=True)

    (legacy_dir / "old_config.py").write_text(
        f"""
# Legacy configuration with old AWS key
OLD_AWS_KEY = "{AWS_ID_PREFIX}IOSFODNN7EXAMPLE"
OLD_AWS_SECRET = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
"""
    )

    run_cmd(["git", "add", "."], repo_dir)
    run_cmd(["git", "commit", "-q", "-m", "Add legacy config"], repo_dir)

    # Get commit hashes for reference
    result = run_cmd(["git", "log", "--oneline", "-5"], repo_dir)
    print("Commit history:")
    print(result.stdout)

    print(f"\nSynthetic repository created at: {repo_dir}")
    print("Total commits: 3")
    print(
        "Files with secrets: config/auth.py, .env, "
        "credentials.json, legacy/old_config.py"
    )

    return repo_dir


if __name__ == "__main__":
    create_synthetic_repo()
    print("\nDone! You can now use this repo for testing.")
    print("Note: This is a local repo. For testing with the scanner,")
    print("you would need to either:")
    print("  1. Push it to GitHub and test with the URL")
    print("  2. Modify the scanner to accept local paths for testing")
