"""Generate a deterministic 100-case SecretSentry benchmark corpus.

All credential-looking values are synthetic, invalid test fixtures. Never use
these values as credentials. The current-tree corpus contains 50 positive and
50 negative cases. A separate Git repository tests a deleted historical secret.
"""
from __future__ import annotations

import json
import os
import random
import shutil
import stat
import string
import subprocess
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent
CORPUS = ROOT / "corpus"
MANIFEST = ROOT / "manifest.json"
SEED = 20261201

ALNUM = string.ascii_letters + string.digits
UPPER_DIGITS = string.ascii_uppercase + string.digits


def token(rng: random.Random, length: int, alphabet: str = ALNUM) -> str:
    return "".join(rng.choice(alphabet) for _ in range(length))


def build_cases() -> dict[str, dict]:
    rng = random.Random(SEED)
    cases: dict[str, dict] = {}

    # Eight distinct synthetic examples for each of five token families.
    # These deliberately retain recognizable provider prefixes and lengths.
    families = [
        ("github_classic", "ghp_", 36, "GITHUB_TOKEN", "github", ALNUM,
         "Synthetic GitHub classic-token shape; invalid test value."),
        ("stripe_secret", "sk_live_", 32, "STRIPE_SECRET_KEY", "stripe", ALNUM,
         "Synthetic Stripe secret-key shape; invalid test value."),
        ("slack_bot", "xoxb-", 48, "SLACK_BOT_TOKEN", "slack", ALNUM,
         "Synthetic Slack bot-token shape; invalid test value."),
        ("aws_access_id", "AKIA", 16, "AWS_ACCESS_KEY_ID", "aws", UPPER_DIGITS,
         "Synthetic AWS access-key identifier only; not a complete credential."),
        ("generic_api_key", "", 32, "api_key", "generic", ALNUM,
         "Synthetic generic API-key assignment."),
    ]

    for family, prefix, length, variable, folder, alphabet, note in families:
        for index in range(1, 9):
            value = prefix + token(rng, length, alphabet)
            case_id = f"positive_{family}_{index:02d}"
            suffix = ".py"
            content = f'{variable} = "{value}"\n'
            cases[case_id] = {
                "path": f"positive/{folder}_{index:02d}{suffix}",
                "expected_detection": True,
                "content": content,
                "category": family,
                "note": note,
            }

    # Ten PEM-shaped fixtures. The payload is intentionally not a valid key.
    for index in range(1, 11):
        payload = "MII" + token(rng, 85, string.ascii_letters + string.digits + "+/")
        case_id = f"positive_private_key_{index:02d}"
        cases[case_id] = {
            "path": f"positive/private_key_{index:02d}.pem",
            "expected_detection": True,
            "content": (
                "-----BEGIN RSA PRIVATE KEY-----\n"
                f"{payload}\n"
                "-----END RSA PRIVATE KEY-----\n"
            ),
            "category": "private_key",
            "note": "Synthetic, deliberately invalid PEM-shaped block.",
        }

    # Fifty negative examples across five categories.
    for index in range(1, 11):
        cases[f"negative_firebase_config_{index:02d}"] = {
            "path": f"negative/firebase_{index:02d}.ts",
            "expected_detection": False,
            "content": (
                "const firebaseConfig = {\n"
                f'  authDomain: "demo-{index}.firebaseapp.com",\n'
                f'  projectId: "demo-project-{index:05d}",\n'
                f'  storageBucket: "demo-{index}.appspot.com",\n'
                f'  messagingSenderId: "{100000000000 + index}",\n'
                "};\n"
            ),
            "category": "public_firebase_config",
            "note": "Public Firebase configuration identifiers, not credentials.",
        }

    placeholders = [
        ("API_KEY", "YOUR_API_KEY"),
        ("SECRET_KEY", "changeme"),
        ("TOKEN", "example_token"),
        ("PASSWORD", "replace_me"),
        ("ACCESS_KEY", "REDACTED"),
        ("CLIENT_SECRET", "xxxxxxxx"),
        ("SERVICE_TOKEN", "<insert-token-here>"),
        ("PRIVATE_KEY", "not-a-real-key"),
        ("AUTH_TOKEN", "dummy"),
        ("CREDENTIAL", "sample_value"),
    ]
    for index, (name, value) in enumerate(placeholders, 1):
        cases[f"negative_placeholder_{index:02d}"] = {
            "path": f"negative/placeholders_{index:02d}.env",
            "expected_detection": False,
            "content": f"{name}={value}\n",
            "category": "placeholder",
            "note": "Explicit placeholder or dummy value.",
        }

    rng = random.Random(SEED + 1)
    for index in range(1, 11):
        build_id = token(rng, 40)
        cases[f"negative_unrelated_entropy_{index:02d}"] = {
            "path": f"negative/build_identifier_{index:02d}.py",
            "expected_detection": False,
            "content": f'BUILD_FINGERPRINT = "{build_id}"\n',
            "category": "unrelated_entropy",
            "note": "High-entropy-looking value under a non-secret identifier.",
        }

    for index in range(1, 11):
        cases[f"negative_url_{index:02d}"] = {
            "path": f"negative/endpoint_{index:02d}.py",
            "expected_detection": False,
            "content": (
                f'API_ENDPOINT = "https://api.example.com/v{index}/'
                f'resources/{10000 + index}"\n'
            ),
            "category": "url",
            "note": "Ordinary example-domain endpoint URL.",
        }

    docs = [
        "Use YOUR_TOKEN in the local development environment.",
        "Set the password to <your-password> before running the sample.",
        "The API credential is supplied by the test harness.",
        "Example access token: TOKEN_GOES_HERE.",
        "Do not paste real credentials into documentation.",
        "The sample client reads configuration from environment variables.",
        "Replace this placeholder with a value from your local test setup.",
        "No credentials are included in this example.",
        "Authentication is disabled in this offline demonstration.",
        "Use a dedicated test account when trying the tutorial.",
    ]
    for index, content in enumerate(docs, 1):
        cases[f"negative_documentation_{index:02d}"] = {
            "path": f"negative/docs_{index:02d}.md",
            "expected_detection": False,
            "content": content + "\n",
            "category": "documentation",
            "note": "Documentation text without an actual credential.",
        }

    return cases


def git(repo: Path, *args: str) -> None:
    subprocess.run(
        ["git", *args],
        cwd=repo,
        check=True,
        capture_output=True,
        text=True,
    )


def remove_corpus_with_retries(path: Path) -> None:
    """Remove an old corpus robustly on Windows/OneDrive installations.

    Git creates nested .git log directories which can temporarily be held by
    antivirus or OneDrive sync. Retry transient failures and clear read-only
    attributes before retrying the failed filesystem operation.
    """
    if not path.exists():
        return

    def handle_remove_error(func, target, exc_info) -> None:
        error = exc_info[1]
        if isinstance(error, PermissionError):
            try:
                os.chmod(target, stat.S_IWRITE | stat.S_IREAD | stat.S_IEXEC)
                func(target)
                return
            except OSError:
                # The outer retry handles transient Windows file locks.
                raise error
        raise error

    last_error = None
    for attempt in range(8):
        try:
            shutil.rmtree(path, onerror=handle_remove_error)
            return
        except PermissionError as exc:
            last_error = exc
            time.sleep(0.5 * (attempt + 1))

    raise PermissionError(
        f"Could not remove existing benchmark corpus: {path}. "
        "Close terminals/processes using files under corpus\\history_repo, "
        "pause OneDrive sync temporarily, then rerun the generator."
    ) from last_error


def main() -> None:
    cases = build_cases()
    if len(cases) != 100:
        raise RuntimeError(f"Expected 100 cases, generated {len(cases)}")

    if CORPUS.exists():
        remove_corpus_with_retries(CORPUS)
    CORPUS.mkdir(parents=True)

    for case in cases.values():
        target = CORPUS / case["path"]
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(case["content"], encoding="utf-8", newline="")

    # Separate history fixture: secret exists on a non-default branch, then
    # is deleted. It must not be present in that branch's current tree.
    repo = CORPUS / "history_repo"
    repo.mkdir()
    git(repo, "init", "-b", "main")
    git(repo, "config", "user.name", "SecretSentry Benchmark")
    git(repo, "config", "user.email", "benchmark@example.invalid")
    (repo / "README.md").write_text(
        "Synthetic history benchmark\n", encoding="utf-8"
    )
    git(repo, "add", "README.md")
    git(repo, "commit", "-m", "baseline")
    git(repo, "checkout", "-b", "feature/historical-secret")
    historical_value = "sk_live_" + token(random.Random(SEED + 2), 32)
    (repo / "temporary.txt").write_text(
        f'STRIPE_SECRET_KEY="{historical_value}"\n', encoding="utf-8"
    )
    git(repo, "add", "temporary.txt")
    git(repo, "commit", "-m", "add temporary synthetic secret")
    (repo / "temporary.txt").unlink()
    git(repo, "add", "-u")
    git(repo, "commit", "-m", "remove temporary synthetic secret")

    manifest = {
        "schema_version": 2,
        "seed": SEED,
        "warning": (
            "All values are synthetic invalid test fixtures, not usable "
            "credentials. AWS access-key IDs are identifiers, not complete "
            "credentials."
        ),
        "cases": {
            case_id: {
                "path": case["path"],
                "expected_detection": case["expected_detection"],
                "category": case["category"],
                "note": case["note"],
            }
            for case_id, case in cases.items()
        },
        "history_case": {
            "repo_path": "history_repo",
            "branch": "feature/historical-secret",
            "secret_file": "temporary.txt",
            "expected_historical_detection": True,
            "expected_current_tree_detection": False,
            "note": (
                "Separate history fixture; not included in current-tree "
                "precision/recall metrics."
            ),
        },
    }
    MANIFEST.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    positives = sum(c["expected_detection"] for c in cases.values())
    negatives = len(cases) - positives
    print(
        f"Generated {len(cases)} current-tree cases "
        f"({positives} positive, {negatives} negative) and one Git-history "
        f"case at {CORPUS}"
    )


if __name__ == "__main__":
    main()
