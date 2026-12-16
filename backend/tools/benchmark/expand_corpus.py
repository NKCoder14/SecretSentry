"""Expand the existing 100-case SecretSentry corpus to 200 cases.

Run from backend/: python tools/benchmark/expand_corpus.py
The script first regenerates the original deterministic corpus, then appends
50 hard-positive and 50 hard-negative fixtures. All credential-like values
are synthetic and invalid; never use them as credentials.
"""
from __future__ import annotations

import json
import random
import string
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
BACKEND = ROOT.parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import generate_corpus  # noqa: E402

CORPUS = ROOT / "corpus"
MANIFEST = ROOT / "manifest.json"
SEED = 20261202
ALNUM = string.ascii_letters + string.digits
UPPER_DIGITS = string.ascii_uppercase + string.digits


def token(rng: random.Random, length: int, alphabet: str = ALNUM) -> str:
    return "".join(rng.choice(alphabet) for _ in range(length))


def hard_cases() -> dict[str, dict]:
    rng = random.Random(SEED)
    cases: dict[str, dict] = {}

    # Positive cases keep to token families already represented in the base
    # corpus, but vary file format, quoting, assignment style and placement.
    families = [
        ("github", "ghp_", 36, "GITHUB_TOKEN", ALNUM),
        ("stripe", "sk_live_", 32, "STRIPE_SECRET_KEY", ALNUM),
        ("slack", "xoxb-", 48, "SLACK_BOT_TOKEN", ALNUM),
        ("aws", "AKIA", 16, "AWS_ACCESS_KEY_ID", UPPER_DIGITS),
        ("generic", "", 40, "api_key", ALNUM),
    ]
    formats = ["env", "json", "yaml", "python", "typescript", "toml", "properties", "xml", "shell", "markdown"]

    for family, prefix, length, key, alphabet in families:
        for index, fmt in enumerate(formats, 1):
            value = prefix + token(rng, length, alphabet)
            if fmt == "env":
                content, suffix = f"{key}={value}\n", ".env"
            elif fmt == "json":
                content, suffix = json.dumps({key: value}, indent=2) + "\n", ".json"
            elif fmt == "yaml":
                content, suffix = f"{key}: '{value}'\n", ".yaml"
            elif fmt == "python":
                content, suffix = f"config = {{'{key}': '{value}'}}\n", ".py"
            elif fmt == "typescript":
                content, suffix = f"export const config = {{ {key}: `{value}` }};\n", ".ts"
            elif fmt == "toml":
                content, suffix = f'{key} = "{value}"\n', ".toml"
            elif fmt == "properties":
                content, suffix = f"{key} : {value}\n", ".properties"
            elif fmt == "xml":
                content, suffix = f'<config><entry name="{key}">{value}</entry></config>\n', ".xml"
            elif fmt == "shell":
                content, suffix = f"export {key}='{value}'\n", ".sh"
            else:
                content, suffix = f"Example configuration in Markdown:\n\n```env\n{key}={value}\n```\n", ".md"

            case_id = f"hard_positive_{family}_{index:02d}"
            cases[case_id] = {
                "path": f"hard_positive/{family}_{index:02d}{suffix}",
                "expected_detection": True,
                "content": content,
                "category": f"hard_positive_{family}",
                "note": "Synthetic known-family secret shape in a varied file format/context.",
            }

    # Hard negatives: numeric IDs, UUIDs, hashes, public identifiers and docs.
    for index in range(1, 11):
        number = 100000000000 + index * 7919
        variants = [
            f"customer_number = {number}\n",
            f"invoice_id: '{number}'\n",
            f"messaging_sender = {number}\n",
            f"phone_extension = {number}\n",
            f"migration_version = {number}\n",
            f"tracking_number = {number}\n",
            f"public_numeric_id = {number}\n",
            f"dataset_row_id = {number}\n",
            f"order_reference = {number}\n",
            f"legacy_record_key = {number}\n",
        ]
        cases[f"hard_negative_numeric_id_{index:02d}"] = {
            "path": f"hard_negative/numeric_id_{index:02d}.txt",
            "expected_detection": False,
            "content": variants[index - 1],
            "category": "hard_negative_unlabelled_numeric_id",
            "note": "12-digit numeric identifier without AWS credential context.",
        }

    for index in range(1, 11):
        value = (
            f"{token(rng, 8, string.hexdigits.lower())}-"
            f"{token(rng, 4, string.hexdigits.lower())}-4"
            f"{token(rng, 3, string.hexdigits.lower())}-"
            f"{rng.choice('89ab')}{token(rng, 3, string.hexdigits.lower())}-"
            f"{token(rng, 12, string.hexdigits.lower())}"
        )
        cases[f"hard_negative_uuid_{index:02d}"] = {
            "path": f"hard_negative/uuid_{index:02d}.json",
            "expected_detection": False,
            "content": json.dumps({"request_id": value, "correlation_id": value}, indent=2) + "\n",
            "category": "hard_negative_uuid",
            "note": "UUID-shaped public correlation/request identifier.",
        }

    for index in range(1, 11):
        digest = token(rng, 64, string.hexdigits.lower())
        cases[f"hard_negative_hash_{index:02d}"] = {
            "path": f"hard_negative/checksum_{index:02d}.txt",
            "expected_detection": False,
            "content": f"sha256_checksum={digest}\nartifact_hash={digest}\n",
            "category": "hard_negative_hash",
            "note": "SHA-256-like checksum under non-secret variable names.",
        }

    for index in range(1, 11):
        value = "pub_" + token(rng, 32)
        cases[f"hard_negative_public_identifier_{index:02d}"] = {
            "path": f"hard_negative/public_identifier_{index:02d}.json",
            "expected_detection": False,
            "content": json.dumps({"public_id": value, "client_reference": value}, indent=2) + "\n",
            "category": "hard_negative_public_identifier",
            "note": "Public identifier with high-entropy-looking characters.",
        }

    docs = [
        "A token is a value used by an authentication system; this paragraph contains no credential.",
        "Example: set API_KEY to the value provided by your local test harness.",
        "The string <REDACTED_STRIPE_KEY> is a documentation placeholder, not a real key.",
        "Never commit credentials. Use a secret manager in production deployments.",
        "The sample uses a fake identifier such as ghp_example_only in this guide.",
        "AWS account numbers identify accounts; they are not access keys by themselves.",
        "A SHA-256 checksum is used to verify file integrity, not authenticate a user.",
        "Public client identifiers may appear in browser-side application configuration.",
        "Set TOKEN_GOES_HERE when following the tutorial; do not use a real token.",
        "The test fixture intentionally contains no active credentials or private keys.",
    ]
    for index, content in enumerate(docs, 1):
        cases[f"hard_negative_documentation_{index:02d}"] = {
            "path": f"hard_negative/docs_{index:02d}.md",
            "expected_detection": False,
            "content": content + "\n",
            "category": "hard_negative_documentation",
            "note": "Realistic security documentation with placeholder-like terminology.",
        }

    return cases


def main() -> int:
    # Rebuild the known 100-case baseline and its separate history fixture.
    generate_corpus.main()
    manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))
    additions = hard_cases()
    if len(additions) != 100:
        raise RuntimeError(f"Expected 100 added cases, generated {len(additions)}")

    for case_id, case in additions.items():
        target = CORPUS / case["path"]
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(case["content"], encoding="utf-8", newline="")
        manifest["cases"][case_id] = {
            "path": case["path"],
            "expected_detection": case["expected_detection"],
            "category": case["category"],
            "note": case["note"],
        }

    manifest["schema_version"] = 3
    manifest["seed_hard_cases"] = SEED
    manifest["corpus_description"] = (
        "200 current-tree cases: original 50/50 baseline plus 50 hard-positive "
        "and 50 hard-negative cases. Historical Git fixture remains separate."
    )
    MANIFEST.write_text(json.dumps(manifest, indent=2), encoding="utf-8")

    positives = sum(bool(c["expected_detection"]) for c in manifest["cases"].values())
    negatives = len(manifest["cases"]) - positives
    print(
        f"Expanded corpus: {len(manifest['cases'])} current-tree cases "
        f"({positives} positive, {negatives} negative), plus separate Git-history fixture."
    )
    print(f"Corpus: {CORPUS}")
    print(f"Manifest: {MANIFEST}")
    print("All credential-like values are synthetic and invalid.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
