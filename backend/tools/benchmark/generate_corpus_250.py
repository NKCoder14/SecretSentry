"""Generate a separate, deterministic 250-case SecretSentry benchmark.

Run from backend/: python tools/benchmark/generate_corpus_250.py

Writes to tools/benchmark/corpus_250/ and manifest_250.json. It does not
modify the existing 200-case corpus or its manifest. Every credential-looking
value is synthetic and intentionally invalid; never use it as a credential.
"""
from __future__ import annotations

import json
import random
import shutil
import string
from pathlib import Path

ROOT = Path(__file__).resolve().parent
CORPUS = ROOT / "corpus_250"
MANIFEST = ROOT / "manifest_250.json"
SEED = 20261203
ALNUM = string.ascii_letters + string.digits
UPPER_DIGITS = string.ascii_uppercase + string.digits
HEX = string.hexdigits.lower()[:16]


def token(rng: random.Random, length: int, alphabet: str = ALNUM) -> str:
    return "".join(rng.choice(alphabet) for _ in range(length))


def add_case(cases: dict, case_id: str, category: str, path: str,
             content: str, expected: bool, note: str) -> None:
    if case_id in cases:
        raise ValueError(f"Duplicate case id: {case_id}")
    cases[case_id] = {
        "path": path,
        "expected_detection": expected,
        "category": category,
        "note": note,
        "synthetic_invalid_fixture": True,
    }
    (CORPUS / path).parent.mkdir(parents=True, exist_ok=True)
    (CORPUS / path).write_text(content, encoding="utf-8", newline="")


def build() -> dict:
    rng = random.Random(SEED)
    cases: dict = {}

    # 30 GitHub token fixtures: 3 variants x 10 files.
    gh_variants = [
        ("classic", "ghp_", 36, "GITHUB_TOKEN"),
        ("fine_grained", "github_pat_", 70, "GITHUB_TOKEN"),
        ("oauth", "gho_", 36, "GITHUB_OAUTH_TOKEN"),
    ]
    for variant, prefix, length, key in gh_variants:
        for i in range(1, 11):
            value = prefix + token(rng, length)
            path = f"positive/github_{variant}_{i:02d}.env"
            add_case(cases, f"github_{variant}_{i:02d}", "github_token", path,
                     f"{key}={value}\n", True,
                     "Synthetic GitHub token-shaped value; intentionally invalid.")

    # 25 Stripe fixtures across secret-key and restricted-key prefixes.
    for i in range(1, 26):
        prefix = "sk_live_" if i <= 15 else "rk_live_"
        key = "STRIPE_SECRET_KEY" if i <= 15 else "STRIPE_RESTRICTED_KEY"
        value = prefix + token(rng, 32)
        ext = [".env", ".json", ".yaml", ".py", ".toml"][((i - 1) % 5)]
        if ext == ".json":
            content = json.dumps({key: value}, indent=2) + "\n"
        elif ext == ".yaml":
            content = f"{key}: '{value}'\n"
        elif ext == ".py":
            content = f"config = {{'{key}': '{value}'}}\n"
        elif ext == ".toml":
            content = f'{key} = "{value}"\n'
        else:
            content = f"{key}={value}\n"
        add_case(cases, f"stripe_{i:02d}", "stripe_credential",
                 f"positive/stripe_{i:02d}{ext}", content, True,
                 "Synthetic Stripe credential-shaped value; intentionally invalid.")

    # 25 Slack fixtures across bot, user and app token families.
    slack_variants = [("bot", "xoxb-"), ("user", "xoxp-"), ("app", "xapp-")]
    for i in range(1, 26):
        variant, prefix = slack_variants[(i - 1) % len(slack_variants)]
        value = prefix + token(rng, 48)
        key = {"bot": "SLACK_BOT_TOKEN", "user": "SLACK_USER_TOKEN",
               "app": "SLACK_APP_TOKEN"}[variant]
        add_case(cases, f"slack_{variant}_{i:02d}", "slack_token",
                 f"positive/slack_{variant}_{i:02d}.json",
                 json.dumps({key: value}, indent=2) + "\n", True,
                 "Synthetic Slack token-shaped value; intentionally invalid.")

    # 30 AWS cases. Every positive contains BOTH the access-key identifier and
    # its paired synthetic secret access key. An ID by itself is tested below
    # as a negative because it is not sufficient to authenticate.
    for i in range(1, 31):
        access_id = "AKIA" + token(rng, 16, UPPER_DIGITS)
        secret = token(rng, 40, ALNUM + "/+")
        obj = {
            "AWS_ACCESS_KEY_ID": access_id,
            "AWS_SECRET_ACCESS_KEY": secret,
        }
        ext = [".env", ".json", ".yaml", ".py", ".toml", ".properties"][((i - 1) % 6)]
        if ext == ".env":
            content = f"AWS_ACCESS_KEY_ID={access_id}\nAWS_SECRET_ACCESS_KEY={secret}\n"
        elif ext == ".json":
            content = json.dumps(obj, indent=2) + "\n"
        elif ext == ".yaml":
            content = f"AWS_ACCESS_KEY_ID: '{access_id}'\nAWS_SECRET_ACCESS_KEY: '{secret}'\n"
        elif ext == ".py":
            content = f"aws_config = {obj!r}\n"
        elif ext == ".toml":
            content = f'AWS_ACCESS_KEY_ID = "{access_id}"\nAWS_SECRET_ACCESS_KEY = "{secret}"\n'
        else:
            content = f"AWS_ACCESS_KEY_ID={access_id}\nAWS_SECRET_ACCESS_KEY={secret}\n"
        add_case(cases, f"aws_pair_{i:02d}", "aws_credential_pair",
                 f"positive/aws_pair_{i:02d}{ext}", content, True,
                 "Synthetic AWS access-key ID paired with synthetic secret key; both invalid.")

    # 30 generic API keys in different common assignment contexts.
    generic_keys = ["API_KEY", "api_key", "SERVICE_TOKEN", "CLIENT_SECRET", "AUTH_TOKEN"]
    for i in range(1, 31):
        key = generic_keys[(i - 1) % len(generic_keys)]
        value = "ct_test_" + token(rng, 40)
        ext = [".env", ".json", ".yaml", ".py", ".ts", ".xml"][((i - 1) % 6)]
        if ext == ".env": content = f"{key}={value}\n"
        elif ext == ".json": content = json.dumps({key: value}) + "\n"
        elif ext == ".yaml": content = f"{key}: '{value}'\n"
        elif ext == ".py": content = f"{key.lower()} = '{value}'\n"
        elif ext == ".ts": content = f"export const {key} = '{value}';\n"
        else: content = f'<config><entry name="{key}">{value}</entry></config>\n'
        add_case(cases, f"generic_{i:02d}", "generic_credential",
                 f"positive/generic_{i:02d}{ext}", content, True,
                 "Synthetic generic credential-shaped value; intentionally invalid.")

    # 20 PEM-shaped multiline fixtures. Payloads are deliberately invalid.
    pem_headers = ["RSA PRIVATE KEY", "PRIVATE KEY"]
    for i in range(1, 21):
        header = pem_headers[(i - 1) % len(pem_headers)]
        payload = token(rng, 64, string.ascii_letters + string.digits + "+/")
        wrapped = "\n".join(payload[j:j + 32] for j in range(0, len(payload), 32))
        content = f"-----BEGIN {header}-----\n{wrapped}\n-----END {header}-----\n"
        add_case(cases, f"private_key_{i:02d}", "private_key",
                 f"positive/private_key_{i:02d}.pem", content, True,
                 "Synthetic, deliberately invalid multiline PEM-shaped block.")

    # 40 additional positives stressing multiline context, quoting and layout.
    # The secret itself remains contiguous: these are format/context tests,
    # not claims that arbitrary encoded or split secrets must be decoded.
    for i in range(1, 41):
        value = "ghp_" + token(rng, 36)
        mode = (i - 1) % 4
        if mode == 0:
            ext = ".yaml"
            content = ("application:\n  credentials:\n    provider: github\n"
                       f"    token: '{value}'\n  enabled: true\n")
        elif mode == 1:
            ext = ".json"
            content = ("{\n  \"service\": \"build\",\n  \"auth\": {\n"
                       f"    \"token\": \"{value}\",\n    \"scope\": \"read\"\n"
                       "  }\n}\n")
        elif mode == 2:
            ext = ".env"
            content = ("# deployment environment\nSERVICE_NAME=worker\n"
                       f"GITHUB_TOKEN = \"{value}\"  # synthetic fixture\n"
                       "LOG_LEVEL=info\n")
        else:
            ext = ".xml"
            content = ("<settings>\n  <service name=\"github\">\n"
                       f"    <token>{value}</token>\n  </service>\n</settings>\n")
        add_case(cases, f"multiline_context_{i:02d}", "multiline_context",
                 f"positive_multiline/context_{i:02d}{ext}", content, True,
                 "Synthetic contiguous token embedded in multiline structured configuration.")

    # 50 hard negatives, including AWS access-key IDs without their paired
    # secret key: these are identifiers, not complete credentials.
    negatives = []
    for i in range(1, 11):
        negatives.append((f"aws_id_only_{i:02d}", "aws_identifier_only",
                          f"negative/aws_id_only_{i:02d}.env",
                          f"AWS_ACCESS_KEY_ID=AKIA{token(rng, 16, UPPER_DIGITS)}\n",
                          "AWS access-key identifier without a paired secret access key."))
    for i in range(1, 11):
        negatives.append((f"firebase_public_{i:02d}", "public_firebase_config",
                          f"negative/firebase_{i:02d}.ts",
                          "export const firebaseConfig = {\n"
                          f"  apiKey: \"AIza{token(rng, 35)}\",\n"
                          f"  authDomain: \"app-{i}.firebaseapp.com\",\n"
                          f"  projectId: \"demo-project-{i}\"\n}};\n",
                          "Public Firebase client configuration; not treated as a server credential."))
    for i in range(1, 11):
        negatives.append((f"placeholder_{i:02d}", "placeholder",
                          f"negative/placeholder_{i:02d}.env",
                          f"API_KEY=REPLACE_WITH_YOUR_API_KEY_{i}\nTOKEN=YOUR_TOKEN_HERE\n",
                          "Explicit placeholder values, not credentials."))
    for i in range(1, 11):
        negatives.append((f"public_identifier_{i:02d}", "public_identifier",
                          f"negative/public_identifier_{i:02d}.json",
                          json.dumps({"public_id": "pub_" + token(rng, 32),
                                      "request_id": token(rng, 24)}, indent=2) + "\n",
                          "High-entropy-looking public identifiers, not credentials."))
    for i in range(1, 11):
        negatives.append((f"documentation_{i:02d}", "documentation",
                          f"negative/docs_{i:02d}.md",
                          f"Example {i}: set API_KEY to YOUR_API_KEY_HERE. Never paste real secrets into docs.\n",
                          "Documentation text with credential terminology and placeholders."))

    for case_id, category, path, content, note in negatives:
        add_case(cases, case_id, category, path, content, False, note)

    if len(cases) != 250:
        raise RuntimeError(f"Expected exactly 250 cases, generated {len(cases)}")
    positives = sum(c["expected_detection"] for c in cases.values())
    negatives_count = len(cases) - positives
    if (positives, negatives_count) != (200, 50):
        raise RuntimeError(f"Unexpected class balance: {positives} positive, {negatives_count} negative")
    return cases


def main() -> int:
    # Remove only this new benchmark's output folder; the original corpus is
    # never touched. This makes repeated generation deterministic.
    if CORPUS.exists():
        shutil.rmtree(CORPUS)
    CORPUS.mkdir(parents=True)
    cases = build()
    manifest = {
        "schema_version": 1,
        "benchmark_name": "SecretSentry 250-case expanded benchmark",
        "seed": SEED,
        "corpus_description": (
            "250 synthetic current-tree fixtures: 200 expected positives and 50 "
            "expected negatives. AWS positives contain an ID/secret-key pair; "
            "AWS IDs alone are labelled negative. All values are intentionally invalid."
        ),
        "warning": "Synthetic invalid fixtures only; never use these values as credentials.",
        "cases": cases,
    }
    MANIFEST.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    print(f"Generated {len(cases)} cases: 200 positive, 50 negative.")
    print(f"Corpus: {CORPUS}")
    print(f"Manifest: {MANIFEST}")
    print("Existing 200-case corpus and manifest were not modified.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
