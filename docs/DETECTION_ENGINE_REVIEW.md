# SecretSentry Detection Engine Review

## Scope
Reviewed the uploaded SecretSentry source and compared its detection approach with the documented designs of Gitleaks, Yelp detect-secrets, TruffleHog, and Tartufo.

## Existing strengths
- Deterministic regex and entropy detection; no model is required in the detection path.
- Git HEAD and historical added-line scanning.
- HMAC-SHA256 per-scan deduplication.
- Masking, severity/confidence classification, and JSON/Markdown exports.
- Existing synthetic repository and workflow tests.

## Reference-project techniques worth adopting
- **Gitleaks:** keyword pre-checks before regex evaluation, rule-level entropy, and scoped allowlists.
- **detect-secrets:** detector/plugin separation, independent filters, and audited baselines.
- **TruffleHog:** commit/diff chunks with file and commit metadata; credential verification is an optional later capability.
- **Tartufo:** entropy-based candidate analysis.

This update does not copy source code from those projects. It adapts a narrow false-positive filter using the existing SecretSentry implementation.

## Change in this package
`backend/app/detection/entropy.py` now excludes entropy-only candidates assigned to a narrow set of well-known public Firebase client configuration fields:
- `authDomain`
- `projectId`
- `storageBucket`
- `messagingSenderId`
- `appId`
- `measurementId`

The exclusion is exact after normalizing underscores/hyphens/case. It does not suppress generic credential fields such as `api_key`, `token`, or `secret`, and does not alter provider-specific regex detection.

Regression tests are in `backend/tests/unit/test_entropy_context.py`.

## Validation
- Original uploaded project: 55 tests passed.
- Updated package: 58 tests passed in the available Linux/Python 3.13 environment.
- The project targets Python 3.11+; Windows/Python 3.12 validation should still be run in the user's development environment.

## Important next improvements (not implemented here)
1. Add rule-level keyword prefilters and optional entropy checks on captured secret groups, with regression tests for every rule.
2. Add targeted context filters for indirect references, template placeholders, UUIDs, lockfiles, and generated/minified files. Do not blanket-ignore file types or config files.
3. Add a stable finding-evidence model so a later, more specific detector can enrich a finding without exposing raw secrets.
4. Expand historical scanning tests for rename/delete/binary/large-diff and multiline formats beyond private keys.
5. Build a labelled benchmark corpus and measure precision, recall, false-positive rate, and scan time against Gitleaks/detect-secrets/TruffleHog.

## Reference documentation
- Gitleaks: https://github.com/gitleaks/gitleaks
- detect-secrets: https://github.com/Yelp/detect-secrets
- detect-secrets plugins: https://github.com/Yelp/detect-secrets/blob/master/docs/plugins.md
- detect-secrets filters: https://github.com/Yelp/detect-secrets/blob/master/docs/filters.md
- TruffleHog Git source: https://github.com/trufflesecurity/trufflehog/blob/main/pkg/sources/git/README.md
- Tartufo: https://github.com/godaddy/tartufo

## Licensing note
No external source code was copied into this change. Before directly adapting source code from any reference project, check the licence and attribution requirements for the exact repository version and file.
