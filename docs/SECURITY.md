# SecretSentry Security Controls

## Overview

SecretSentry is designed with security as a primary concern. This document details the security controls, threat model, and known limitations.

## Threat Model

### Assets Protected
- **Repository Data**: Cloned source code (temporary, ephemeral)
- **Scan Results**: Findings, masked secrets, metadata
- **Job State**: In-memory job queue and status

### Threats Mitigated

| Threat | Mitigation |
|--------|------------|
| Command Injection | `shell=False`, argument lists, no user input in commands |
| Path Traversal | Path resolution checks, sandboxed scratch directories |
| Secret Exposure | Masking policy, no raw secrets in logs/API/storage |
| Git Hook Execution | Disabled via `core.hooksPath=/dev/null` |
| Credential Leakage | Sanitized environment, no credential helpers |
| DoS via Large Repos | Size limits, timeouts, storage monitoring |
| XSS in UI | HTML escaping, CSP-ready templates |
| CSRF | Stateless API, no cookies/sessions |

## Security Controls

### 1. Input Validation

**GitHub URL Validation** (`app/utils/security.py:validate_github_url`):
- Strict canonical HTTPS regex: `^https://github\.com/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+(?:\.git)?$`
- Rejects: HTTP, SSH, Git protocols, embedded credentials, query params, fragments, IPs, ports
- Applied at API boundary before any processing

### 2. Git Subprocess Sandboxing

**Environment Sanitization** (`app/utils/security.py:sanitize_git_environment`):
- Purges ALL `GIT_*` environment variables
- Allows only safe vars: `PATH`, `SYSTEMROOT`, `TEMP`, `TMP`, `LANG`, etc.
- Sets security overrides:
  - `GIT_ALLOW_PROTOCOL=https`
  - `GIT_TERMINAL_PROMPT=0`
  - `GIT_CONFIG_NOSYSTEM=1`
  - `GIT_CONFIG_GLOBAL=/dev/null` (isolated on Windows)
  - `GIT_OPTIONAL_LOCKS=0`

**Command Execution** (`app/utils/security.py:run_git_command`):
- `shell=False` always
- Explicit argument lists (no string interpolation)
- UTF-8 encoding with replacement for invalid bytes
- Config flags injected on every command:
  - `credential.helper=`
  - `core.askPass=`
  - `diff.external=`
  - `core.hooksPath=/dev/null`

**Git Operations**:
- `clone`: `--depth=500 --single-branch --no-recurse-submodules`
- `ls-remote`: `--heads` only
- `ls-files`: `-z` for null-separated parsing
- `log`: `--first-parent -m -p --max-count=500`

### 3. Filesystem Isolation

**Scratch Directories** (`app/core/cleanup.py`):
- Created under system temp (`TMPDIR`/`TEMP`/`/tmp`)
- Unique per-job: `secretsentry-{uuid}`
- Context manager guarantees cleanup on success/failure/exception
- Windows: `mode=0o700` for restricted permissions

**Path Safety** (`app/utils/security.py:is_path_within`):
- All file operations validate target is within scratch root
- `Path.resolve()` + `is_relative_to()` prevents traversal
- `safe_read_file` enforces size limits and UTF-8 validation

### 4. Secret Handling

**Masking Policy** (`app/detection/masking.py`):
- Preserves first 4 and last 3 characters
- Replaces middle with 8 asterisks: `ghp_********5678`
- For short secrets (< 8 chars): 8 asterisks
- Private keys: `[MASKED MULTILINE KEY MATERIAL]`
- Applied at detection time - raw secrets never leave engine

**Deduplication** (`app/detection/deduplication.py`):
- HMAC-SHA256 with per-job ephemeral 32-byte salt
- Salt generated at job creation, cleared on completion
- Fingerprint: `HMAC(salt, normalized_secret)`
- Raw secrets only in memory during scan

**Storage**:
- Raw secrets NEVER persisted
- Only masked values in job findings
- Job data cleared on completion (salt = None)
- Retention cleaner removes jobs after 60 minutes

### 5. Resource Limits

| Limit | Value | Purpose |
|-------|-------|---------|
| Scan Timeout | 180s | Prevents hung scans |
| Max Concurrent | 2 | Prevents resource exhaustion |
| Max HEAD Files | 2,000 | Bounds memory/CPU |
| Max Blob Size | 1 MiB | Prevents large file DoS |
| Max History Commits | 500 | Bounds history scan |
| Max History Blocks | 2,000 | Bounds diff processing |
| Max History Bytes | 100 MiB | Bounds cumulative diff |
| Scratch Monitor | 150 MiB / 500ms | Detects storage abuse |

### 6. Output Sanitization

**API Responses** (`app/api/routes.py`):
- Structured error responses (no stack traces)
- Error messages from predefined dictionary
- Job IDs only exposed to job owner (via URL)

**Frontend** (`frontend/components/ui.js`):
- `escapeHtml()` on all user-controlled data
- `sanitize_for_display()` truncates + escapes
- No `innerHTML` with untrusted data (uses `textContent`)

### 7. Logging

**No Secrets in Logs**:
- Raw secrets never logged
- Only masked values in debug output
- Git command args logged (URLs validated)
- Structured logging with levels

## Known Limitations

### 1. No Forensic Erasure Guarantee
- Scratch directories deleted with `shutil.rmtree()`
- On SSDs/journaled FS: data may remain until overwritten
- Not suitable for classified/regulated environments requiring NIST 800-88 erasure

### 2. Storage Threshold is Monitored, Not Hard
- 500ms polling interval
- Brief overshoot possible between checks
- Mitigation: limits set well below disk capacity

### 3. Public Repositories Only
- No authentication support
- Cannot scan private/org repos
- GitHub API unauthenticated rate limit: 60 req/hr

### 4. Default Branch Only
- No tag, PR ref, or non-default branch scanning
- `git clone --single-branch` fetches default only

### 5. Detection Accuracy
- Pattern-based: false positives possible
- Entropy heuristic: false positives on high-entropy non-secrets
- Placeholder filtering: may miss novel placeholder formats
- No live credential validation (all findings are "potential")

### 6. No Supply Chain Verification
- Does not verify git commit signatures
- Does not detect malicious commits (only secret patterns)
- Relies on GitHub's TLS for transport integrity

### 7. Single-Instance Concurrency
- In-memory job store
- No distributed locking
- Horizontal scaling requires external coordination

## Security Best Practices for Deployment

### Production Configuration
```env
APP_DEBUG=false
SECRET_KEY=<32-byte-random>
APP_HOST=0.0.0.0  # Behind reverse proxy only
```

### Reverse Proxy (nginx example)
```nginx
server {
    listen 443 ssl;
    server_name secretsentry.example.com;

    ssl_certificate /path/to/cert.pem;
    ssl_certificate_key /path/to/key.pem;

    # Security headers
    add_header X-Frame-Options DENY;
    add_header X-Content-Type-Options nosniff;
    add_header Referrer-Policy strict-origin-when-cross-origin;
    add_header Content-Security-Policy "default-src 'self'; script-src 'self'; style-src 'self'";

    location / {
        proxy_pass http://127.0.0.1:8000;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
    }
}
```

### Monitoring
- Health endpoint: `GET /healthz`
- Log level: `INFO` in production
- Alert on: high active jobs, scan failures, storage alerts

### Network
- Bind to localhost only (`127.0.0.1`)
- Expose via reverse proxy with TLS
- Restrict source IPs if possible

### Container Security (Docker)
```dockerfile
FROM python:3.12-slim

# Non-root user
RUN useradd -m -u 1000 appuser
USER appuser

# Read-only root filesystem
# Requires writable /tmp for scratch
VOLUME /tmp

# Drop capabilities
# --cap-drop=ALL --security-opt=no-new-privileges
```

## Incident Response

### If a Real Secret is Accidentally Logged
1. Rotate the exposed credential immediately
2. Purge logs containing the secret
3. Review masking implementation

### If Scan Job Hangs
- Automatic timeout at 180s kills process tree
- Scratch directory cleaned by context manager
- Job marked FAILED with `ERR_SCAN_TIMEOUT`

### If Storage Fills
- Monitor alerts at 150 MiB threshold
- Automatic cleanup on job completion
- Manual: `rm -rf /tmp/secretsentry-*`

## Compliance Notes

- **GDPR**: No personal data processed (public repo URLs only)
- **SOC 2**: No persistent storage of sensitive data
- **PCI DSS**: Not certified; do not use for cardholder data scanning
- **HIPAA**: Not certified; do not use for PHI scanning

## Reporting Security Issues

Report security vulnerabilities to the maintainers via private channels. Do not open public issues for security problems.