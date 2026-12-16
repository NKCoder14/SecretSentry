# SecretSentry API Reference

## Base URL
```
http://localhost:8000/api/v1
```

## Authentication
No authentication required. Only public GitHub repositories can be scanned.

## Endpoints

---

### 1. Health Check
**GET** `/healthz`

Returns service health status.

#### Response
```json
{
  "status": "healthy",
  "version": "0.1.0",
  "active_jobs": 0
}
```

---

### 2. Initiate Scan
**POST** `/scans`

Starts a new scan job for a public GitHub repository.

#### Request Body
```json
{
  "repository_url": "https://github.com/owner/repository"
}
```

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `repository_url` | string (URL) | Yes | Canonical HTTPS GitHub repository URL |

#### URL Format Requirements
- Must use HTTPS scheme
- Must be `github.com` domain
- Format: `https://github.com/{owner}/{repo}` or `https://github.com/{owner}/{repo}.git`
- No embedded credentials (`user:pass@`)
- No query parameters (`?`)
- No fragments (`#`)
- No IP addresses or port numbers

#### Success Response (202 Accepted)
```json
{
  "job_id": "550e8400-e29b-41d4-a716-446655440000",
  "status": "QUEUED",
  "message": "Scan job successfully queued.",
  "created_at": "2024-01-15T10:30:00Z",
  "poll_url": "/api/v1/scans/550e8400-e29b-41d4-a716-446655440000"
}
```

#### Error Responses

**400 Bad Request** - Invalid URL
```json
{
  "error_code": "ERR_INVALID_URL",
  "message": "Please enter a valid canonical HTTPS GitHub repository URL..."
}
```

**404 Not Found** - Repository not found or private
```json
{
  "error_code": "ERR_REPO_NOT_FOUND",
  "message": "Repository not found or private. SecretSentry only scans publicly accessible GitHub repositories."
}
```

**403 Forbidden** - GitHub API rate limited
```json
{
  "error_code": "ERR_API_RATE_LIMITED",
  "message": "GitHub REST API rate limit encountered. Please try again shortly."
}
```

**429 Too Many Requests** - Server busy (max concurrent scans reached)
```json
{
  "error_code": "ERR_SERVER_BUSY",
  "message": "Server is busy. Maximum concurrent scans (2) reached. Please try again later."
}
```

**Headers**: `Retry-After: 30`

**422 Unprocessable Entity** - Storage exceeded
```json
{
  "error_code": "ERR_STORAGE_EXCEEDED",
  "message": "Repository size exceeded the 150 MiB temporary storage limit during retrieval. Scan aborted."
}
```

---

### 3. Get Scan Status
**GET** `/scans/{job_id}`

Returns current status and results of a scan job.

#### Path Parameters
| Parameter | Type | Description |
|-----------|------|-------------|
| `job_id` | UUID | Job identifier from scan initiation |

#### Response (200 OK) - In Progress
```json
{
  "job_id": "550e8400-e29b-41d4-a716-446655440000",
  "status": "SCANNING_HEAD",
  "scan_outcome": null,
  "message": "Analyzing current files...",
  "progress_stage": "Analyzing Current Files (HEAD)",
  "progress_current": 150,
  "progress_total": 2000,
  "created_at": "2024-01-15T10:30:00Z",
  "started_at": "2024-01-15T10:30:01Z",
  "completed_at": null,
  "summary": null,
  "findings": null,
  "error_code": null
}
```

#### Response (200 OK) - Completed
```json
{
  "job_id": "550e8400-e29b-41d4-a716-446655440000",
  "status": "COMPLETED",
  "scan_outcome": "FINDINGS_DETECTED",
  "message": "Scan completed successfully",
  "progress_stage": "Finalizing Report",
  "progress_current": 2000,
  "progress_total": 2000,
  "created_at": "2024-01-15T10:30:00Z",
  "started_at": "2024-01-15T10:30:01Z",
  "completed_at": "2024-01-15T10:31:45Z",
  "summary": {
    "total_unique_findings": 3,
    "total_occurrences": 5,
    "severity_counts": {
      "CRITICAL": 1,
      "HIGH": 1,
      "MEDIUM": 1,
      "LOW": 0,
      "INFORMATIONAL": 0
    },
    "presence_counts": {
      "CURRENT_HEAD": 2,
      "HISTORICAL_ONLY": 1,
      "BOTH_CURRENT_AND_HISTORICAL": 0
    },
    "commits_scanned": 450,
    "historical_cutoff_reached": false,
    "files_scanned": 1500,
    "file_count_cap_reached": false,
    "historical_hunks_scanned": 800,
    "historical_data_cap_reached": false,
    "skipped_files_count": 12,
    "skipped_files": [
      {
        "path": "large-binary.dat",
        "reason": "OVERSIZED_BLOB",
        "size_bytes": 2097152
      }
    ],
    "elapsed_seconds": 104.5,
    "disclaimer": "All findings represent unverified potential exposures..."
  },
  "findings": [
    {
      "finding_id": "a1b2c3d4-e5f6-7890-abcd-ef1234567890",
      "rule_id": "SEC-RULE-GITHUB-001",
      "rule_name": "GitHub Personal Access Token (classic)",
      "detector_category": "SECRET_KEY",
      "severity": "CRITICAL",
      "confidence": "HIGH",
      "presence": "CURRENT_HEAD",
      "masked_value": "ghp_********5678",
      "total_occurrences": 2,
      "occurrences": [
        {
          "occurrence_id": "b2c3d4e5-f6a7-8901-bcde-f23456789012",
          "file_path": ".env",
          "line_number": 3,
          "commit_hash": "abc123def456",
          "commit_date": "2024-01-10T14:30:00Z",
          "commit_author": "John Doe",
          "presence": "CURRENT_HEAD",
          "context_lines": [
            "DATABASE_URL=postgres://localhost/db",
            "GITHUB_TOKEN=ghp_abcdef1234567890abcdef1234567890abcd",
            "API_KEY=<REDACTED_STRIPE_KEY>"
          ]
        }
      ],
      "remediation": {
        "priority_1_revocation": "Immediately revoke the exposed GitHub Personal Access Token at https://github.com/settings/tokens",
        "priority_2_audit": "Audit all repositories and systems that may have used this token for unauthorized access",
        "priority_3_history": "Consider rewriting Git history to remove the token from all commits using git-filter-repo or BFG Repo-Cleaner",
        "priority_4_prevention": "Add .env to .gitignore, use GitHub secret scanning, and store tokens in environment variables or a secret manager"
      }
    }
  ],
  "error_code": null
}
```

#### Response (200 OK) - Clean (No Findings)
```json
{
  "job_id": "550e8400-e29b-41d4-a716-446655440000",
  "status": "COMPLETED",
  "scan_outcome": "CLEAN",
  "message": "Scan completed successfully",
  "progress_stage": "Finalizing Report",
  "progress_current": 500,
  "progress_total": 500,
  "created_at": "2024-01-15T10:30:00Z",
  "started_at": "2024-01-15T10:30:01Z",
  "completed_at": "2024-01-15T10:30:45Z",
  "summary": {
    "total_unique_findings": 0,
    "total_occurrences": 0,
    "severity_counts": {
      "CRITICAL": 0,
      "HIGH": 0,
      "MEDIUM": 0,
      "LOW": 0,
      "INFORMATIONAL": 0
    },
    "presence_counts": {
      "CURRENT_HEAD": 0,
      "HISTORICAL_ONLY": 0,
      "BOTH_CURRENT_AND_HISTORICAL": 0
    },
    "commits_scanned": 300,
    "historical_cutoff_reached": false,
    "files_scanned": 1200,
    "file_count_cap_reached": false,
    "historical_hunks_scanned": 600,
    "historical_data_cap_reached": false,
    "skipped_files_count": 5,
    "skipped_files": [],
    "elapsed_seconds": 44.2,
    "disclaimer": "All findings represent unverified potential exposures..."
  },
  "findings": [],
  "error_code": null
}
```

#### Response (404 Not Found) - Job Not Found
```json
{
  "error_code": "ERR_JOB_NOT_FOUND",
  "message": "Scan job not found.",
  "job_id": "550e8400-e29b-41d4-a716-446655440000"
}
```

#### Response (410 Gone) - Job Expired
```json
{
  "error_code": "ERR_JOB_EXPIRED",
  "message": "Scan job has expired (60-minute retention limit).",
  "job_id": "550e8400-e29b-41d4-a716-446655440000"
}
```

---

### 4. Cancel Scan
**POST** `/scans/{job_id}/cancel`

Cancels a running or queued scan job. Idempotent - safe to call multiple times.

#### Path Parameters
| Parameter | Type | Description |
|-----------|------|-------------|
| `job_id` | UUID | Job identifier |

#### Success Response (200 OK)
```json
{
  "job_id": "550e8400-e29b-41d4-a716-446655440000",
  "status": "CANCELLED",
  "message": "Scan job was cancelled by user. Ephemeral resources have been purged."
}
```

#### Error Response (404 Not Found)
```json
{
  "error_code": "ERR_JOB_NOT_FOUND",
  "message": "Scan job not found.",
  "job_id": "550e8400-e29b-41d4-a716-446655440000"
}
```

---

## Data Models

### JobStatus
| Value | Description |
|-------|-------------|
| `QUEUED` | Job waiting to start |
| `VALIDATING` | Verifying repository accessibility |
| `CLONING` | Cloning repository |
| `SCANNING_HEAD` | Scanning HEAD files |
| `SCANNING_HISTORY` | Scanning commit history |
| `COMPILING_REPORT` | Finalizing results |
| `COMPLETED` | Scan finished successfully |
| `FAILED` | Scan failed with error |
| `CANCELLED` | Job cancelled by user |

### ScanOutcome
| Value | Description |
|-------|-------------|
| `CLEAN` | No secrets detected, full coverage |
| `FINDINGS_DETECTED` | Secrets found, full coverage |
| `PARTIAL_COVERAGE` | Scan incomplete due to resource limits |
| `NOT_APPLICABLE` | Job failed/cancelled before scanning |

### Severity
| Value | Description |
|-------|-------------|
| `CRITICAL` | High-value secrets (API keys, tokens, private keys) |
| `HIGH` | Likely secrets with strong patterns |
| `MEDIUM` | Possible secrets, moderate confidence |
| `LOW` | Weak signals, high entropy only |
| `INFORMATIONAL` | Sensitive files, low risk |

### Presence
| Value | Description |
|-------|-------------|
| `CURRENT_HEAD` | Secret found only in current working tree |
| `HISTORICAL_ONLY` | Secret found only in commit history |
| `BOTH_CURRENT_AND_HISTORICAL` | Secret found in both HEAD and history |

### DetectorCategory
| Value | Description |
|-------|-------------|
| `SECRET_KEY` | API keys, tokens, passwords |
| `IDENTIFIER` | Access key IDs, client IDs |
| `SENSITIVE_FILE` | Files that commonly contain secrets (.env, .pem, etc.) |
| `HIGH_ENTROPY` | High-entropy strings in assignment context |

### Confidence
| Value | Description |
|-------|-------------|
| `HIGH` | Vendor-specific pattern match |
| `MEDIUM` | Pattern with some ambiguity |
| `LOW` | Entropy heuristic only |

### ErrorCode
| Code | HTTP Status | Description |
|------|-------------|-------------|
| `ERR_INVALID_URL` | 400 | Invalid URL format |
| `ERR_REPO_NOT_FOUND` | 404 | Repository not found or private |
| `ERR_API_RATE_LIMITED` | 403 | GitHub REST API rate limit |
| `ERR_GIT_TRANSPORT_RATE_LIMITED` | 429 | Git transport rate limit |
| `ERR_SERVER_BUSY` | 429 | Max concurrent scans reached |
| `ERR_STORAGE_EXCEEDED` | 422 | Repository exceeds storage limit |
| `ERR_SCAN_TIMEOUT` | 408 | Scan exceeded 180s timeout |
| `ERR_SCAN_CANCELLED` | 200 | User cancelled scan |
| `ERR_INTERNAL_FAILURE` | 500 | Internal server error |
| `ERR_JOB_NOT_FOUND` | 404 | Job ID not found |
| `ERR_JOB_EXPIRED` | 410 | Job expired (60 min retention) |

---

## Example Workflow

```bash
# 1. Start a scan
curl -X POST http://localhost:8000/api/v1/scans \
  -H "Content-Type: application/json" \
  -d '{"repository_url": "https://github.com/octocat/Hello-World"}'

# Response: {"job_id": "abc-123", "status": "QUEUED", ...}

# 2. Poll for status
curl http://localhost:8000/api/v1/scans/abc-123

# Repeat until status is COMPLETED, FAILED, or CANCELLED

# 3. Optional: Cancel if taking too long
curl -X POST http://localhost:8000/api/v1/scans/abc-123/cancel
```

---

## Rate Limits
- Maximum 2 concurrent scans per server instance
- GitHub API rate limits apply (unauthenticated: 60 req/hr)
- No client-side rate limiting implemented

## CORS
- Development: All origins allowed (`*`)
- Production: Restricted to configured origins