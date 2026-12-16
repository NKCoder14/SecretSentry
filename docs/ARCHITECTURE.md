# SecretSentry Architecture

## Overview

SecretSentry follows a modular, layered architecture with clear separation of concerns:

```
┌─────────────────────────────────────────────────────────────┐
│                      Frontend (Vanilla JS)                  │
│  components/   services/   js/   css/   index.html          │
└───────────────────────────┬─────────────────────────────────┘
                            │ HTTP/JSON
┌───────────────────────────▼─────────────────────────────────┐
│                    FastAPI Backend                           │
│  ┌──────────┐  ┌──────────┐  ┌──────────┐  ┌──────────┐    │
│  │  API     │  │ Services │  │  Core    │  │Detection │    │
│  │ Routes   │──│ ScanSvc  │──│Git/Job/  │──│ Engine   │    │
│  │ Schemas  │  │          │  │ Cleanup  │  │ Rules    │    │
│  └──────────┘  └──────────┘  └──────────┘  └──────────┘    │
└─────────────────────────────────────────────────────────────┘
```

## Backend Modules

### `app/api/` - API Layer
- **`routes.py`**: REST endpoints (`POST /scans`, `GET /scans/{id}`, `POST /scans/{id}/cancel`, `GET /healthz`)
- **`schemas.py`**: Pydantic models for request/response validation
- Thin controllers - delegate to services

### `app/services/` - Business Logic
- **`scan_service.py`**: Complete scan orchestration (validate → clone → scan HEAD → scan history → report)

### `app/core/` - Core Infrastructure
- **`git_ops.py`**: Secure git subprocess operations (clone, ls-files, log -p, ls-remote)
- **`job_manager.py`**: In-memory job store with CAS state machine and retention cleaner
- **`cleanup.py`**: Scratch directory context manager with guaranteed cleanup
- **`storage_monitor.py`**: Background storage monitoring with threshold alerts
- **`scanner.py`**: Thin entry point delegating to `services.scan_service`

### `app/detection/` - Detection Engine
- **`engine.py`**: Main detection orchestrator, content/file scanning, deduplication
- **`rules.py`**: Vendor-specific regex rules (GitHub, Slack, Stripe, AWS, private keys)
- **`entropy.py`**: Shannon entropy calculation and candidate extraction
- **`masking.py`**: Unified masking policy (prefix/suffix preservation)
- **`deduplication.py`**: HMAC-SHA256 fingerprinting with ephemeral salt
- **`classification.py`**: Severity/confidence/presence classification

### `app/utils/` - Shared Utilities
- **`security.py`**: URL validation, git env sanitization, subprocess execution, XSS protection

### `config/` - Configuration
- **`settings.py`**: Pydantic Settings with all constants, enums, limits, patterns

## Frontend Modules

### `frontend/services/`
- **`api.js`**: Centralized API communication
- **`state.js`**: Single source of truth for application state

### `frontend/components/`
- **`ui.js`**: Reusable rendering functions (finding cards, summary bar, metrics, warnings)

### `frontend/js/`
- **`app.js`**: Main application controller, screen management, event handlers
- **`utils.js`**: Shared utilities (debounce, validation, formatting)

### `frontend/css/`
- **`styles.css`**: Complete stylesheet with CSS custom properties

## Data Flow

```
1. User submits GitHub URL
         │
         ▼
2. POST /api/v1/scans → validate URL → create Job (QUEUED)
         │
         ▼
3. Background: ScanService.run()
   ├─ verify_repository_accessible (git ls-remote)
   ├─ clone_repository (git clone --depth=500)
   ├─ list_head_files (git ls-files)
   │   └─ For each file: scan_file() → DetectionEngine
   ├─ get_commit_log (git log --first-parent -m -p)
   │   └─ For each added line: scan_content() → DetectionEngine
   └─ DetectionEngine.dedup.get_findings() → deduplicated results
         │
         ▼
4. JobManager.complete_job() → COMPLETED with findings
         │
         ▼
5. Frontend polls GET /api/v1/scans/{id} → renders results
```

## State Machine

```
Job States (JobStatus):
  QUEUED → VALIDATING → CLONING → SCANNING_HEAD → SCANNING_HISTORY → COMPILING_REPORT → COMPLETED
                    ↘️ (cancel)                                           ↗️
                     → CANCELLED / FAILED (terminal)
```

## Detection Pipeline

```
Content Line
    │
    ▼
Placeholder Check (is_likely_placeholder)
    │
    ├─ YES → Skip
    │
    NO
    │
    ▼
Vendor Rules (priority order)
    │
    ├─ MATCH → Create InternalFinding (with raw_secret)
    │
    NO
    │
    ▼
Entropy Analysis (Shannon)
    │
    ├─ HIGH ENTROPY → Create InternalFinding (HIGH_ENTROPY)
    │
    NO
    │
    ▼
No Finding
```

## Deduplication

1. Each `InternalFinding` gets HMAC-SHA256 fingerprint: `HMAC(salt, normalized_secret)`
2. `DetectionEngine.dedup` maps fingerprint → finding
3. Same secret in HEAD and history → single finding with `BOTH_CURRENT_AND_HISTORICAL` presence
4. Salt is ephemeral per-job, cleared on completion

## Security Boundaries

| Boundary | Protection |
|----------|------------|
| Git Subprocess | `shell=False`, sanitized env, disabled hooks/credential helpers |
| URL Input | Strict canonical HTTPS GitHub regex, no credentials/params/fragments |
| File System | Scratch dirs under system temp, cleaned on exit, path traversal checks |
| Secret Handling | Raw secrets only in memory, never logged/stored, masked in all outputs |
| API | CORS restricted in prod, error messages sanitized, no stack traces |

## Concurrency & Limits

| Limit | Value | Enforced By |
|-------|-------|-------------|
| Max Concurrent Scans | 2 | JobManager active count |
| Scan Timeout | 180s | `asyncio.wait_for` |
| Max HEAD Files | 2,000 | `list_head_files` slice |
| Max Blob Size | 1 MiB | `get_file_content` check |
| Max History Commits | 500 | `git log --max-count` |
| Max History Blocks | 2,000 | Counter in `_scan_history` |
| Max History Diff Bytes | 100 MiB | Byte counter in `_scan_history` |
| Scratch Storage | 150 MiB monitored | `storage_monitor` 500ms polls |

## Extensibility Points

1. **New Detection Rules**: Add to `rules.py` DetectionRule list
2. **New Vendor Patterns**: Follow existing rule pattern with unique `SEC-RULE-XXX-NNN` ID
3. **New Export Formats**: Add to `schemas.py` ExportRequest and implement in routes
4. **Custom Severity/Confidence**: Extend enums in `settings.py`
5. **Frontend Components**: Add to `components/ui.js` and import in `app.js`