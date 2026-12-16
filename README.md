# SecretSentry

**SecretSentry** is a web-based Git repository security scanner that helps developers identify potential secrets accidentally committed to public GitHub repositories.

It scans both the repository's current files and its available Git commit history. This matters because removing a credential from the latest version of a file does not remove it from earlier commits.

> **Important:** SecretSentry is a detection and reporting aid. A finding is a potential exposure that must be reviewed. The tool does not prove that a credential is active, guarantee detection of every secret, or automatically revoke or rotate credentials.

## Features

- **Current-state scanning:** examines eligible files in the repository's current `HEAD`.
- **Git-history scanning:** inspects historical commits for potential secrets that may have been removed from current files.
- **Pattern-based detection:** uses modular regular-expression rules for supported credential and secret formats.
- **Entropy analysis:** identifies additional high-entropy strings that may represent credentials and are not covered by a specific pattern.
- **Finding classification:** organizes potential findings using severity, confidence, and presence information.
- **Secret masking:** masks sensitive values in findings and user-facing output.
- **Deduplication:** uses HMAC-based fingerprints to recognize repeated detections and group occurrences.
- **Scan job management:** tracks scan progress and supports cancellation.
- **Reports:** presents findings in the web interface and supports report export in JSON and Markdown formats.
- **Resource and cleanup controls:** uses bounded scan execution, temporary working directories, and cleanup handling.
- **Automated tests:** includes unit and integration tests using Pytest.

## How it works

1. The user submits a public GitHub repository URL.
2. The backend validates the URL and creates a scan job.
3. Git command-line operations retrieve the repository into a temporary working directory.
4. SecretSentry scans eligible files in the current `HEAD`.
5. It inspects available Git history for potential secrets in earlier commits.
6. The detection engine applies configured patterns and entropy analysis.
7. Findings are classified, masked, and fingerprinted to reduce duplicate results.
8. The scan report is made available through the API and frontend.
9. The developer reviews each finding and decides on the appropriate remediation.

## Technology stack

| Component | Technology |
|---|---|
| Backend language | Python 3.12 |
| Backend framework | FastAPI |
| ASGI server | Uvicorn |
| Data validation | Pydantic |
| Frontend | HTML5, CSS3, Vanilla JavaScript (ES modules) |
| Git integration | Git CLI through Python subprocess operations |
| Detection | Modular regular expressions and entropy analysis |
| Deduplication | HMAC-based fingerprinting |
| Job management | In-memory job manager |
| Testing | Pytest, HTTPX, and pytest-asyncio |

## Project structure

The project is organized around a FastAPI backend, a static frontend, and automated tests. The main areas are:

```text
SecretSentry/
├── backend/
│   ├── app/
│   │   ├── api/          # REST API routes and schemas
│   │   ├── core/         # Git operations, job management, cleanup
│   │   ├── detection/    # Rules, entropy, masking, classification, deduplication
│   │   ├── services/     # Scan orchestration
│   │   └── utils/        # URL validation and subprocess/security utilities
│   ├── config/           # Application settings
│   ├── tests/            # Unit and integration tests
│   └── pyproject.toml    # Python project and dependency configuration
└── frontend/
    ├── index.html
    ├── styles.css
    └── js/               # Frontend application and supporting modules
```

Some module names or locations may differ slightly as the codebase evolves; the directory tree above shows the main architectural areas.

## Requirements

- Windows, macOS, or Linux
- Python 3.12 (the project targets Python 3.11 or later)
- Git installed and available on your system `PATH`
- Internet access to retrieve public GitHub repositories

Check that Python and Git are available:

```bash
python --version
git --version
```

## Setup and run

The commands below use Windows PowerShell. Run the backend commands from the `backend` directory.

### 1. Get the project

```bash
git clone <YOUR_REPOSITORY_URL>
cd SecretSentry
```

If you already have the project locally, open its project directory instead.

### 2. Create and activate a virtual environment

```powershell
cd backend
py -3.12 -m venv .venv
.\.venv\Scripts\Activate.ps1
```

If PowerShell blocks activation, use this for the current terminal session:

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.\.venv\Scripts\Activate.ps1
```

### 3. Install dependencies

```powershell
python -m pip install --upgrade pip
python -m pip install -e .
```

### 4. Start the application

```powershell
python -m uvicorn app.main:app --reload --host 127.0.0.1 --port 8000
```

Open the application:

- **Web interface:** http://127.0.0.1:8000/
- **API documentation:** http://127.0.0.1:8000/docs
- **Health check:** http://127.0.0.1:8000/health

The FastAPI application is configured to serve the frontend assets. If you choose to serve the frontend separately during development, use a second terminal from the project root:

```powershell
python -m http.server 5500 --directory frontend
```

Then open http://127.0.0.1:5500/. The frontend API client must be configured for the backend at `http://127.0.0.1:8000` when using this separate-server mode.

## Running tests

Run tests from the `backend` directory with the virtual environment activated:

```powershell
python -m pytest
```

For more detailed output:

```powershell
python -m pytest -v
```

To run a specific test directory:

```powershell
python -m pytest tests/unit -v
python -m pytest tests/integration -v
```

## API overview

The application exposes REST endpoints for scan creation, status retrieval, cancellation, reporting, settings, and health checks. The primary scan workflow uses:

| Method | Endpoint | Purpose |
|---|---|---|
| `POST` | `/api/v1/scans` | Submit a repository URL and create a scan job |
| `GET` | `/api/v1/scans` | List available scan jobs |
| `GET` | `/api/v1/scans/{job_id}` | Retrieve scan status, progress, and results |
| `POST` | `/api/v1/scans/{job_id}/cancel` | Request cancellation of a scan |
| `GET` | `/api/v1/scans/{job_id}/export?format=json` | Export a JSON report |
| `GET` | `/api/v1/scans/{job_id}/export?format=markdown` | Export a Markdown report |
| `GET` | `/api/v1/settings` | Retrieve application settings exposed by the API |
| `GET` | `/health` | Check application health |

For the authoritative request and response schemas, use the interactive API documentation at `/docs`.

## Security and responsible use

- Only scan repositories you are authorized to assess.
- Treat every finding as a candidate that requires verification.
- Do not copy detected credentials into issue trackers, chat messages, or public reports.
- If a real credential has been exposed, revoke or rotate it through the relevant provider and investigate its use. Removing it from the latest commit alone may not remove it from Git history.
- Keep the application and its dependencies updated.
- Do not expose the development server publicly without an appropriate deployment and security review.

## Scope and limitations

- The initial project scope focuses on public GitHub repositories.
- Detection is based on configured patterns and entropy heuristics; false positives and false negatives are possible.
- Entropy analysis can identify suspicious strings, but high entropy alone does not prove that a string is a credential.
- A finding does not establish whether a credential is valid, active, or exploitable.
- Historical scanning depends on the repository history that can be retrieved and processed within configured limits.
- Scan job metadata is held in memory. It is not a persistent job database, so job history should not be assumed to survive an application restart.
- SecretSentry does not automatically revoke, rotate, or invalidate credentials.

## Future enhancements

Potential areas for future development include authenticated private-repository scanning, additional detection rules, CI/CD integration, notifications, persistent scan history, and integrations that assist with credential remediation.

## Contributing

Contributions and improvements are welcome. Before submitting a change:

1. Keep changes focused and consistent with the existing architecture.
2. Add or update tests for changed behavior.
3. Run the relevant tests and the full test suite.
4. Never commit real credentials, tokens, private keys, or other sensitive data.

## License

No license is specified here. Add a `LICENSE` file and update this section before distributing the project as open-source software.
