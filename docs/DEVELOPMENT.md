# SecretSentry Development Guide

## Getting Started

### Prerequisites
- Python 3.12+
- Git (in PATH)
- uv or pip

### Setup

```bash
# Clone and enter
git clone <repo-url>
cd SecretSentry

# Create virtual environment
python -m venv .venv
source .venv/bin/activate  # Windows: .venv\Scripts\activate

# Install with dev dependencies
pip install -e ".[dev]"
# or: uv pip install -e ".[dev]"

# Copy config
cp .env.example .env

# Run tests
python -m pytest tests/ -v
```

## Project Structure

```
SecretSentry/
├── app/
│   ├── api/           # FastAPI routes & schemas
│   ├── core/          # Git ops, job manager, cleanup, storage monitor
│   ├── detection/     # Engine, rules, entropy, masking, dedup, classification
│   ├── services/      # Business logic (scan service)
│   └── utils/         # Security utilities
├── config/
│   └── settings.py    # All configuration & constants
├── frontend/
│   ├── components/    # Reusable UI renderers
│   ├── services/      # API client, state management
│   ├── js/            # App controller & utils
│   └── css/           # Stylesheets
├── tests/
│   ├── unit/          # Unit tests
│   └── integration/   # Integration tests
├── docs/              # Documentation
└── scripts/           # Dev utilities
```

## Running the Application

### Development Server
```bash
# Auto-reload on changes
python -m app.main
# or
uvicorn app.main:app --reload --host 127.0.0.1 --port 8000
```

### Production Server
```bash
uvicorn app.main:app --host 0.0.0.0 --port 8000
```

Access:
- Web UI: http://127.0.0.1:8000
- API Docs: http://127.0.0.1:8000/api/docs
- Health: http://127.0.0.1:8000/healthz

## Testing

```bash
# All tests
python -m pytest tests/ -v

# Unit tests only
python -m pytest tests/unit/ -v

# Integration tests only
python -m pytest tests/integration/ -v

# With coverage
python -m pytest tests/ --cov=app --cov-report=term-missing

# Specific test file
python -m pytest tests/integration/test_scan_workflow.py::TestDetectionEngine::test_deduplication -v
```

### Test Fixtures
Test repositories are created dynamically in `tests/fixtures/` using git. No external network access required for tests.

## Code Quality

### Linting & Formatting
```bash
# Format (ruff)
ruff format .

# Lint (ruff)
ruff check .

# Type check (mypy)
mypy app/
```

### Pre-commit Hooks
```bash
# Install
pip install pre-commit
pre-commit install
```

## Adding Detection Rules

### 1. Add Rule to `app/detection/rules.py`

```python
DetectionRule(
    rule_id="SEC-RULE-NEWSVC-001",
    name="NewService API Key",
    pattern=re.compile(
        r"(?i)(?:newsvc[_\-]?api[_\-]?key|newsvc[_\-]?key)[\"'\s:=]+([A-Za-z0-9_\-]{32,})"
    ),
    severity=Severity.CRITICAL,
    confidence=Confidence.HIGH,
    category=DetectorCategory.SECRET_KEY,
    description="NewService API key",
)
```

### 2. Rule ID Convention
`SEC-RULE-{VENDOR}-{NNN}` where:
- VENDOR: Short uppercase name (GITHUB, SLACK, STRIPE, AWS, etc.)
- NNN: 3-digit sequence number

### 3. Test Your Rule
```bash
# Quick test
python -c "
from app.detection.engine import DetectionEngine, scan_content
from datetime import datetime, UTC
engine = DetectionEngine()
result = scan_content('NEWSVC_API_KEY=abc123...', '.env', 'HEAD', 'HEAD', 'HEAD', datetime.now(), False, engine=engine)
print(result)
"
```

## Frontend Development

### Structure
- `index.html` - Single HTML file with all screens
- `css/styles.css` - All styles (CSS custom properties)
- `js/app.js` - Main controller (ES6 modules)
- `js/utils.js` - Shared utilities
- `components/ui.js` - Reusable renderers
- `services/api.js` - API client
- `services/state.js` - State management

### Adding a UI Component
1. Add render function to `components/ui.js`
2. Import in `js/app.js`
3. Use in screen handler

### CSS Conventions
- Custom properties: `--color-*`, `--space-*`, `--radius-*`
- BEM-like classes: `.finding-card`, `.finding-card__header`
- State modifiers: `.finding-card--expanded`, `.btn--primary`

## Backend Development

### Adding a Service
1. Create `app/services/your_service.py`
2. Export from `app/services/__init__.py`
3. Import in routes or other services

### Adding an API Endpoint
1. Add Pydantic models to `app/api/schemas.py`
2. Add route handler to `app/api/routes.py`
3. Register in router (already included)

### Database/Storage
Currently uses in-memory job storage. To add persistence:
1. Create storage abstraction in `app/core/storage.py`
2. Implement in-memory and persistent backends
3. Inject via dependency injection

## Debugging

### Logs
```bash
# Debug level logs
APP_DEBUG=true python -m app.main
```

### Common Issues

| Issue | Solution |
|-------|----------|
| Git not found | Install Git, ensure in PATH |
| Clone fails | Check network, repo is public |
| Timeout | Increase `SCAN_TIMEOUT_SECONDS` |
| Memory | Reduce `MAX_HEAD_FILES`, `MAX_COMMITS` |

### VS Code Debug Config
```json
{
  "type": "python",
  "request": "launch",
  "name": "SecretSentry",
  "module": "app.main",
  "env": {"APP_DEBUG": "true"},
  "console": "integratedTerminal"
}
```

## Contributing

1. Fork the repository
2. Create feature branch: `git checkout -b feature/name`
3. Make changes with tests
4. Run full test suite: `python -m pytest tests/ -v`
5. Ensure linting passes: `ruff check . && mypy app/`
6. Submit PR with description

## Architecture Decisions

### Why No Database?
- Simplicity for educational project
- In-memory with retention cleaner is sufficient
- Easy to swap later with abstract interface

### Why Subprocess Git?
- No GitPython dependency
- Full control over environment sanitization
- Matches security requirements (no shell, no hooks)

### Why Vanilla JS?
- No build step required
- Lightweight, fast loading
- Educational value - understand fundamentals

## Performance Tuning

### Scan Speed
- Reduce `MAX_COMMITS` for faster history scans
- Reduce `MAX_HEAD_FILES` for faster HEAD scans
- Increase `GIT_CLONE_DEPTH` for larger repos

### Memory
- `MAX_BLOB_SIZE_BYTES` limits per-file memory
- `SCRATCH_STORAGE_THRESHOLD_BYTES` monitors total

### Concurrency
- `MAX_CONCURRENT_SCANS` limits parallel jobs
- Each scan runs in own asyncio task

## Release Checklist

- [ ] All tests pass
- [ ] Linting clean
- [ ] Type checking clean
- [ ] Version bumped
- [ ] Changelog updated
- [ ] Documentation updated