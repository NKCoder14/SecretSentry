# SecretSentry Configuration

All configuration is managed through environment variables loaded via Pydantic Settings. Create a `.env` file from the example:

```bash
cp .env.example .env
```

## Application Settings

| Variable | Type | Default | Description |
|----------|------|---------|-------------|
| `APP_HOST` | string | `127.0.0.1` | Server bind address |
| `APP_PORT` | integer | `8000` | Server port |
| `APP_DEBUG` | boolean | `true` | Enable debug mode (auto-reload, verbose logging, permissive CORS) |
| `SECRET_KEY` | string | `""` | Secret key for session/crypto (required in production) |

## Scan Limits

All limits use exact binary values (IEC units):
- 1 MiB = 1,048,576 bytes
- 100 MiB = 104,857,600 bytes
- 150 MiB = 157,286,400 bytes

| Variable | Type | Default | Description |
|----------|------|---------|-------------|
| `SCAN_TIMEOUT_SECONDS` | integer | `180` | Hard timeout per scan job |
| `MAX_CONCURRENT_SCANS` | integer | `2` | Maximum simultaneous active scans |
| `MAX_COMMITS` | integer | `500` | Maximum commits to traverse in history |
| `MAX_HEAD_FILES` | integer | `2000` | Maximum files to scan in HEAD |
| `MAX_BLOB_SIZE_BYTES` | integer | `1048576` | Maximum blob size (1 MiB) |
| `MAX_HISTORICAL_BLOCKS` | integer | `2000` | Maximum historical diff blocks |
| `MAX_HISTORICAL_DIFF_BYTES` | integer | `104857600` | Cumulative historical diff limit (100 MiB) |
| `SCRATCH_STORAGE_THRESHOLD_BYTES` | integer | `157286400` | Monitored scratch storage threshold (150 MiB) |
| `SCRATCH_MONITOR_INTERVAL_MS` | integer | `500` | Storage monitor polling interval |
| `REPORT_RETENTION_SECONDS` | integer | `3600` | Job retention period (60 minutes) |

## Git Configuration

| Variable | Type | Default | Description |
|----------|------|---------|-------------|
| `GIT_CLONE_DEPTH` | integer | `500` | Clone depth (matches max commits) |
| `GIT_ALLOW_PROTOCOL` | string | `https` | Git protocol restriction |

## Detection Tuning

| Variable | Type | Default | Description |
|----------|------|---------|-------------|
| `ENTROPY_MIN_LENGTH` | integer | `16` | Minimum length for entropy analysis |
| `ENTROPY_MAX_LENGTH` | integer | `128` | Maximum length for entropy analysis |
| `ENTROPY_BASE64_THRESHOLD` | float | `3.20` | Base64 entropy threshold (bits/char) |
| `ENTROPY_HEX_THRESHOLD` | float | `3.00` | Hex entropy threshold (bits/char) |

## Environment File Example

```env
# Application
APP_HOST=127.0.0.1
APP_PORT=8000
APP_DEBUG=true
SECRET_KEY=your-secure-random-key-here

# Scan Limits
SCAN_TIMEOUT_SECONDS=180
MAX_CONCURRENT_SCANS=2
MAX_COMMITS=500
MAX_HEAD_FILES=2000
MAX_BLOB_SIZE_BYTES=1048576
MAX_HISTORICAL_BLOCKS=2000
MAX_HISTORICAL_DIFF_BYTES=104857600
SCRATCH_STORAGE_THRESHOLD_BYTES=157286400
SCRATCH_MONITOR_INTERVAL_MS=500
REPORT_RETENTION_SECONDS=3600

# Git
GIT_CLONE_DEPTH=500
GIT_ALLOW_PROTOCOL=https
```

## Startup Validation

The application validates required configuration at startup:

1. **Required**: `SECRET_KEY` must be set in production (`APP_DEBUG=false`)
2. **Git**: `git` must be available in PATH
3. **Temp Directory**: System temp directory must be writable

Invalid configuration will cause startup failure with descriptive error messages.

## Production Considerations

1. **Set `APP_DEBUG=false`** - Disables auto-reload, restricts CORS, reduces logging
2. **Generate strong `SECRET_KEY`** - Use `openssl rand -hex 32`
3. **Adjust limits** based on available resources
4. **Configure reverse proxy** (nginx, Cloudflare) for TLS termination
5. **Set up monitoring** for `/healthz` endpoint
6. **Review retention** - Default 60 minutes; adjust for compliance needs

## Docker Environment

When running in Docker, ensure:

```dockerfile
ENV APP_HOST=0.0.0.0
ENV APP_DEBUG=false
ENV SECRET_KEY=<generated-secret>
# Temp directory must be writable
VOLUME /tmp
```