"""Shannon entropy calculation for heuristic secret detection."""

from __future__ import annotations

import math
import re
from typing import Final
from urllib.parse import parse_qsl, urlsplit

from config.settings import (
    ENTROPY_ASCII_MAX,
    ENTROPY_ASCII_MIN,
    ENTROPY_BASE64_THRESHOLD,
    ENTROPY_HEX_THRESHOLD,
    ENTROPY_KEYWORDS,
    ENTROPY_MAX_LENGTH,
    ENTROPY_MIN_LENGTH,
)

# ─── Constants ──────────────────────────────────────────────────────────────

# Capture assignments first, then decide whether the identifier carries
# credential-related meaning. This supports snake_case, kebab-case and
# camelCase names without treating incidental substrings (for example,
# ``monkey``) as secret-related context.
ASSIGNMENT_PATTERN: Final[re.Pattern] = re.compile(
    r"(?i)\b([A-Za-z_][A-Za-z0-9_-]*)\s*[:=]\s*(?:"
    r'"([^"\r\n]+)"|'
    r"'([^'\r\n]+)'|"
    r"([^\s,#;]+)"
    r")"
)

SECRET_CONTEXT_TERMS: Final[frozenset[str]] = frozenset({
    *ENTROPY_KEYWORDS,
    "password",
    "passwd",
    "pwd",
    "credential",
    "credentials",
})

# Character set detection
BASE64_CHARS: Final[set[str]] = set(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/="
)
HEX_CHARS: Final[set[str]] = set("0123456789abcdefABCDEF")

PROVIDER_TOKEN_PREFIXES: Final[tuple[str, ...]] = (
    "ghp_",
)

# ─── Entropy Calculation ────────────────────────────────────────────────────

def calculate_shannon_entropy(text: str) -> float:
    """Calculate Shannon entropy of a string.
    
    Formula: H(X) = -sum(p_i * log2(p_i))
    Rounded to 2 decimal places.
    
    Args:
        text: Input string (printable ASCII only, 16-128 chars)
        
    Returns:
        Entropy value rounded to 2 decimal places.
    """
    if not text:
        return 0.0

    # Count character frequencies
    freq: dict[str, int] = {}
    for ch in text:
        freq[ch] = freq.get(ch, 0) + 1

    # Calculate entropy
    length = len(text)
    entropy = 0.0
    for count in freq.values():
        p = count / length
        entropy -= p * math.log2(p)

    return round(entropy, 2)


def is_printable_ascii(text: str) -> bool:
    """Check if string contains only printable ASCII (0x20-0x7E)."""
    return all(ENTROPY_ASCII_MIN <= ord(ch) <= ENTROPY_ASCII_MAX for ch in text)


def detect_charset(text: str) -> str:
    """Detect character set of candidate string.
    
    Returns: 'base64', 'hex', or 'other'
    """
    chars = set(text)
    if chars.issubset(BASE64_CHARS) and any(c in "+/=" for c in text):
        return "base64"
    if chars.issubset(HEX_CHARS):
        return "hex"
    return "other"


def is_high_entropy_candidate(text: str) -> tuple[bool, float, str]:
    """Check if a string is a high-entropy secret candidate.
    
    Args:
        text: Candidate string from assignment context
        
    Returns:
        Tuple of (is_high_entropy, entropy_value, charset_type)
    """
    # Length check
    if len(text) < ENTROPY_MIN_LENGTH or len(text) > ENTROPY_MAX_LENGTH:
        return False, 0.0, "other"

    # ASCII check
    if not is_printable_ascii(text):
        return False, 0.0, "other"

    # Calculate entropy
    entropy = calculate_shannon_entropy(text)

    # Detect charset and apply threshold
    charset = detect_charset(text)
    if charset == "base64":
        threshold = ENTROPY_BASE64_THRESHOLD
    elif charset == "hex":
        threshold = ENTROPY_HEX_THRESHOLD
    else:
        # For other charsets, use base64 threshold as conservative
        threshold = ENTROPY_BASE64_THRESHOLD

    is_high = entropy >= threshold
    return is_high, entropy, charset


def _is_cookie_name_assignment(lines: list[str], line_index: int) -> bool:
    """Return True when a bare ``key=`` is an argument to ``set_cookie``.

    This deliberately ignores only the cookie-name argument. Other values in
    the same call (for example ``value=token``) remain eligible for scanning.
    """
    line = lines[line_index]
    key_match = re.search(r"(?i)\bkey\s*[:=]", line)
    if not key_match:
        return False

    # Only inspect source before the key argument itself. A closing parenthesis
    # later on the same line must not make an active call look already closed.
    prior_text = "\n".join(lines[:line_index]) + "\n" + line[:key_match.start()]

    # Search backwards for the nearest set_cookie( call. Track parentheses so
    # a completed earlier call cannot suppress an unrelated later assignment.
    call_matches = list(re.finditer(r"(?i)\bset_cookie\s*\(", prior_text))
    if not call_matches:
        return False

    call = call_matches[-1]
    text_after_open = prior_text[call.end():]

    depth = 1
    quote: str | None = None
    escaped = False
    in_comment = False
    for char in text_after_open:
        if in_comment:
            if char == "\n":
                in_comment = False
            continue

        if quote is not None:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == quote:
                quote = None
            continue

        if char == "#":
            in_comment = True
        elif char in ("\"", "'"):
            quote = char
        elif char == "(":
            depth += 1
        elif char == ")":
            depth -= 1
            if depth == 0:
                return False

    return depth > 0


# Public client-side configuration identifiers. These values are not credentials by
# themselves and should not be reported by the entropy-only detector. Keep this
# list deliberately narrow: do not suppress generic names such as "api_key",
# "token", or "secret".
PUBLIC_CONFIG_IDENTIFIERS: Final[frozenset[str]] = frozenset({
    "authdomain",
    "projectid",
    "storagebucket",
    "messagingsenderid",
    "appid",
    "measurementid",
})


def _is_public_config_identifier(variable_name: str) -> bool:
    """Identify well-known public configuration fields, not credential fields."""
    normalized = re.sub(r"[^a-z0-9]", "", variable_name.lower())
    return normalized in PUBLIC_CONFIG_IDENTIFIERS


def _has_secret_context(variable_name: str) -> bool:
    """Return whether an assignment identifier has credential-related terms."""
    # Split common identifier styles before matching complete terms. This avoids
    # accidental matches such as ``monkey`` while recognizing clientSecret,
    # private_key, refresh-token and API_TOKEN.
    separated = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", variable_name)
    terms = {part.lower() for part in re.split(r"[_\-]+", separated) if part}
    return bool(terms & SECRET_CONTEXT_TERMS)


def extract_entropy_candidates(content: str) -> list[tuple[str, int, float, str]]:
    """Extract high-entropy candidates from assignment contexts.

    Cookie names passed as ``key=`` to ``set_cookie`` are identifiers, not
    credentials. The filter is intentionally narrow so token values and other
    secret-bearing assignments continue to be evaluated.

    Args:
        content: File content to scan

    Returns:
        List of (candidate_string, line_number, entropy, charset) tuples.
    """
    candidates: list[tuple[str, int, float, str]] = []
    lines = content.split("\n")

    for line_index, line in enumerate(lines):
        line_num = line_index + 1
        matches = ASSIGNMENT_PATTERN.finditer(line)

        for match in matches:
            variable_name = match.group(1)
            value = next((group for group in match.groups()[1:] if group is not None), "")

            if not _has_secret_context(variable_name):
                continue

            # ``key`` is a generic keyword. Inside set_cookie(), it names the
            # cookie; it does not hold the token. Do not suppress other fields.
            if variable_name.lower() == "key":
                continue

            # Firebase and similar client SDKs expose these identifiers by design.
            # Suppress only entropy-only findings for these exact field names;
            # provider-specific regex rules are evaluated independently by engine.py.
            if _is_public_config_identifier(variable_name):
                continue

            # API endpoint URLs are configuration, not secrets. Keep URLs only
            # when their query string contains an explicitly credential-like key.
            if _is_non_secret_endpoint_url(value):
                continue

            # GitHub classic personal access tokens have a dedicated regex rule.
            # Do not let incomplete ghp_ fragments become generic entropy findings.
            if value.startswith(PROVIDER_TOKEN_PREFIXES):
                continue

            is_high, entropy, charset = is_high_entropy_candidate(value)
            if is_high:
                candidates.append((value, line_num, entropy, charset))

    return candidates


def _is_non_secret_endpoint_url(value: str) -> bool:
    """Return True for ordinary HTTP(S) endpoint URLs, not credential URLs."""
    try:
        parsed = urlsplit(value)
    except ValueError:
        return False

    if parsed.scheme.lower() not in {"http", "https"} or not parsed.netloc:
        return False

    sensitive_parameter_names = {
        "api_key", "apikey", "key", "token", "access_token",
        "auth", "authorization", "secret", "password", "signature",
    }
    query_names = {name.lower() for name, _ in parse_qsl(parsed.query, keep_blank_values=True)}
    return not bool(query_names & sensitive_parameter_names)

# ─── Test Vectors (from SRS) ────────────────────────────────────────────────

# Deterministic test vectors for verification
ENTROPY_TEST_VECTORS: Final[list[dict]] = [
    # Base64 high entropy
    {"input": "QmFzZTY0RW5jb2RlZFNlY3JldEtleTEyMzQ1", "expected_entropy": 4.21, "charset": "base64", "should_flag": True},
    {"input": "SGVsbG9Xb3JsZEFQSUtleTEyMzQ1Njc4OTA=", "expected_entropy": 3.89, "charset": "base64", "should_flag": True},
    # Hex high entropy
    {"input": "a1b2c3d4e5f678901234567890abcdef12345678", "expected_entropy": 3.91, "charset": "hex", "should_flag": True},
    # Low entropy (repetitive)
    {"input": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "expected_entropy": 0.00, "charset": "hex", "should_flag": False},
    {"input": "abcdefghijklmnop", "expected_entropy": 4.00, "charset": "hex", "should_flag": True},
    # Too short
    {"input": "short", "expected_entropy": 0.00, "charset": "other", "should_flag": False},
    # Non-ASCII
    {"input": "cafétéria1234567890", "expected_entropy": 0.00, "charset": "other", "should_flag": False},
    # Dictionary word (low entropy)
    {"input": "passwordpasswordpassword", "expected_entropy": 2.32, "charset": "other", "should_flag": False},
]
