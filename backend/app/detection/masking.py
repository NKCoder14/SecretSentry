"""Unified masking policy for secret values."""

from __future__ import annotations

import re
from typing import Final

from config.settings import (
    MASK_ASTERISKS,
    MASK_MIN_LENGTH_FOR_PARTIAL,
    MASK_PRESERVE_PREFIX,
    MASK_PRESERVE_SUFFIX,
    PRIVATE_KEY_FOOTER,
    PRIVATE_KEY_HEADER,
    PRIVATE_KEY_MASKED_PLACEHOLDER,
)

# ─── Masking Functions ──────────────────────────────────────────────────────

def mask_secret(value: str) -> str:
    """Apply unified masking policy to a secret value.
    
    Policy:
    - Length >= 8: preserve first 4 and last 3 chars, mask middle with 8 asterisks
    - Length < 8: mask all with 8 asterisks
    - Private keys: preserve header/footer only
    
    Args:
        value: Raw secret value
        
    Returns:
        Masked representation
    """
    if not value:
        return MASK_ASTERISKS

    # Check for private key blocks
    if PRIVATE_KEY_HEADER in value and PRIVATE_KEY_FOOTER in value:
        return mask_private_key(value)

    # Standard masking
    if len(value) >= MASK_MIN_LENGTH_FOR_PARTIAL:
        prefix = value[:MASK_PRESERVE_PREFIX]
        suffix = value[-MASK_PRESERVE_SUFFIX:]
        return f"{prefix}{MASK_ASTERISKS}{suffix}"
    return MASK_ASTERISKS


def mask_private_key(value: str) -> str:
    """Mask a private key block, preserving only headers/footers."""
    lines = value.split("\n")
    masked_lines = []
    in_key = False

    for line in lines:
        if line.strip().startswith(PRIVATE_KEY_HEADER):
            in_key = True
            masked_lines.append(line.rstrip())
            continue
        if line.strip().startswith(PRIVATE_KEY_FOOTER):
            in_key = False
            masked_lines.append(line.rstrip())
            continue

        if in_key:
            # Replace key material with placeholder (only once)
            if PRIVATE_KEY_MASKED_PLACEHOLDER not in "\n".join(masked_lines):
                masked_lines.append(PRIVATE_KEY_MASKED_PLACEHOLDER)
        else:
            masked_lines.append(line)

    return "\n".join(masked_lines)


def mask_context_lines(lines: list[str], secrets: list[str]) -> list[str]:
    """Mask all occurrences of secrets in context lines.
    
    Args:
        lines: List of context lines
        secrets: List of raw secret values to mask
        
    Returns:
        List of lines with secrets masked
    """
    if not secrets:
        return lines

    # Create masked versions
    masked_map = {secret: mask_secret(secret) for secret in secrets}

    masked_lines = []
    for line in lines:
        masked_line = line
        # Sort by length descending to handle overlapping secrets
        for secret in sorted(secrets, key=len, reverse=True):
            masked = masked_map[secret]
            masked_line = masked_line.replace(secret, masked)
        masked_lines.append(masked_line)

    return masked_lines


def extract_secrets_from_line(line: str, rules: list) -> list[str]:
    """Extract all secret values from a line using detection rules.
    
    Used for masking multiple secrets on the same line.
    """
    from app.detection.rules import ALL_RULES

    secrets = []
    for rule in ALL_RULES:
        matches = rule.pattern.findall(line)
        for match in matches:
            if isinstance(match, tuple):
                # Get the capture group (usually group 1)
                for group in match:
                    if group and len(group) >= 8:  # Reasonable secret length
                        secrets.append(group)
            elif match and len(match) >= 8:
                secrets.append(match)

    return secrets


# ─── Private Key Detection ──────────────────────────────────────────────────

PRIVATE_KEY_PATTERN: Final[re.Pattern] = re.compile(
    r"-----BEGIN (?:.*?)PRIVATE KEY-----[\s\S]*?-----END (?:.*?)PRIVATE KEY-----",
    re.MULTILINE
)


def find_private_keys(text: str) -> list[tuple[int, int, str]]:
    """Find private key blocks in text.
    
    Returns list of (start, end, key_text) tuples.
    """
    matches = []
    for match in PRIVATE_KEY_PATTERN.finditer(text):
        matches.append((match.start(), match.end(), match.group()))
    return matches
