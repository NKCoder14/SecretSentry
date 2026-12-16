"""Main detection engine orchestrating rules, entropy, masking, and deduplication."""

from __future__ import annotations

import logging
import re
from datetime import datetime
from pathlib import Path
from typing import Any
from uuid import uuid4

from app.detection.classification import classify_finding, get_remediation_text
from app.detection.aws_credentials import assess_aws_credential
from app.detection.deduplication import DeduplicationEngine
from app.detection.entropy import extract_entropy_candidates
from app.detection.masking import mask_context_lines, mask_secret
from app.detection.rules import (
    RULE_PREFILTER_KEYWORDS,
    get_all_rules,
    is_placeholder_value,
)
from config.settings import (
    CONTEXT_LINES_AFTER,
    CONTEXT_LINES_BEFORE,
    PRIVATE_KEY_HEADER,
    DetectorCategory,
    Presence,
)

logger = logging.getLogger("secretsentry.detection")


# PEM private-key blocks must contain only key material and recognized PEM
# encryption headers between matching BEGIN/END markers. Without this check,
# the lazy private-key regex can join markers separated by unrelated file text.
_PEM_BEGIN_MARKER_RE = re.compile(
    r"-----BEGIN (?P<label>(?:[A-Z0-9]+ )*PRIVATE KEY)-----"
)
_PEM_END_MARKER_RE = re.compile(
    r"-----END (?P<label>(?:[A-Z0-9]+ )*PRIVATE KEY)-----"
)
_PEM_BASE64_LINE_RE = re.compile(r"[A-Za-z0-9+/]+={0,2}")
_PEM_PROC_TYPE_RE = re.compile(r"(?i)Proc-Type:\s*4,ENCRYPTED")
_PEM_DEK_INFO_RE = re.compile(r"(?i)DEK-Info:\s*[A-Z0-9-]+,[0-9A-F]+")


def _is_valid_pem_match(match: re.Match[str]) -> bool:
    """Return whether a private-key regex match is one structurally valid PEM block.

    The validator deliberately checks line structure rather than imposing a
    fixed block-size limit: legitimate private keys can have different lengths.
    Traditional encrypted PEM headers (Proc-Type and DEK-Info) are supported.
    """
    lines = match.group(0).splitlines()
    if len(lines) < 3:
        return False

    begin_match = _PEM_BEGIN_MARKER_RE.fullmatch(lines[0].strip())
    end_match = _PEM_END_MARKER_RE.fullmatch(lines[-1].strip())
    if not begin_match or not end_match:
        return False

    if begin_match.group("label") != end_match.group("label"):
        return False

    saw_key_material = False
    saw_proc_type = False
    saw_dek_info = False
    body_started = False

    for raw_line in lines[1:-1]:
        line = raw_line.strip()
        if not line:
            continue

        if _PEM_PROC_TYPE_RE.fullmatch(line):
            if body_started or saw_proc_type or saw_dek_info:
                return False
            saw_proc_type = True
            continue

        if _PEM_DEK_INFO_RE.fullmatch(line):
            if body_started or saw_dek_info or not saw_proc_type:
                return False
            saw_dek_info = True
            continue

        if _PEM_BASE64_LINE_RE.fullmatch(line):
            body_started = True
            saw_key_material = True
            continue

        # Comments, source code, unrelated text, and unexpected PEM metadata
        # must not be allowed to bridge distant BEGIN/END fragments.
        return False

    # Traditional encrypted PEM has both metadata fields; PKCS#8 encrypted
    # PEM uses an ENCRYPTED PRIVATE KEY label and base64 body without them.
    if saw_proc_type != saw_dek_info:
        return False

    return saw_key_material


def _is_public_firebase_config_match(content: str, match_start: int) -> bool:
    """Identify apiKey matches inside a recognizable public Firebase config."""
    declarations = list(re.finditer(
        r"(?i)\bfirebaseConfig\s*[:=]\s*\{",
        content[:match_start],
    ))
    if not declarations:
        return False

    declaration = declarations[-1]
    opening_brace = content.find("{", declaration.start(), declaration.end())
    if opening_brace < 0:
        return False

    # Find the matching closing brace and confirm the match is inside it.
    depth = 0
    closing_brace = None
    for index in range(opening_brace, len(content)):
        char = content[index]
        if char == "{":
            depth += 1
        elif char == "}":
            depth -= 1
            if depth == 0:
                closing_brace = index
                break
    if closing_brace is None or not (opening_brace < match_start < closing_brace):
        return False

    object_text = content[opening_brace:closing_brace + 1]
    return bool(
        re.search(r"(?i)\bauthDomain\s*:", object_text)
        and re.search(r"(?i)firebaseapp\.com", object_text)
    )


# Common placeholder patterns for additional filtering
# These are carefully designed to avoid false positives on real secrets
PLACEHOLDER_INDICATORS: list[re.Pattern] = [
    re.compile(r"(?i)^example$"),  # Exact "example" only
    re.compile(r"(?i)example[_\-](key|secret|token|password|value)$"),  # example_key, example_secret, etc. (with separator)
    re.compile(r"(?i)placeholder"),
    re.compile(r"(?i)dummy"),
    re.compile(r"(?i)fake"),
    re.compile(r"(?i)test[_\-]?value"),
    re.compile(r"(?i)sample[_\-](key|secret|token|password|value)$"),
    re.compile(r"(?i)demo[_\-](key|secret|token|password|value)$"),
    re.compile(r"(?i)temp[_\-](key|secret|token|password|value)$"),
    re.compile(r"(?i)your[_\-]?(api|key|secret|token|password)"),
    re.compile(r"(?i)replace[_\-]?(me|this)"),
    re.compile(r"(?i)changeme"),
    re.compile(r"(?i)insert[_\-]?(key|secret|token|password)"),
    re.compile(r"(?i)^x{3,}"),
    re.compile(r"(?i)^y{3,}"),
    re.compile(r"(?i)^z{3,}"),
    re.compile(r"(?i)^test[_\-]?(key|secret|token|password)$"),
    re.compile(r"(?i)^demo[_\-]?(key|secret|token|password)$"),
    re.compile(r"(?i)^sample[_\-]?(key|secret|token|password)$"),
    re.compile(r"(?i)^(?:api[_\-]?)?(?:key|secret|token|password)[_\-]goes[_\-]here$"),
]


def is_likely_placeholder(value: str, file_path: str = "") -> bool:
    """Check if a value is likely a placeholder rather than a real secret.
    
    Args:
        value: The secret value to check
        file_path: Optional file path for context (e.g., .example files)
        
    Returns:
        True if the value appears to be a placeholder
    """
    if not value:
        return False
    
    # Strip sentence punctuation before checking so prose such as
    # ``Example access token: TOKEN_GOES_HERE.`` is recognized as a placeholder.
    normalized_value = value.strip().strip(".,;:!?")
    if is_placeholder_value(normalized_value):
        return True
    
    # Check file path for example/placeholder indicators
    if file_path:
        file_lower = file_path.lower()
        if any(x in file_lower for x in [".example", ".sample", ".template", "placeholder", "dummy"]):
            # More likely to be placeholder in example files
            pass  # Just additional context, not definitive
    
    # Apply the same punctuation normalization to pattern checks. Otherwise,
    # anchored patterns such as TOKEN_GOES_HERE$ fail on prose punctuation.
    for pattern in PLACEHOLDER_INDICATORS:
        if pattern.search(normalized_value):
            return True

    # Check for common placeholder patterns like "xxx", "yyy", "zzz" repeated
    if re.match(r"^(.)\1{2,}$", normalized_value):
        return True

    # Check for "your_*" patterns
    if re.match(r"(?i)^your[_\-]", normalized_value):
        return True
    
    return False


class DetectionEngine:
    """Main detection engine for scanning content."""

    def __init__(self, salt: bytes | None = None):
        self.dedup = DeduplicationEngine(salt)
        self.rules = get_all_rules()

    def scan_content(
        self,
        content: str,
        file_path: str,
        commit_hash: str,
        author: str,
        email: str,
        commit_date: datetime,
        is_historical: bool = False,
        line_number: int | None = None,
    ) -> list[dict]:
        """Scan a content string for secrets.
        
        Args:
            content: Text content to scan
            file_path: Repository-relative file path
            commit_hash: Commit SHA
            author: Commit author name
            email: Commit author email
            commit_date: Commit date
            is_historical: Whether this is from historical diff
            line_number: Line number in file (if known)
            
        Returns:
            List of finding dicts (deduplicated)
        """
        findings = []
        presence = Presence.HISTORICAL_ONLY if is_historical else Presence.CURRENT_HEAD

        # 1. Rule-based detection. Lowercase once, then skip only rules whose
        # explicitly configured necessary keyword is absent. Rules without a
        # safe pre-filter entry always run.
        content_lower = content.lower()
        for rule in self.rules:
            keywords = RULE_PREFILTER_KEYWORDS.get(rule.rule_id)
            if keywords and not any(keyword in content_lower for keyword in keywords):
                continue

            matches = list(rule.pattern.finditer(content))
            for match in matches:
                # DetectionRule.is_multiline is currently reserved for PEM
                # private-key rules. Validate structure before accepting a match
                # so unrelated file sections cannot be joined into one key.
                if rule.is_multiline and not _is_valid_pem_match(match):
                    continue

                if (
                    rule.rule_id == "SEC-RULE-GEN-001"
                    and _is_public_firebase_config_match(content, match.start())
                ):
                    continue

                secret = self._extract_secret_from_match(match, rule)
                if not secret:
                    continue

                # Determine each match's own line number. Do not reuse a previous
                # match's calculated line number when scanning multiline content.
                match_line_number = (
                    line_number + content[:match.start()].count("\n")
                    if line_number is not None
                    else content[:match.start()].count("\n") + 1
                )

                finding = self._create_finding(
                    secret=secret,
                    rule=rule,
                    file_path=file_path,
                    line_number=match_line_number,
                    commit_hash=commit_hash,
                    author=author,
                    email=email,
                    commit_date=commit_date,
                    presence=presence,
                    content=content,
                    match_start=match.start(),
                    match_end=match.end(),
                )
                if finding:
                    findings.append(finding)

        # 2. Entropy-based detection (only for non-private-key content)
        if PRIVATE_KEY_HEADER not in content:
            entropy_candidates = extract_entropy_candidates(content)
            for candidate, cand_line, entropy, charset in entropy_candidates:
                # Skip if already detected by rules
                if self._already_detected(candidate):
                    continue

                candidate_line_start = sum(
                    len(line) + 1 for line in content.split("\n")[: cand_line - 1]
                )
                candidate_start = content.find(candidate, candidate_line_start)
                if candidate_start < 0:
                    candidate_start = candidate_line_start

                # The rule-based exclusion above does not cover entropy-only
                # findings. Skip Firebase's public apiKey only when the value
                # is inside a recognizable firebaseConfig object.
                if _is_public_firebase_config_match(content, candidate_start):
                    continue

                finding = self._create_finding(
                    secret=candidate,
                    rule=None,  # No specific rule
                    file_path=file_path,
                    line_number=(
                        cand_line
                        if line_number is None
                        else line_number + cand_line - 1
                    ),
                    commit_hash=commit_hash,
                    author=author,
                    email=email,
                    commit_date=commit_date,
                    presence=presence,
                    content=content,
                    match_start=candidate_start,
                    match_end=candidate_start + len(candidate),
                    entropy=entropy,
                    charset=charset,
                )
                if finding:
                    findings.append(finding)

        return findings

    def _extract_secret_from_match(self, match: re.Match, rule) -> str | None:
        """Extract secret value from regex match."""
        # Try capture groups first
        for i in range(1, len(match.groups()) + 1):
            group = match.group(i)
            if group and len(group) >= 8:  # Minimum secret length
                return group

        # Fallback to full match
        full = match.group(0)
        if len(full) >= 8:
            return full

        return None

    def _already_detected(self, secret: str) -> bool:
        """Check if secret was already detected by rules."""
        fingerprint = self.dedup.get_fingerprint(secret)
        return fingerprint in self.dedup._fingerprint_to_finding

    def _create_finding(
        self,
        secret: str,
        rule: Any | None,
        file_path: str,
        line_number: int,
        commit_hash: str,
        author: str,
        email: str,
        commit_date: datetime,
        presence: Presence,
        content: str,
        match_start: int,
        match_end: int,
        entropy: float | None = None,
        charset: str | None = None,
    ) -> dict | None:
        """Create a finding dict from a detected secret."""

        # Skip placeholder values
        if is_likely_placeholder(secret, file_path):
            logger.debug(f"Skipping placeholder value in {file_path}: {secret[:20]}...")
            return None

        # Determine rule info
        if rule:
            rule_id = rule.rule_id
            rule_name = rule.name
            category = rule.category
            is_private_key = rule.is_multiline
        else:
            rule_id = "SEC-RULE-ENTROPY-001"
            rule_name = f"High Entropy String ({charset})"
            category = DetectorCategory.HIGH_ENTROPY
            is_private_key = False

        credential_assessment = assess_aws_credential(
            content, match_start, rule_id, is_historical=(presence == Presence.HISTORICAL_ONLY)
        )

        # Mask the secret
        masked = mask_secret(secret)

        # Extract context lines
        lines = content.split("\n")
        # Historical scans may pass an absolute file line number while the
        # content is only one added line or one diff hunk. Use the match's
        # local position for context extraction, not the absolute file line.
        context_line_number = (
            content[:match_start].count("\n") + 1
            if line_number is not None
            else line_number
        )
        start_line = max(0, context_line_number - CONTEXT_LINES_BEFORE - 1)
        end_line = min(len(lines), context_line_number + CONTEXT_LINES_AFTER)
        context = lines[start_line:end_line]

        # Mask secrets in context
        context = mask_context_lines(context, [secret])

        # Build occurrence
        # Keep an internal exact offset so two copies on the same line remain
        # distinct, while multiple rules matching one copy collapse to one.
        secret_offset = content.find(secret, match_start, match_end)
        if secret_offset < 0:
            secret_offset = match_start

        occurrence = {
            "occurrence_id": uuid4(),
            "_dedup_offset": secret_offset,
            "file_path": file_path,
            "line_number": line_number,
            "commit_hash": commit_hash,
            "commit_date": commit_date,
            "commit_author": f"{author} <{email}>",
            "presence": presence,
            "context_lines": context,
        }

        # Classify
        severity, confidence = classify_finding(
            rule_id=rule_id,
            category=category,
            presence=presence,
            is_private_key=is_private_key,
        )

        # Add to deduplication engine with rule metadata
        fingerprint, is_new = self.dedup.add_occurrence(
            secret=secret,
            masked_value=masked,
            occurrence=occurrence,
            rule_id=rule_id,
            rule_name=rule_name,
            category=category.value if hasattr(category, 'value') else category,
            severity=severity.value if hasattr(severity, 'value') else severity,
            confidence=confidence.value if hasattr(confidence, 'value') else confidence,
            is_private_key=is_private_key,
            credential_assessment=credential_assessment,
        )

        if not is_new:
            # Finding already exists, occurrence was added
            # Update classification if presence changed
            existing_finding = self.dedup._fingerprint_to_finding[fingerprint]
            if existing_finding["presence"] == "BOTH_CURRENT_AND_HISTORICAL":
                # Re-classify with BOTH presence
                severity, confidence = classify_finding(
                    rule_id=existing_finding["rule_id"],
                    category=existing_finding["category"],
                    presence="BOTH_CURRENT_AND_HISTORICAL",
                    is_private_key=existing_finding["is_private_key"],
                )
            return None

        # Get the created finding from dedup engine
        finding = self.dedup._fingerprint_to_finding[fingerprint]

        # Build complete finding
        return {
            "finding_id": uuid4(),
            "rule_id": rule_id,
            "rule_name": rule_name,
            "detector_category": category,
            "credential_assessment": finding.get("credential_assessment", "NOT_APPLICABLE"),
            "severity": severity,
            "confidence": confidence,
            "presence": finding["presence"],
            "masked_value": finding["masked_value"],
            "total_occurrences": finding["total_occurrences"],
            "occurrences": finding["occurrences"],
            "remediation": get_remediation_text(rule_id, category, finding["presence"]),
            "internal_fingerprint": fingerprint,
        }


def scan_file(
    file_path: Path,
    rel_path: str,
    engine: DetectionEngine | None = None,
) -> list[dict]:
    """Scan a single file for secrets."""
    try:
        content = file_path.read_text(encoding="utf-8", errors="strict")
    except (UnicodeDecodeError, OSError) as e:
        logger.warning(f"Failed to read {rel_path}: {e}")
        return []

    # For HEAD scans, we use a dummy commit hash
    if engine is None:
        engine = DetectionEngine()
    return engine.scan_content(
        content=content,
        file_path=rel_path,
        commit_hash="HEAD",
        author="HEAD",
        email="HEAD",
        commit_date=datetime.now(),
        is_historical=False,
    )


def scan_content(
    content: str,
    file_path: str,
    commit_hash: str,
    author: str,
    email: str,
    commit_date: datetime,
    is_historical: bool = True,
    engine: DetectionEngine | None = None,
    line_number: int | None = None,
) -> list[dict]:
    """Scan content string for secrets (used for historical diffs)."""
    if engine is None:
        engine = DetectionEngine()
    return engine.scan_content(
        content=content,
        file_path=file_path,
        commit_hash=commit_hash,
        author=author,
        email=email,
        commit_date=commit_date,
        is_historical=is_historical,
        line_number=line_number,
    )