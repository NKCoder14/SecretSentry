"""Detection package for SecretSentry."""

from app.detection.classification import classify_finding, get_remediation_text
from app.detection.deduplication import (
    DeduplicationEngine,
    compute_fingerprint,
    generate_ephemeral_salt,
)
from app.detection.engine import DetectionEngine, scan_content, scan_file
from app.detection.entropy import calculate_shannon_entropy, is_high_entropy_candidate
from app.detection.masking import mask_context_lines, mask_private_key, mask_secret
from app.detection.rules import ALL_RULES, get_all_rules, get_rules_by_category

__all__ = [
    "ALL_RULES",
    "get_all_rules",
    "get_rules_by_category",
    "calculate_shannon_entropy",
    "is_high_entropy_candidate",
    "mask_secret",
    "mask_private_key",
    "mask_context_lines",
    "DeduplicationEngine",
    "compute_fingerprint",
    "generate_ephemeral_salt",
    "classify_finding",
    "get_remediation_text",
    "scan_file",
    "scan_content",
    "DetectionEngine",
]
