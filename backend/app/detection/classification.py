from __future__ import annotations
from config.settings import (Confidence, DetectorCategory, Presence, Severity)


CLASSIFICATION_MATRIX: dict[tuple[DetectorCategory, Presence], tuple[Severity, Confidence]] = {
    (DetectorCategory.SECRET_KEY, Presence.CURRENT_HEAD): (Severity.CRITICAL, Confidence.HIGH),
    (DetectorCategory.SECRET_KEY, Presence.BOTH_CURRENT_AND_HISTORICAL): (Severity.CRITICAL, Confidence.HIGH),
    (DetectorCategory.SECRET_KEY, Presence.HISTORICAL_ONLY): (Severity.HIGH, Confidence.HIGH),
    (DetectorCategory.IDENTIFIER, Presence.CURRENT_HEAD): (Severity.MEDIUM, Confidence.HIGH),
    (DetectorCategory.IDENTIFIER, Presence.HISTORICAL_ONLY): (Severity.MEDIUM, Confidence.HIGH),
    (DetectorCategory.IDENTIFIER, Presence.BOTH_CURRENT_AND_HISTORICAL): (Severity.MEDIUM, Confidence.HIGH),
    (DetectorCategory.SENSITIVE_FILE, Presence.CURRENT_HEAD): (Severity.HIGH, Confidence.HIGH),
    (DetectorCategory.SENSITIVE_FILE, Presence.HISTORICAL_ONLY): (Severity.MEDIUM, Confidence.HIGH),
    (DetectorCategory.SENSITIVE_FILE, Presence.BOTH_CURRENT_AND_HISTORICAL): (Severity.HIGH, Confidence.HIGH),
    (DetectorCategory.HIGH_ENTROPY, Presence.CURRENT_HEAD): (Severity.MEDIUM, Confidence.MEDIUM),
    (DetectorCategory.HIGH_ENTROPY, Presence.HISTORICAL_ONLY): (Severity.LOW, Confidence.LOW),
    (DetectorCategory.HIGH_ENTROPY, Presence.BOTH_CURRENT_AND_HISTORICAL): (Severity.MEDIUM, Confidence.MEDIUM),
}


PRODUCTION_SECRET_RULES: set[str] = {
    "SEC-RULE-GH-001",  # GitHub PAT classic
    "SEC-RULE-GH-002",  # GitHub PAT fine-grained
    "SEC-RULE-GH-003",  # GitHub OAuth
    "SEC-RULE-GH-004",  # GitHub App
    "SEC-RULE-GH-005",  # GitHub Refresh
    "SEC-RULE-SLK-001",  # Slack Bot
    "SEC-RULE-SLK-002",  # Slack User
    "SEC-RULE-SLK-003",  # Slack App
    "SEC-RULE-STR-001",  # Stripe Live
    "SEC-RULE-AWS-001",  # AWS Secret Key
    "SEC-RULE-AWS-002",  # AWS Secret Key (bare)
    "SEC-RULE-PK-001",  # RSA Private Key
    "SEC-RULE-PK-002",  # OpenSSH Private Key
    "SEC-RULE-PK-003",  # EC Private Key
    "SEC-RULE-PK-004",  # DSA Private Key
    "SEC-RULE-PK-005",  # Generic Private Key
}

TEST_CREDENTIAL_RULES: set[str] = {"SEC-RULE-STR-002"}

GENERIC_SECRET_RULES: set[str] = {"SEC-RULE-GEN-001", "SEC-RULE-GEN-002"}


def classify_finding(
    rule_id: str,
    category: DetectorCategory,
    presence: Presence,
    is_private_key: bool = False,
) -> tuple[Severity, Confidence]:
    """Classify a finding based on rule, category, and presence.
    
    Args:
        rule_id: Detection rule identifier
        category: Detector category
        presence: Presence state
        is_private_key: Whether this is a private key (multiline)
        
    Returns:
        Tuple of (severity, confidence)
    """
    if is_private_key:
        if presence in (Presence.CURRENT_HEAD, Presence.BOTH_CURRENT_AND_HISTORICAL):
            return Severity.CRITICAL, Confidence.HIGH
        return Severity.HIGH, Confidence.HIGH
    if rule_id in PRODUCTION_SECRET_RULES:
        if presence in (Presence.CURRENT_HEAD, Presence.BOTH_CURRENT_AND_HISTORICAL):
            return Severity.CRITICAL, Confidence.HIGH
        return Severity.HIGH, Confidence.HIGH
    if rule_id in TEST_CREDENTIAL_RULES:
        return Severity.MEDIUM, Confidence.HIGH
    if rule_id in GENERIC_SECRET_RULES:
        if presence in (Presence.CURRENT_HEAD, Presence.BOTH_CURRENT_AND_HISTORICAL):
            return Severity.HIGH, Confidence.MEDIUM
        return Severity.MEDIUM, Confidence.MEDIUM
    key = (category, presence)
    if key in CLASSIFICATION_MATRIX:
        return CLASSIFICATION_MATRIX[key]
    return Severity.LOW, Confidence.LOW


def get_remediation_text(rule_id: str, category: DetectorCategory, presence: Presence) -> dict[str, str]:
    """Generate remediation guidance for a finding."""
    base_remediation = {
        "priority_1_revocation": (
            "Revoke this credential immediately via the provider's dashboard. "
            "For GitHub PATs: Settings → Developer settings → Personal access tokens. "
            "For AWS: IAM Console → Access keys. For Stripe: Dashboard → API keys. "
            "For Slack: App management → OAuth & Permissions."
        ),
        "priority_2_audit": (
            "Review audit logs for unauthorized access during the exposure window. "
            "Check for unusual API calls, repository access, or resource modifications."
        ),
        "priority_3_history": (
            "Purge the secret from Git history using git-filter-repo or BFG Repo-Cleaner. "
            "Coordinate with all collaborators before force-pushing. "
            "Consider rotating any credentials that may have been derived from this secret."
        ),
        "priority_4_prevention": (
            "Add sensitive files to .gitignore. Use environment variables or secret managers. "
            "Install pre-commit hooks (e.g., detect-secrets, gitleaks) to prevent future commits."
        ),
    }
    if category == DetectorCategory.IDENTIFIER:
        base_remediation["priority_1_revocation"] = (
            "This is an identifier (not a secret), but verify no associated secret was exposed. "
            "Review access permissions for this identifier."
        )
    if category == DetectorCategory.SENSITIVE_FILE:
        base_remediation["priority_1_revocation"] = (
            "This file may contain secrets. Immediately rotate any credentials found within. "
            "Remove the file from the repository and add to .gitignore."
        )
    if presence == Presence.HISTORICAL_ONLY:
        base_remediation["priority_1_revocation"] = (
            "This secret was found only in Git history. If the credential is still active, "
            "revoke it immediately. If already rotated, proceed to history purging."
        )
    return base_remediation