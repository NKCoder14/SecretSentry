"""Detection rules for secret patterns."""


from __future__ import annotations

import re
from dataclasses import dataclass
from re import Pattern

from config.settings import DetectorCategory


@dataclass(frozen=True)
class DetectionRule:
    """A detection rule with compiled regex pattern."""
    rule_id: str
    name: str
    pattern: Pattern[str]
    category: DetectorCategory
    severity_base: str  # Base severity (adjusted by presence)
    confidence: str
    is_multiline: bool = False


# ─── Secret Key Patterns ────────────────────────────────────────────────────

SECRET_KEY_RULES: list[DetectionRule] = [
    # AWS Secret Access Key
    DetectionRule(
        rule_id="SEC-RULE-AWS-001",
        name="AWS Secret Access Key",
        pattern=re.compile(
            r'(?i)(?:aws[_\-]?secret[_\-]?access[_\-]?key|aws[_\-]?secret[_\-]?key)'
            r'["\'\s:=]+([A-Za-z0-9/+=]{40})'
        ),
        category=DetectorCategory.SECRET_KEY,
        severity_base="CRITICAL",
        confidence="HIGH",
    ),
    # AWS Secret Access Key (bare pattern in assignment context)
    DetectionRule(
        rule_id="SEC-RULE-AWS-002",
        name="AWS Secret Access Key (bare)",
        pattern=re.compile(
            r'(?i)(?:secret[_\-]?access[_\-]?key|secret[_\-]?key)'
            r'["\'\s:=]+([A-Za-z0-9/+=]{40})'
        ),
        category=DetectorCategory.SECRET_KEY,
        severity_base="CRITICAL",
        confidence="MEDIUM",
    ),

    # GitHub Personal Access Token (classic)
    DetectionRule(
        rule_id="SEC-RULE-GH-001",
        name="GitHub Personal Access Token (classic)",
        pattern=re.compile(r"ghp_[A-Za-z0-9]{36}"),
        category=DetectorCategory.SECRET_KEY,
        severity_base="CRITICAL",
        confidence="HIGH",
    ),
    # GitHub Personal Access Token (fine-grained)
    DetectionRule(
        rule_id="SEC-RULE-GH-002",
        name="GitHub Personal Access Token (fine-grained)",
        pattern=re.compile(r"github_pat_[A-Za-z0-9_]{82}"),
        category=DetectorCategory.SECRET_KEY,
        severity_base="CRITICAL",
        confidence="HIGH",
    ),
    # GitHub OAuth Token
    DetectionRule(
        rule_id="SEC-RULE-GH-003",
        name="GitHub OAuth Token",
        pattern=re.compile(r"gho_[A-Za-z0-9]{36}"),
        category=DetectorCategory.SECRET_KEY,
        severity_base="CRITICAL",
        confidence="HIGH",
    ),
    # GitHub App Token
    DetectionRule(
        rule_id="SEC-RULE-GH-004",
        name="GitHub App Token",
        pattern=re.compile(r"ghs_[A-Za-z0-9]{36}"),
        category=DetectorCategory.SECRET_KEY,
        severity_base="CRITICAL",
        confidence="HIGH",
    ),
    # GitHub Refresh Token
    DetectionRule(
        rule_id="SEC-RULE-GH-005",
        name="GitHub Refresh Token",
        pattern=re.compile(r"ghr_[A-Za-z0-9]{36}"),
        category=DetectorCategory.SECRET_KEY,
        severity_base="CRITICAL",
        confidence="HIGH",
    ),

    # Slack Bot Token (xoxb- prefix + 47 chars = 52 total)
    DetectionRule(
        rule_id="SEC-RULE-SLK-001",
        name="Slack Bot Token",
        pattern=re.compile(r"xoxb-[A-Za-z0-9\-]{47,}"),
        category=DetectorCategory.SECRET_KEY,
        severity_base="CRITICAL",
        confidence="HIGH",
    ),
    # Slack User Token (xoxp- prefix + 47 chars = 52 total)
    DetectionRule(
        rule_id="SEC-RULE-SLK-002",
        name="Slack User Token",
        pattern=re.compile(r"xoxp-[A-Za-z0-9\-]{47,}"),
        category=DetectorCategory.SECRET_KEY,
        severity_base="CRITICAL",
        confidence="HIGH",
    ),
    # Slack App Token (xapp- prefix + 47 chars = 52 total)
    DetectionRule(
        rule_id="SEC-RULE-SLK-003",
        name="Slack App Token",
        pattern=re.compile(r"xapp-[A-Za-z0-9\-]{47,}"),
        category=DetectorCategory.SECRET_KEY,
        severity_base="CRITICAL",
        confidence="HIGH",
    ),

    # Stripe Live Secret Key
    DetectionRule(
        rule_id="SEC-RULE-STR-001",
        name="Stripe Live Secret Key",
        pattern=re.compile(r"sk_live_[A-Za-z0-9]{24,}"),
        category=DetectorCategory.SECRET_KEY,
        severity_base="CRITICAL",
        confidence="HIGH",
    ),
    # Stripe Test Secret Key
    DetectionRule(
        rule_id="SEC-RULE-STR-002",
        name="Stripe Test Secret Key",
        pattern=re.compile(r"sk_test_[A-Za-z0-9]{24,}"),
        category=DetectorCategory.SECRET_KEY,
        severity_base="MEDIUM",  # Test keys are MEDIUM
        confidence="HIGH",
    ),
    # Stripe Restricted API Key (live)
    DetectionRule(
        rule_id="SEC-RULE-STR-005",
        name="Stripe Live Restricted API Key",
        pattern=re.compile(r"rk_live_[A-Za-z0-9]{24,}"),
        category=DetectorCategory.SECRET_KEY,
        severity_base="HIGH",
        confidence="HIGH",
    ),

    # Stripe Publishable Key (live)
    DetectionRule(
        rule_id="SEC-RULE-STR-003",
        name="Stripe Live Publishable Key",
        pattern=re.compile(r"pk_live_[A-Za-z0-9]{24,}"),
        category=DetectorCategory.IDENTIFIER,
        severity_base="MEDIUM",
        confidence="HIGH",
    ),
    # Stripe Publishable Key (test)
    DetectionRule(
        rule_id="SEC-RULE-STR-004",
        name="Stripe Test Publishable Key",
        pattern=re.compile(r"pk_test_[A-Za-z0-9]{24,}"),
        category=DetectorCategory.IDENTIFIER,
        severity_base="LOW",
        confidence="HIGH",
    ),

    # Generic API Key patterns
    DetectionRule(
        rule_id="SEC-RULE-GEN-001",
        name="Generic API Key",
        pattern=re.compile(
            r'(?i)(?:api[_\-]?key|apikey|service[_\-]?token|'
            r'auth[_\-]?token|client[_\-]?secret)'
            # Support common assignment syntax plus XML attributes/elements:
            # name="api_key">VALUE and <api_key>VALUE</api_key>.
            r'(?:\s+value\s*=\s*["\']|["\'\s:=]+>|["\'\s:=]+|>)'
            r'([A-Za-z0-9_\-]{20,})'
        ),
        category=DetectorCategory.SECRET_KEY,
        severity_base="HIGH",
        confidence="MEDIUM",
    ),
    DetectionRule(
        rule_id="SEC-RULE-GEN-002",
        name="Generic Secret",
        pattern=re.compile(
            r'(?i)(?:secret|password|passwd|pwd)'
            r'["\'\s:=]+([A-Za-z0-9_\-!@#$%^&*]{16,})'
        ),
        category=DetectorCategory.SECRET_KEY,
        severity_base="HIGH",
        confidence="LOW",
    ),
]

# ─── Placeholder Patterns (for false positive reduction) ──────────────────────
# These patterns match common placeholder values that should not be flagged as real secrets
PLACEHOLDER_PATTERNS: list[re.Pattern] = [
    # Generic placeholders
    re.compile(r"(?i)^(your[_\-]?api[_\-]?key|your[_\-]?secret|your[_\-]?token|your[_\-]?password)$"),
    re.compile(r"(?i)^(replace[_\-]?me|replace[_\-]?this|changeme|change[_\-]?this)$"),
    re.compile(r"(?i)^(insert[_\-]?key|insert[_\-]?secret|insert[_\-]?token|insert[_\-]?password)$"),
    re.compile(r"(?i)^(add[_\-]?key|add[_\-]?secret|add[_\-]?token|add[_\-]?password)$"),
    re.compile(r"(?i)^(put[_\-]?key|put[_\-]?secret|put[_\-]?token|put[_\-]?password)$"),
    re.compile(r"(?i)^(enter[_\-]?key|enter[_\-]?secret|enter[_\-]?token|enter[_\-]?password)$"),
    re.compile(r"(?i)^(your[_\-]?key|your[_\-]?secret|your[_\-]?token|your[_\-]?password)$"),
    re.compile(r"(?i)^(xxx+|yyy+|zzz+|xxx|yyy|zzz)$"),
    re.compile(r"(?i)^(test[_\-]?key|test[_\-]?secret|test[_\-]?token|test[_\-]?password)$"),
    re.compile(r"(?i)^(dummy[_\-]?key|dummy[_\-]?secret|dummy[_\-]?token|dummy[_\-]?password)$"),
    re.compile(r"(?i)^(example[_\-]?key|example[_\-]?secret|example[_\-]?token|example[_\-]?password)$"),
    re.compile(r"(?i)^(placeholder[_\-]?key|placeholder[_\-]?secret|placeholder[_\-]?token|placeholder[_\-]?password)$"),
    re.compile(r"(?i)^(fake[_\-]?key|fake[_\-]?secret|fake[_\-]?token|fake[_\-]?password)$"),
    re.compile(r"(?i)^(sample[_\-]?key|sample[_\-]?secret|sample[_\-]?token|sample[_\-]?password)$"),
    re.compile(r"(?i)^(demo[_\-]?key|demo[_\-]?secret|demo[_\-]?token|demo[_\-]?password)$"),
    re.compile(r"(?i)^(temp[_\-]?key|temp[_\-]?secret|temp[_\-]?token|temp[_\-]?password)$"),
    re.compile(r"(?i)^(null|none|undefined)$"),
    # Common generated example values used in .env.example templates.
    re.compile(
        r"(?i)^generate[_-]a[_-](?:secure[_-])?(?:random[_-])?"
        r"(?:secret|key|token|password|string)(?:[_-]here)?$"
    ),
    # AWS placeholder patterns - only match well-known example keys
    re.compile(r"(?i)^AKIAIOSFODNN7EXAMPLE$"),  # AWS example Access Key ID
    # REMOVED: Generic alphanumeric placeholders (too broad, causes false positives)
    # re.compile(r"^[a-zA-Z0-9]{20,}$"),  # Will be checked with additional logic
]

# Common placeholder values (exact matches)
PLACEHOLDER_EXACT_VALUES: set[str] = {
    "your_api_key_here",
    "your_secret_key_here",
    "your_token_here",
    "your_password_here",
    "replace_me",
    "replace_this",
    "changeme",
    "change_this",
    "insert_key_here",
    "insert_secret_here",
    "add_key_here",
    "put_key_here",
    "enter_key_here",
    "your_key_here",
    "xxx",
    "yyy",
    "zzz",
    "test_key",
    "test_secret",
    "test_token",
    "test_password",
    "dummy_key",
    "dummy_secret",
    "example_key",
    "example_secret",
    "placeholder_key",
    "placeholder_secret",
    "fake_key",
    "fake_secret",
    "sample_key",
    "sample_secret",
    "demo_key",
    "demo_secret",
    "temp_key",
    "temp_secret",
    "null",
    "none",
    "undefined",
    "your_api_key",
    "your_secret",
    "your_token",
    "your_password",
    "api_key_here",
    "secret_key_here",
    "token_here",
    "password_here",
    "generate_a_secure_secret_here",
    "generate-a-secure-secret-here",
    "generate_a_random_string_here",
    "generate-a-random-string-here",
}

def is_placeholder_value(value: str) -> bool:
    """Check if a value is a known placeholder."""
    if not value:
        return False
    
    # Check exact matches (case-insensitive)
    if value.lower() in PLACEHOLDER_EXACT_VALUES:
        return True
    
    # Check regex patterns
    for pattern in PLACEHOLDER_PATTERNS:
        if pattern.match(value):
            return True
    
    return False


# ─── Identifier Patterns ────────────────────────────────────────────────────

IDENTIFIER_RULES: list[DetectionRule] = [
    # AWS Access Key ID
    DetectionRule(
        rule_id="SEC-RULE-AWS-ID-001",
        name="AWS Access Key ID",
        pattern=re.compile(r"AKIA[0-9A-Z]{16}"),
        category=DetectorCategory.IDENTIFIER,
        severity_base="MEDIUM",
        confidence="HIGH",
    ),
    # AWS Account ID. Require AWS-specific context so unrelated 12-digit
    # identifiers (for example Firebase messagingSenderId) are not reported.
    # Capture only the 12-digit account value for consistent finding masking.
    DetectionRule(
        rule_id="SEC-RULE-AWS-ID-002",
        name="AWS Account ID",
        pattern=re.compile(
            r"(?i)(?:"
            r"\baws[_ -]?account[_ -]?id\s*[:=]\s*[\"']?(\d{12})[\"']?"
            r"|\barn:aws:[a-z0-9-]+::(\d{12}):"
            r")"
        ),
        category=DetectorCategory.IDENTIFIER,
        severity_base="LOW",
        confidence="LOW",
    ),
]


# ─── Private Key Patterns ──────────────────────────────────────────────────

PRIVATE_KEY_RULES: list[DetectionRule] = [
    # RSA Private Key
    DetectionRule(
        rule_id="SEC-RULE-PK-001",
        name="RSA Private Key",
        pattern=re.compile(
            r"-----BEGIN RSA PRIVATE KEY-----[\s\S]*?-----END RSA PRIVATE KEY-----",
            re.MULTILINE
        ),
        category=DetectorCategory.SECRET_KEY,
        severity_base="CRITICAL",
        confidence="HIGH",
        is_multiline=True,
    ),
    # OpenSSH Private Key
    DetectionRule(
        rule_id="SEC-RULE-PK-002",
        name="OpenSSH Private Key",
        pattern=re.compile(
            r"-----BEGIN OPENSSH PRIVATE KEY-----[\s\S]*?-----END OPENSSH PRIVATE KEY-----",
            re.MULTILINE
        ),
        category=DetectorCategory.SECRET_KEY,
        severity_base="CRITICAL",
        confidence="HIGH",
        is_multiline=True,
    ),
    # EC Private Key
    DetectionRule(
        rule_id="SEC-RULE-PK-003",
        name="EC Private Key",
        pattern=re.compile(
            r"-----BEGIN EC PRIVATE KEY-----[\s\S]*?-----END EC PRIVATE KEY-----",
            re.MULTILINE
        ),
        category=DetectorCategory.SECRET_KEY,
        severity_base="CRITICAL",
        confidence="HIGH",
        is_multiline=True,
    ),
    # DSA Private Key
    DetectionRule(
        rule_id="SEC-RULE-PK-004",
        name="DSA Private Key",
        pattern=re.compile(
            r"-----BEGIN DSA PRIVATE KEY-----[\s\S]*?-----END DSA PRIVATE KEY-----",
            re.MULTILINE
        ),
        category=DetectorCategory.SECRET_KEY,
        severity_base="CRITICAL",
        confidence="HIGH",
        is_multiline=True,
    ),
    # Generic Private Key
    DetectionRule(
        rule_id="SEC-RULE-PK-005",
        name="Private Key (generic)",
        pattern=re.compile(
            r"-----BEGIN (?:.*?)PRIVATE KEY-----[\s\S]*?-----END (?:.*?)PRIVATE KEY-----",
            re.MULTILINE
        ),
        category=DetectorCategory.SECRET_KEY,
        severity_base="CRITICAL",
        confidence="MEDIUM",
        is_multiline=True,
    ),
]


# ─── Sensitive File Patterns ────────────────────────────────────────────────

SENSITIVE_FILE_RULES: list[DetectionRule] = [
    # These are filename-based, not content-based
    # Handled separately in scanner
]


# ─── All Rules Combined ────────────────────────────────────────────────────

ALL_RULES: list[DetectionRule] = (
    SECRET_KEY_RULES + IDENTIFIER_RULES + PRIVATE_KEY_RULES
)


# Safe, necessary substrings for rules that can be pre-filtered before regex
# evaluation. A rule is skipped only when none of its required alternatives are
# present. Rules omitted from this map always execute, avoiding unsafe guesses.
RULE_PREFILTER_KEYWORDS: dict[str, tuple[str, ...]] = {
    "SEC-RULE-AWS-001": ("aws",),
    "SEC-RULE-AWS-002": ("secret",),
    "SEC-RULE-GH-001": ("ghp_",),
    "SEC-RULE-GH-002": ("github_pat_",),
    "SEC-RULE-GH-003": ("gho_",),
    "SEC-RULE-GH-004": ("ghs_",),
    "SEC-RULE-GH-005": ("ghr_",),
    "SEC-RULE-SLK-001": ("xoxb-",),
    "SEC-RULE-SLK-002": ("xoxp-",),
    "SEC-RULE-SLK-003": ("xapp-",),
    "SEC-RULE-STR-001": ("sk_live_",),
    "SEC-RULE-STR-002": ("sk_test_",),
    "SEC-RULE-STR-003": ("pk_live_",),
    "SEC-RULE-STR-004": ("pk_test_",),
    "SEC-RULE-GEN-001": (
        "api",
        "service_token", "service-token", "service token",
        "auth_token", "auth-token", "auth token",
        "client_secret", "client-secret", "client secret",
    ),
    "SEC-RULE-GEN-002": ("secret", "password", "passwd", "pwd"),
    "SEC-RULE-AWS-ID-001": ("akia",),
    "SEC-RULE-AWS-ID-002": (
        "aws_account_id",
        "aws-account-id",
        "aws account id",
        "arn:aws:",
    ),
    "SEC-RULE-PK-001": ("-----begin rsa private key-----",),
    "SEC-RULE-PK-002": ("-----begin openssh private key-----",),
    "SEC-RULE-PK-003": ("-----begin ec private key-----",),
    "SEC-RULE-PK-004": ("-----begin dsa private key-----",),
    "SEC-RULE-PK-005": ("private key",),
}


def get_rules_by_category(category: DetectorCategory) -> list[DetectionRule]:
    """Get all rules for a specific category."""
    return [r for r in ALL_RULES if r.category == category]


def get_all_rules() -> list[DetectionRule]:
    """Get all detection rules."""
    return ALL_RULES.copy()
