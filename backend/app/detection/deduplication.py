from __future__ import annotations
import hashlib
import hmac
import secrets
from config.settings import (
    HMAC_SALT_BYTES,
    Confidence,
    DetectorCategory,
    Presence,
)
from app.detection.classification import (
    GENERIC_SECRET_RULES,
    PRODUCTION_SECRET_RULES,
    TEST_CREDENTIAL_RULES,
    classify_finding,
)

def generate_ephemeral_salt() -> bytes:
    """Generate a cryptographically random salt for HMAC deduplication.
    
    32 bytes (256 bits) per specification.
    """
    return secrets.token_bytes(HMAC_SALT_BYTES)


def compute_fingerprint(secret: str, salt: bytes) -> str:
    """Compute HMAC-SHA256 fingerprint of a secret.
    
    Args:
        secret: Raw secret value
        salt: Ephemeral per-scan salt (32 bytes)
        
    Returns:
        Hex-encoded HMAC fingerprint (64 chars)
    """
    hmac_obj = hmac.new(salt, secret.encode("utf-8"), hashlib.sha256)
    return hmac_obj.hexdigest()


def verify_fingerprint(secret: str, salt: bytes, fingerprint: str) -> bool:
    """Verify a secret matches a fingerprint (constant-time comparison)."""
    expected = compute_fingerprint(secret, salt)
    return hmac.compare_digest(expected, fingerprint)


class DeduplicationEngine:
    """Manages secret deduplication within a single scan."""

    def __init__(self, salt: bytes | None = None):
        self.salt = salt or generate_ephemeral_salt()
        self._fingerprint_to_finding: dict[str, dict] = {}
        self._secret_to_fingerprint: dict[str, str] = {}


    def get_fingerprint(self, secret: str) -> str:
        """Get or compute fingerprint for a secret."""
        if secret in self._secret_to_fingerprint:
            return self._secret_to_fingerprint[secret]
        fingerprint = compute_fingerprint(secret, self.salt)
        self._secret_to_fingerprint[secret] = fingerprint
        return fingerprint


    def add_occurrence(
        self,
        secret: str,
        masked_value: str,
        occurrence: dict,
        rule_id: str | None = None,
        rule_name: str | None = None,
        category: str | None = None,
        severity: str | None = None,
        confidence: str | None = None,
        is_private_key: bool = False,
        credential_assessment: str = "NOT_APPLICABLE",
    ) -> tuple[str, bool]:
        """Add an occurrence to the deduplication engine.
        
        Args:
            secret: Raw secret value
            masked_value: Already masked value
            occurrence: Occurrence data dict
            rule_id: Rule identifier (for new findings)
            rule_name: Rule display name (for new findings)
            category: Detector category (for new findings)
            severity: Severity level (for new findings)
            confidence: Confidence level (for new findings)
            is_private_key: Whether this is a private key (for new findings)
            
        Returns:
            Tuple of (fingerprint, is_new_finding)
        """
        fingerprint = self.get_fingerprint(secret)
        if fingerprint in self._fingerprint_to_finding:
            finding = self._fingerprint_to_finding[fingerprint]
            occurrence_key = self._occurrence_identity(occurrence)
            existing_keys = finding.setdefault("_occurrence_keys", {
                key for item in finding["occurrences"]
                if (key := self._occurrence_identity(item)) is not None
            })

            # Only collapse matches when the caller provides an exact source
            # offset. Legacy/direct callers without offsets cannot prove that
            # two records refer to the same physical token, so preserve them.
            if occurrence_key is None or occurrence_key not in existing_keys:
                finding["occurrences"].append(occurrence)
                if occurrence_key is not None:
                    existing_keys.add(occurrence_key)
                finding["total_occurrences"] += 1
                self._update_presence(finding, occurrence["presence"])
            self._upgrade_detection_evidence(
                finding,
                rule_id=rule_id,
                rule_name=rule_name,
                category=category,
                severity=severity,
                confidence=confidence,
                is_private_key=is_private_key,
                credential_assessment=credential_assessment,
            )
            self._refresh_classification(finding)
            return fingerprint, False
        finding = {
            "fingerprint": fingerprint,
            "secret": secret,
            "masked_value": masked_value,
            "occurrences": [occurrence],
            "total_occurrences": 1,
            "presence": occurrence["presence"],
            "rule_id": rule_id,
            "rule_name": rule_name,
            "category": category,
            "severity": severity,
            "confidence": confidence,
            "is_private_key": is_private_key,
            "credential_assessment": credential_assessment,
            "_occurrence_keys": (
                {self._occurrence_identity(occurrence)}
                if self._occurrence_identity(occurrence) is not None
                else set()
            ),
        }
        self._fingerprint_to_finding[fingerprint] = finding
        return fingerprint, True



    @staticmethod
    def _occurrence_identity(occurrence: dict) -> tuple | None:
        """Identify one physical secret location when an exact offset is available."""
        offset = occurrence.get("_dedup_offset")
        if offset is None:
            return None
        return (
            occurrence.get("file_path"),
            occurrence.get("commit_hash"),
            occurrence.get("presence"),
            occurrence.get("line_number"),
            offset,
        )

    @staticmethod
    def _value(value):
        """Return an enum's value or the original scalar."""
        return value.value if hasattr(value, "value") else value

    @classmethod
    def _evidence_priority(cls, rule_id, category, confidence, is_private_key) -> tuple[int, int]:
        """Rank detector evidence without treating duplicate matches as extra confidence."""
        rule_id = cls._value(rule_id) or ""
        category = cls._value(category) or ""
        confidence = cls._value(confidence) or "LOW"

        if is_private_key:
            specificity = 5
        elif rule_id in PRODUCTION_SECRET_RULES:
            specificity = 4
        elif rule_id in TEST_CREDENTIAL_RULES:
            specificity = 3
        elif rule_id in GENERIC_SECRET_RULES:
            specificity = 2
        elif rule_id == "SEC-RULE-ENTROPY-001" or category == DetectorCategory.HIGH_ENTROPY.value:
            specificity = 1
        elif rule_id:
            specificity = 3
        else:
            specificity = 0

        confidence_rank = {"LOW": 0, "MEDIUM": 1, "HIGH": 2}.get(confidence, 0)
        return specificity, confidence_rank

    def _upgrade_detection_evidence(
        self,
        finding: dict,
        *,
        rule_id: str | None,
        rule_name: str | None,
        category: str | None,
        severity: str | None,
        confidence: str | None,
        is_private_key: bool,
        credential_assessment: str = "NOT_APPLICABLE",
    ) -> None:
        """Keep the most specific detector metadata for a deduplicated secret."""
        current_priority = self._evidence_priority(
            finding.get("rule_id"),
            finding.get("category"),
            finding.get("confidence"),
            finding.get("is_private_key", False),
        )
        incoming_priority = self._evidence_priority(
            rule_id, category, confidence, is_private_key
        )
        assessment_priority = {
            "NOT_APPLICABLE": 0,
            "PAIRING_UNASSESSED": 1,
            "IDENTIFIER_ONLY": 2,
            "SECRET_COMPONENT_ONLY": 2,
            "COMPLETE_CREDENTIAL_PAIR": 3,
        }
        current_assessment = finding.get("credential_assessment", "NOT_APPLICABLE")
        if assessment_priority.get(credential_assessment, 0) > assessment_priority.get(current_assessment, 0):
            finding["credential_assessment"] = credential_assessment

        if incoming_priority <= current_priority:
            return

        finding["rule_id"] = self._value(rule_id)
        finding["rule_name"] = rule_name
        finding["category"] = self._value(category)
        finding["is_private_key"] = is_private_key

    def _refresh_classification(self, finding: dict) -> None:
        """Recalculate severity/confidence after evidence or presence changes."""
        try:
            category = DetectorCategory(self._value(finding.get("category")))
            presence = Presence(self._value(finding.get("presence")))
        except (TypeError, ValueError):
            return

        severity, confidence = classify_finding(
            rule_id=finding.get("rule_id") or "",
            category=category,
            presence=presence,
            is_private_key=bool(finding.get("is_private_key", False)),
        )
        finding["severity"] = self._value(severity)
        finding["confidence"] = self._value(confidence)

    def _update_presence(self, finding: dict, new_presence: str) -> None:
        """Update finding presence state with new occurrence."""
        current = finding["presence"]
        if current == "CURRENT_HEAD" and new_presence == "HISTORICAL_ONLY" or current == "HISTORICAL_ONLY" and new_presence == "CURRENT_HEAD":
            finding["presence"] = "BOTH_CURRENT_AND_HISTORICAL"


    def get_findings(self) -> list[dict]:
        """Get all consolidated findings (without raw secrets)."""
        results = []
        for finding in self._fingerprint_to_finding.values():
            result = {
                k: v for k, v in finding.items()
                if k not in {"secret", "fingerprint", "_occurrence_keys"}
            }
            # The source offset is an internal deduplication aid, not API data.
            result["occurrences"] = [
                {key: value for key, value in occurrence.items() if key != "_dedup_offset"}
                for occurrence in finding["occurrences"]
            ]
            result["internal_fingerprint"] = finding["fingerprint"]
            results.append(result)
        return results


    def clear_secrets(self) -> None:
        """Clear raw secrets from memory after scan completion."""
        self._secret_to_fingerprint.clear()
        for finding in self._fingerprint_to_finding.values():
            if "secret" in finding:
                del finding["secret"]


    def get_salt(self) -> bytes:
        """Get the ephemeral salt (for testing only)."""
        return self.salt