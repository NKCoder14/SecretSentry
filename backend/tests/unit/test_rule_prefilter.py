"""Regression tests for safe regex-rule keyword pre-filtering."""

from datetime import datetime, timezone

from app.detection.engine import DetectionEngine
from app.detection.rules import DetectionRule, RULE_PREFILTER_KEYWORDS
from config.settings import DetectorCategory

STRIPE_TEST_PREFIX = "sk_" + "test_"

class CountingPattern:
    """Small regex stand-in that records whether finditer was evaluated."""

    def __init__(self):
        self.calls = 0

    def finditer(self, content):
        self.calls += 1
        return iter(())


def _rule(rule_id: str, pattern: CountingPattern) -> DetectionRule:
    return DetectionRule(
        rule_id=rule_id,
        name="Test rule",
        pattern=pattern,
        category=DetectorCategory.SECRET_KEY,
        severity_base="HIGH",
        confidence="MEDIUM",
    )


def _scan(engine: DetectionEngine, content: str) -> None:
    engine.scan_content(
        content=content,
        file_path="src/config.py",
        commit_hash="abc123",
        author="Test Author",
        email="test@example.com",
        commit_date=datetime.now(timezone.utc),
    )


def test_irrelevant_content_skips_rule_regex_evaluation():
    pattern = CountingPattern()
    engine = DetectionEngine(salt=b"test-salt")
    engine.rules = [_rule("SEC-RULE-GH-001", pattern)]

    _scan(engine, "ordinary application source with no credential marker")

    assert pattern.calls == 0


def test_keyword_match_runs_rule_regex_case_insensitively():
    pattern = CountingPattern()
    engine = DetectionEngine(salt=b"test-salt")
    engine.rules = [_rule("SEC-RULE-GH-001", pattern)]

    _scan(engine, "TOKEN = 'GHP_example-marker'")

    assert pattern.calls == 1


def test_aws_account_rule_prefilter_skips_unrelated_content():
    pattern = CountingPattern()
    engine = DetectionEngine(salt=b"test-salt")
    engine.rules = [_rule("SEC-RULE-AWS-ID-002", pattern)]

    _scan(engine, "ordinary application source containing 123456789012")

    assert "SEC-RULE-AWS-ID-002" in RULE_PREFILTER_KEYWORDS
    assert pattern.calls == 0


def test_aws_account_rule_prefilter_runs_for_explicit_account_id():
    pattern = CountingPattern()
    engine = DetectionEngine(salt=b"test-salt")
    engine.rules = [_rule("SEC-RULE-AWS-ID-002", pattern)]

    _scan(engine, 'aws_account_id = "123456789012"')

    assert pattern.calls == 1


def test_aws_account_rule_prefilter_runs_for_aws_arn():
    pattern = CountingPattern()
    engine = DetectionEngine(salt=b"test-salt")
    engine.rules = [_rule("SEC-RULE-AWS-ID-002", pattern)]

    _scan(engine, "arn:aws:iam::123456789012:role/example")

    assert pattern.calls == 1


def test_generic_secret_rule_runs_for_each_supported_keyword():
    for keyword in ("secret", "password", "passwd", "pwd"):
        pattern = CountingPattern()
        engine = DetectionEngine(salt=b"test-salt")
        engine.rules = [_rule("SEC-RULE-GEN-002", pattern)]

        _scan(engine, f"credential_field_{keyword} = 'value'")

        assert pattern.calls == 1, keyword

def _scan_findings(content: str):
    engine = DetectionEngine(salt=b"xml-regression-test-salt")
    return engine.scan_content(
        content=content,
        file_path="config/settings.xml",
        commit_hash="abc123",
        author="Test Author",
        email="test@example.com",
        commit_date=datetime.now(timezone.utc),
    )


def test_generic_api_key_detects_xml_attribute_value():
    findings = _scan_findings(
        f'<config><entry name="api_key">{STRIPE_TEST_PREFIX}1234567890abcdef123456</entry></config>'
    )

    assert any(finding["rule_id"] == "SEC-RULE-GEN-001" for finding in findings)


def test_generic_api_key_detects_xml_element_value():
    findings = _scan_findings(
        '<config><api_key>AbCdEfGhIjKlMnOpQrStUvWxYz123456</api_key></config>'
    )

    assert any(finding["rule_id"] == "SEC-RULE-GEN-001" for finding in findings)


def test_generic_api_key_does_not_match_xml_key_without_value_delimiter():
    findings = _scan_findings(
        '<config><description>api_key is configured in another service</description></config>'
    )

    assert not any(finding["rule_id"] == "SEC-RULE-GEN-001" for finding in findings)


def test_generic_api_key_detects_xml_value_attribute():
    findings = _scan_findings(
        '<configuration>'
        '<apiKey value="AIzaSyD1234567890abcdefghijklmnopqrstuvwxyz" />'
        '</configuration>'
    )

    assert any(
        finding["rule_id"] == "SEC-RULE-GEN-001"
        for finding in findings
    )


def test_rsa_private_key_detects_complete_pem_block():
    findings = _scan_findings(
        "-----BEGIN RSA PRIVATE KEY-----\n"
        "MIIEowIBAAKCAEA1234567890ABCDEFGHIJKLMNOPQRSTUVWXYZ\n"
        "-----END RSA PRIVATE KEY-----"
    )

    assert any(f["rule_id"] == "SEC-RULE-PK-001" for f in findings)


def test_rsa_private_key_does_not_join_distant_fragments():
    content = (
        "-----BEGIN RSA PRIVATE KEY-----\n"
        "MIIEowIBAAKCAEA1234567890ABCDEFGHIJKLMNOPQRSTUVWXYZ\n"
        + "".join(f"# unrelated filler {i}\n" for i in range(40))
        + "MIIEowIBAAKCAEA9876543210ZYXWVUTSRQPONMLKJIHGFEDC\n"
        "-----END RSA PRIVATE KEY-----"
    )

    findings = _scan_findings(content)

    assert not any(f["rule_id"] == "SEC-RULE-PK-001" for f in findings)


def test_rsa_private_key_detects_encrypted_pem_block():
    findings = _scan_findings(
        "-----BEGIN RSA PRIVATE KEY-----\n"
        "Proc-Type: 4,ENCRYPTED\n"
        "DEK-Info: AES-256-CBC,0123456789ABCDEF\n"
        "\n"
        "MIIEowIBAAKCAEA1234567890ABCDEFGHIJKLMNOPQRSTUVWXYZ\n"
        "-----END RSA PRIVATE KEY-----"
    )

    assert any(f["rule_id"] == "SEC-RULE-PK-001" for f in findings)


def test_rsa_private_key_detects_two_complete_blocks():
    first = (
        "-----BEGIN RSA PRIVATE KEY-----\n"
        "MIIEowIBAAKCAEA1234567890ABCDEFGHIJKLMNOPQRSTUVWXYZ\n"
        "-----END RSA PRIVATE KEY-----"
    )
    second = (
        "-----BEGIN RSA PRIVATE KEY-----\n"
        "MIIEowIBAAKCAEA9876543210ZYXWVUTSRQPONMLKJIHGFEDC\n"
        "-----END RSA PRIVATE KEY-----"
    )

    findings = _scan_findings(
        first + "\n\n# unrelated separator\n\n" + second
    )

    assert sum(
        f["rule_id"] == "SEC-RULE-PK-001"
        for f in findings
    ) == 2