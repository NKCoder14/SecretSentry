from datetime import datetime, timezone

from app.detection.engine import DetectionEngine, _is_public_firebase_config_match

STRIPE_RESTRICTED_PREFIX = "rk_" + "live_"

def scan(content: str, path: str = "fixture.txt") -> list[dict]:
    return DetectionEngine(salt=b"benchmark-regression-test-salt").scan_content(
        content=content,
        file_path=path,
        commit_hash="test",
        author="test",
        email="test@example.invalid",
        commit_date=datetime.now(timezone.utc),
    )


def test_stripe_restricted_key_is_detected():
    content = (
        '{"STRIPE_RESTRICTED_KEY": "'
        + STRIPE_RESTRICTED_PREFIX
        + 'ATmuiFWQOtnHiKx3UHaTX0oQ7SLYs62L"}'
    )
    findings = scan(content, "stripe.json")
    assert any(f["rule_id"] == "SEC-RULE-STR-005" for f in findings)

def test_generic_api_key_assignment_is_detected():
    content = "api_key=ct_test_5u1zZTj6iJ4ZLbrQmxN1USgyyYnCueNHREPmICku"
    findings = scan(content, "generic.env")
    assert any(f["rule_id"] == "SEC-RULE-GEN-001" for f in findings)


def test_service_token_json_is_detected():
    content = '{"SERVICE_TOKEN": "ct_test_F7mgumYeZk9T189eNbNEtNVvmLDveTjalqgN3q7o"}'
    findings = scan(content, "generic.json")
    assert any(f["rule_id"] == "SEC-RULE-GEN-001" for f in findings)


def test_service_token_typescript_is_detected():
    content = "export const SERVICE_TOKEN = 'ct_test_wM8LFDfMerGLzKUC4aHIrVweihadMMHqKi9XbzZZ';"
    findings = scan(content, "generic.ts")
    assert any(f["rule_id"] == "SEC-RULE-GEN-001" for f in findings)


def test_xml_entry_with_service_token_is_detected():
    content = '<config><entry name="SERVICE_TOKEN">ct_test_KCZINHTNabr7LM2wbmD1oF2q7ZoGMy79VX9A3wbp</entry></config>'
    findings = scan(content, "generic.xml")
    assert any(f["rule_id"] == "SEC-RULE-GEN-001" for f in findings)


def test_xml_entry_with_client_secret_is_detected():
    content = '<config><entry name="CLIENT_SECRET">ct_test_8TwI6mRFBrU8g2lBQQnQKUFXLQjmdeJn9uSgdNbM</entry></config>'
    findings = scan(content, "generic.xml")
    assert any(f["rule_id"] == "SEC-RULE-GEN-001" for f in findings)


def test_public_firebase_config_api_key_is_not_reported_as_generic_secret():
    content = """export const firebaseConfig = {
      apiKey: "AIzaSyExamplePublicClientKey0123456789",
      authDomain: "app-1.firebaseapp.com",
      projectId: "demo-project-1"
    };"""
    assert _is_public_firebase_config_match(content, content.index("apiKey"))


def test_api_key_outside_firebase_config_is_not_suppressed():
    content = """export const firebaseConfig = {
      authDomain: "app-1.firebaseapp.com",
      projectId: "demo-project-1"
    };
    const service = { apiKey: "ct_test_12345678901234567890" };"""
    assert not _is_public_firebase_config_match(content, content.rindex("apiKey"))


def test_non_firebase_api_key_is_not_suppressed():
    content = 'const config = { apiKey: "AIzaSyExamplePublicClientKey0123456789" };'
    assert not _is_public_firebase_config_match(content, content.index("apiKey"))


def test_public_firebase_config_api_key_is_not_reported_by_entropy_detector():
    content = """export const firebaseConfig = {
      apiKey: "AIzav4RrLOh1yO6h1odBSGkgk8dDBv7uMu1yDzR",
      authDomain: "app-1.firebaseapp.com",
      projectId: "demo-project-1"
    };"""
    findings = scan(content, "firebase.ts")
    assert not any(
        f["rule_id"] in {"SEC-RULE-GEN-001", "SEC-RULE-ENTROPY-001"}
        for f in findings
    )
