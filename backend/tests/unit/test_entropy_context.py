'''Context-aware entropy detector regression tests.'''

from app.detection.entropy import extract_entropy_candidates


def test_public_firebase_config_fields_are_not_entropy_findings():
    content = '''
authDomain = "shecares-a6575.firebaseapp.com"
projectId = "shecares-a6575"
storageBucket = "shecares-a6575.firebasestorage.app"
'''
    assert extract_entropy_candidates(content) == []


def test_credential_like_fields_are_still_entropy_scanned():
    candidate = "a1b2c3d4e5f678901234567890abcdef"
    content = f'api_key = "{candidate}"'
    results = extract_entropy_candidates(content)
    assert any(value == candidate for value, *_ in results)


def test_public_field_suppression_is_exact_not_file_wide():
    candidate = "QmFzZTY0RW5jb2RlZFNlY3JldEtleTEyMzQ1"
    content = f'''
authDomain = "shecares-a6575.firebaseapp.com"
api_key = "{candidate}"
'''
    results = extract_entropy_candidates(content)
    assert any(value == candidate for value, *_ in results)


def test_entropy_supports_compound_and_camel_case_credential_names():
    candidate = "QmFzZTY0RW5jb2RlZFNlY3JldEtleTEyMzQ1"
    content = f'''
private_key = "{candidate}"
clientSecret = "{candidate}"
refresh-token = {candidate}
'''
    results = extract_entropy_candidates(content)
    detected_values = [value for value, *_ in results]
    assert detected_values.count(candidate) == 3


def test_entropy_ignores_unrelated_high_entropy_assignments():
    candidate = "QmFzZTY0RW5jb2RlZFNlY3JldEtleTEyMzQ1"
    content = f'build_id = "{candidate}"\nmonkey = "{candidate}"'
    assert extract_entropy_candidates(content) == []


def test_entropy_supports_unquoted_credential_assignments():
    candidate = "a1b2c3d4e5f678901234567890abcdef"
    content = f"ACCESS_TOKEN={candidate}"
    results = extract_entropy_candidates(content)
    assert any(value == candidate for value, *_ in results)


def test_public_firebase_camel_case_fields_remain_suppressed():
    content = '''
authDomain = "shecares-a6575.firebaseapp.com"
projectId = "shecares-a6575"
storageBucket = "shecares-a6575.firebasestorage.app"
'''
    assert extract_entropy_candidates(content) == []


def test_incomplete_github_token_fragment_is_not_entropy_finding():
    content = "GITHUB_TOKEN=ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ"
    results = extract_entropy_candidates(content)

    assert not any(
        value.startswith("ghp_")
        for value, *_ in results
    )