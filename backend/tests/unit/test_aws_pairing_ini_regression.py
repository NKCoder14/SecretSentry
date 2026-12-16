from app.detection.aws_credentials import (
    COMPLETE_CREDENTIAL_PAIR,
    IDENTIFIER_ONLY,
    SECRET_COMPONENT_ONLY,
    assess_aws_credential,
)

AWS_ID = "AKIA" + "A1B2C3D4E5F6G7H8"
AWS_SECRET = "aB3dE5gH7jK9mN2pQ4rS6tU8vW0xY1zA2bC4dE6f"


def assess(content, rule_id, value):
    return assess_aws_credential(
        content,
        content.index(value),
        rule_id,
        is_historical=False,
    )


def test_ini_header_is_not_misclassified_as_json_array():
    content = (
        "[default]\n"
        f"aws_access_key_id = {AWS_ID}\n"
        f"aws_secret_access_key = {AWS_SECRET}\n"
    )
    assert assess(content, "SEC-RULE-AWS-ID-001", AWS_ID) == COMPLETE_CREDENTIAL_PAIR
    assert assess(content, "SEC-RULE-AWS-001", AWS_SECRET) == COMPLETE_CREDENTIAL_PAIR


def test_ini_profiles_remain_separate():
    content = (
        "[profile-a]\n"
        f"aws_access_key_id = {AWS_ID}\n"
        "\n"
        "[profile-b]\n"
        f"aws_secret_access_key = {AWS_SECRET}\n"
    )
    assert assess(content, "SEC-RULE-AWS-ID-001", AWS_ID) == IDENTIFIER_ONLY
    assert assess(content, "SEC-RULE-AWS-001", AWS_SECRET) == SECRET_COMPONENT_ONLY


def test_json_array_still_uses_json_scope_detection():
    content = (
        '[{"aws_access_key_id":"' + AWS_ID + '"},'
        '{"aws_secret_access_key":"' + AWS_SECRET + '"}]'
    )
    assert assess(content, "SEC-RULE-AWS-ID-001", AWS_ID) == IDENTIFIER_ONLY
    assert assess(content, "SEC-RULE-AWS-001", AWS_SECRET) == SECRET_COMPONENT_ONLY
