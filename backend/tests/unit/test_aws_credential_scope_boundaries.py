from app.detection.aws_credentials import (
    COMPLETE_CREDENTIAL_PAIR, IDENTIFIER_ONLY, PAIRING_UNASSESSED,
    SECRET_COMPONENT_ONLY, assess_aws_credential,
)

AWS_ID = "AKIA" + "A1B2C3D4E5F6G7H8"
AWS_SECRET = "aB3dE5gH7jK9mN2pQ4rS6tU8vW0xY1zA2bC4dE6f"
ID_RULE = "SEC-RULE-AWS-ID-001"
SECRET_RULE = "SEC-RULE-AWS-001"


def assess(content, rule, value):
    return assess_aws_credential(content, content.index(value), rule, is_historical=False)


def test_json_same_object_pairs():
    text = '{"profile":{"aws_access_key_id":"' + AWS_ID + '","aws_secret_access_key":"' + AWS_SECRET + '"}}'
    assert assess(text, ID_RULE, AWS_ID) == COMPLETE_CREDENTIAL_PAIR
    assert assess(text, SECRET_RULE, AWS_SECRET) == COMPLETE_CREDENTIAL_PAIR


def test_json_different_objects_do_not_pair():
    text = '{"a":{"aws_access_key_id":"' + AWS_ID + '"},"b":{"aws_secret_access_key":"' + AWS_SECRET + '"}}'
    assert assess(text, ID_RULE, AWS_ID) == IDENTIFIER_ONLY
    assert assess(text, SECRET_RULE, AWS_SECRET) == SECRET_COMPONENT_ONLY


def test_json_different_array_items_do_not_pair():
    text = '[{"aws_access_key_id":"' + AWS_ID + '"},{"aws_secret_access_key":"' + AWS_SECRET + '"}]'
    assert assess(text, ID_RULE, AWS_ID) == IDENTIFIER_ONLY
    assert assess(text, SECRET_RULE, AWS_SECRET) == SECRET_COMPONENT_ONLY


def test_json_nested_objects_do_not_cross_pair():
    text = '{"p":{"id":{"aws_access_key_id":"' + AWS_ID + '"},"secret":{"aws_secret_access_key":"' + AWS_SECRET + '"}}}'
    assert assess(text, ID_RULE, AWS_ID) == IDENTIFIER_ONLY
    assert assess(text, SECRET_RULE, AWS_SECRET) == SECRET_COMPONENT_ONLY


def test_yaml_same_mapping_pairs():
    text = 'profile:\n  aws_access_key_id: ' + AWS_ID + '\n  aws_secret_access_key: ' + AWS_SECRET + '\n'
    assert assess(text, ID_RULE, AWS_ID) == COMPLETE_CREDENTIAL_PAIR
    assert assess(text, SECRET_RULE, AWS_SECRET) == COMPLETE_CREDENTIAL_PAIR


def test_yaml_different_mappings_do_not_pair():
    text = 'a:\n  aws_access_key_id: ' + AWS_ID + '\nb:\n  aws_secret_access_key: ' + AWS_SECRET + '\n'
    assert assess(text, ID_RULE, AWS_ID) == IDENTIFIER_ONLY
    assert assess(text, SECRET_RULE, AWS_SECRET) == SECRET_COMPONENT_ONLY


def test_yaml_different_sequence_items_do_not_pair():
    text = 'profiles:\n  - aws_access_key_id: ' + AWS_ID + '\n  - aws_secret_access_key: ' + AWS_SECRET + '\n'
    assert assess(text, ID_RULE, AWS_ID) == IDENTIFIER_ONLY
    assert assess(text, SECRET_RULE, AWS_SECRET) == SECRET_COMPONENT_ONLY


def test_yaml_document_separator_is_boundary():
    text = '---\np:\n  aws_access_key_id: ' + AWS_ID + '\n---\np:\n  aws_secret_access_key: ' + AWS_SECRET + '\n'
    assert assess(text, ID_RULE, AWS_ID) == IDENTIFIER_ONLY
    assert assess(text, SECRET_RULE, AWS_SECRET) == SECRET_COMPONENT_ONLY


def test_ambiguous_yaml_flow_style_is_unassessed():
    text = 'profile: { aws_access_key_id: ' + AWS_ID + ', aws_secret_access_key: ' + AWS_SECRET + ' }\n'
    assert assess(text, ID_RULE, AWS_ID) == PAIRING_UNASSESSED


def test_plain_assignment_text_preserves_pairing():
    text = 'aws_access_key_id = ' + AWS_ID + '\naws_secret_access_key = ' + AWS_SECRET + '\n'
    assert assess(text, ID_RULE, AWS_ID) == COMPLETE_CREDENTIAL_PAIR
    assert assess(text, SECRET_RULE, AWS_SECRET) == COMPLETE_CREDENTIAL_PAIR
