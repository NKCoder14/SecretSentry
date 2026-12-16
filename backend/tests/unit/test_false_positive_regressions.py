"""Regression tests for false positives found in the 100-case benchmark."""

from app.detection.engine import is_likely_placeholder
from app.detection.rules import RULE_PREFILTER_KEYWORDS, get_all_rules


def _aws_account_rule():
    return next(
        rule for rule in get_all_rules()
        if rule.rule_id == "SEC-RULE-AWS-ID-002"
    )


def test_unlabelled_twelve_digit_value_is_not_an_aws_account_id():
    rule = _aws_account_rule()
    assert list(rule.pattern.finditer("messagingSenderId: 100000000001")) == []


def test_explicit_aws_account_id_is_detected_and_extracts_only_digits():
    rule = _aws_account_rule()
    match = rule.pattern.search('aws_account_id = "123456789012"')
    assert match is not None
    assert next(group for group in match.groups() if group) == "123456789012"


def test_aws_account_id_in_arn_is_detected_and_extracts_only_digits():
    rule = _aws_account_rule()
    match = rule.pattern.search(
        "arn:aws:iam::123456789012:role/example"
    )
    assert match is not None
    assert next(group for group in match.groups() if group) == "123456789012"


def test_aws_account_rule_prefilter_allows_supported_contexts():
    keywords = RULE_PREFILTER_KEYWORDS["SEC-RULE-AWS-ID-002"]
    assert "aws_account_id" in keywords
    assert "arn:aws:" in keywords


def test_sentence_punctuation_does_not_hide_placeholder():
    assert is_likely_placeholder("TOKEN_GOES_HERE.")
    assert is_likely_placeholder("token_goes_here,")
    assert is_likely_placeholder("API_KEY_GOES_HERE!")


def test_realistic_token_value_is_not_treated_as_placeholder():
    assert not is_likely_placeholder("a8F3kLm9Q2vR7xT4pN6wZ1cB")
