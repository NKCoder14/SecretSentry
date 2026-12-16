# Secret scanner comparison

Corpus: 200 cases (100 positive, 100 negative).

| Scanner | TP | FP | FN | TN | Precision | Recall | F1 |
|---|---:|---:|---:|---:|---:|---:|---:|
| SecretSentry | 100 | 0 | 0 | 100 | 100.0% | 100.0% | 100.0% |
| Gitleaks | 78 | 0 | 22 | 100 | 100.0% | 78.0% | 87.6% |
| TruffleHog | 36 | 0 | 64 | 100 | 100.0% | 36.0% | 52.9% |

## Category results

### SecretSentry

| Category | Positives | Detected | Missed | Negatives | False positives |
|---|---:|---:|---:|---:|---:|
| aws_access_id | 8 | 8 | 0 | 0 | 0 |
| documentation | 0 | 0 | 0 | 10 | 0 |
| generic_api_key | 8 | 8 | 0 | 0 | 0 |
| github_classic | 8 | 8 | 0 | 0 | 0 |
| hard_negative_documentation | 0 | 0 | 0 | 10 | 0 |
| hard_negative_hash | 0 | 0 | 0 | 10 | 0 |
| hard_negative_public_identifier | 0 | 0 | 0 | 10 | 0 |
| hard_negative_unlabelled_numeric_id | 0 | 0 | 0 | 10 | 0 |
| hard_negative_uuid | 0 | 0 | 0 | 10 | 0 |
| hard_positive_aws | 10 | 10 | 0 | 0 | 0 |
| hard_positive_generic | 10 | 10 | 0 | 0 | 0 |
| hard_positive_github | 10 | 10 | 0 | 0 | 0 |
| hard_positive_slack | 10 | 10 | 0 | 0 | 0 |
| hard_positive_stripe | 10 | 10 | 0 | 0 | 0 |
| placeholder | 0 | 0 | 0 | 10 | 0 |
| private_key | 10 | 10 | 0 | 0 | 0 |
| public_firebase_config | 0 | 0 | 0 | 10 | 0 |
| slack_bot | 8 | 8 | 0 | 0 | 0 |
| stripe_secret | 8 | 8 | 0 | 0 | 0 |
| unrelated_entropy | 0 | 0 | 0 | 10 | 0 |
| url | 0 | 0 | 0 | 10 | 0 |

Missed cases: None
False-positive cases: None

### Gitleaks

| Category | Positives | Detected | Missed | Negatives | False positives |
|---|---:|---:|---:|---:|---:|
| aws_access_id | 8 | 0 | 8 | 0 | 0 |
| documentation | 0 | 0 | 0 | 10 | 0 |
| generic_api_key | 8 | 6 | 2 | 0 | 0 |
| github_classic | 8 | 8 | 0 | 0 | 0 |
| hard_negative_documentation | 0 | 0 | 0 | 10 | 0 |
| hard_negative_hash | 0 | 0 | 0 | 10 | 0 |
| hard_negative_public_identifier | 0 | 0 | 0 | 10 | 0 |
| hard_negative_unlabelled_numeric_id | 0 | 0 | 0 | 10 | 0 |
| hard_negative_uuid | 0 | 0 | 0 | 10 | 0 |
| hard_positive_aws | 10 | 1 | 9 | 0 | 0 |
| hard_positive_generic | 10 | 9 | 1 | 0 | 0 |
| hard_positive_github | 10 | 10 | 0 | 0 | 0 |
| hard_positive_slack | 10 | 9 | 1 | 0 | 0 |
| hard_positive_stripe | 10 | 9 | 1 | 0 | 0 |
| placeholder | 0 | 0 | 0 | 10 | 0 |
| private_key | 10 | 10 | 0 | 0 | 0 |
| public_firebase_config | 0 | 0 | 0 | 10 | 0 |
| slack_bot | 8 | 8 | 0 | 0 | 0 |
| stripe_secret | 8 | 8 | 0 | 0 | 0 |
| unrelated_entropy | 0 | 0 | 0 | 10 | 0 |
| url | 0 | 0 | 0 | 10 | 0 |

Missed cases: positive_aws_access_id_01, positive_aws_access_id_02, positive_aws_access_id_03, positive_aws_access_id_04, positive_aws_access_id_05, positive_aws_access_id_06, positive_aws_access_id_07, positive_aws_access_id_08, positive_generic_api_key_03, positive_generic_api_key_05, hard_positive_stripe_08, hard_positive_slack_08, hard_positive_aws_01, hard_positive_aws_02, hard_positive_aws_03, hard_positive_aws_05, hard_positive_aws_06, hard_positive_aws_07, hard_positive_aws_08, hard_positive_aws_09, hard_positive_aws_10, hard_positive_generic_08
False-positive cases: None

### TruffleHog

| Category | Positives | Detected | Missed | Negatives | False positives |
|---|---:|---:|---:|---:|---:|
| aws_access_id | 8 | 0 | 8 | 0 | 0 |
| documentation | 0 | 0 | 0 | 10 | 0 |
| generic_api_key | 8 | 0 | 8 | 0 | 0 |
| github_classic | 8 | 8 | 0 | 0 | 0 |
| hard_negative_documentation | 0 | 0 | 0 | 10 | 0 |
| hard_negative_hash | 0 | 0 | 0 | 10 | 0 |
| hard_negative_public_identifier | 0 | 0 | 0 | 10 | 0 |
| hard_negative_unlabelled_numeric_id | 0 | 0 | 0 | 10 | 0 |
| hard_negative_uuid | 0 | 0 | 0 | 10 | 0 |
| hard_positive_aws | 10 | 0 | 10 | 0 | 0 |
| hard_positive_generic | 10 | 0 | 10 | 0 | 0 |
| hard_positive_github | 10 | 10 | 0 | 0 | 0 |
| hard_positive_slack | 10 | 0 | 10 | 0 | 0 |
| hard_positive_stripe | 10 | 10 | 0 | 0 | 0 |
| placeholder | 0 | 0 | 0 | 10 | 0 |
| private_key | 10 | 0 | 10 | 0 | 0 |
| public_firebase_config | 0 | 0 | 0 | 10 | 0 |
| slack_bot | 8 | 0 | 8 | 0 | 0 |
| stripe_secret | 8 | 8 | 0 | 0 | 0 |
| unrelated_entropy | 0 | 0 | 0 | 10 | 0 |
| url | 0 | 0 | 0 | 10 | 0 |

Missed cases: positive_slack_bot_01, positive_slack_bot_02, positive_slack_bot_03, positive_slack_bot_04, positive_slack_bot_05, positive_slack_bot_06, positive_slack_bot_07, positive_slack_bot_08, positive_aws_access_id_01, positive_aws_access_id_02, positive_aws_access_id_03, positive_aws_access_id_04, positive_aws_access_id_05, positive_aws_access_id_06, positive_aws_access_id_07, positive_aws_access_id_08, positive_generic_api_key_01, positive_generic_api_key_02, positive_generic_api_key_03, positive_generic_api_key_04, positive_generic_api_key_05, positive_generic_api_key_06, positive_generic_api_key_07, positive_generic_api_key_08, positive_private_key_01, positive_private_key_02, positive_private_key_03, positive_private_key_04, positive_private_key_05, positive_private_key_06, positive_private_key_07, positive_private_key_08, positive_private_key_09, positive_private_key_10, hard_positive_slack_01, hard_positive_slack_02, hard_positive_slack_03, hard_positive_slack_04, hard_positive_slack_05, hard_positive_slack_06, hard_positive_slack_07, hard_positive_slack_08, hard_positive_slack_09, hard_positive_slack_10, hard_positive_aws_01, hard_positive_aws_02, hard_positive_aws_03, hard_positive_aws_04, hard_positive_aws_05, hard_positive_aws_06, hard_positive_aws_07, hard_positive_aws_08, hard_positive_aws_09, hard_positive_aws_10, hard_positive_generic_01, hard_positive_generic_02, hard_positive_generic_03, hard_positive_generic_04, hard_positive_generic_05, hard_positive_generic_06, hard_positive_generic_07, hard_positive_generic_08, hard_positive_generic_09, hard_positive_generic_10
False-positive cases: None

## Interpretation notes

- A case counts as detected if at least one finding maps to its labelled file.
- Findings are scored at case level, not by raw finding count; multiple findings in one file count as one detected case.
- Unmapped findings are excluded from TP/FP/FN/TN and listed in the JSON report.
- SecretSentry runtime is detector-only; Gitleaks and TruffleHog timings include filesystem scanning. Runtime is not an apples-to-apples comparison.
- The corpus contains synthetic invalid fixtures. These scores do not establish real-world detection accuracy.
- Historical Git detection is reported separately and is not included in current-tree corpus metrics.
