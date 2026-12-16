# AWS pairing classification benchmark

## Run

From the `backend` directory:

```powershell
python tools/benchmark/aws_pairing_benchmark.py
```

The script writes `tools/benchmark/aws-pairing-results.json`.

## What it measures

It calls `assess_aws_credential()` directly and checks whether detected AWS
credential components receive the expected `credential_assessment` value.

The scored cases cover:
- ID-only and secret-only INI profile entries
- A complete pair in one INI profile
- Credentials split across two INI profiles
- Components outside the configured line-distance threshold
- A historical single-line finding that must remain unassessed

JSON and YAML cross-object cases are included as **boundary probes**, not scored
cases. The current helper uses INI section headers as hard boundaries; it does
not parse JSON/YAML object or mapping scopes. Those probes make this limitation
visible without disguising it as a passing result or lowering the supported-scope
score.

## Important limitations

This is a pairing-classification unit benchmark, not a full scanner benchmark.
It does not test whether the detection engine finds the secret, whether findings
are serialized correctly, repository/Git-history traversal, API behavior, or
end-to-end scan time. The fixture values are synthetic and must not be used as
real credentials.
