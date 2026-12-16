from datetime import datetime, timezone

from app.detection.deduplication import DeduplicationEngine


def make_occurrence(*, offset, line=2, commit="abc123", presence="CURRENT_HEAD"):
    return {
        "occurrence_id": f"occ-{offset}-{commit}",
        "_dedup_offset": offset,
        "file_path": "config/settings.py",
        "line_number": line,
        "commit_hash": commit,
        "commit_date": datetime.now(timezone.utc),
        "commit_author": "Test Author <test@example.com>",
        "presence": presence,
        "context_lines": [],
    }


def add(engine, occurrence, rule_id="SEC-RULE-GEN-001"):
    return engine.add_occurrence(
        secret="synthetic-secret-value-123",
        masked_value="synthetic********123",
        occurrence=occurrence,
        rule_id=rule_id,
        rule_name=rule_id,
        category="GENERIC_SECRET",
        severity="HIGH",
        confidence="HIGH",
    )


def test_same_secret_same_source_offset_is_counted_once():
    engine = DeduplicationEngine(salt=b"x" * 32)

    add(engine, make_occurrence(offset=14), "SEC-RULE-GEN-001")
    add(engine, make_occurrence(offset=14), "SEC-RULE-TEST-001")

    finding = engine.get_findings()[0]
    assert finding["total_occurrences"] == 1
    assert len(finding["occurrences"]) == 1


def test_same_secret_twice_on_one_line_remains_two_occurrences():
    engine = DeduplicationEngine(salt=b"x" * 32)

    add(engine, make_occurrence(offset=14))
    add(engine, make_occurrence(offset=72))

    finding = engine.get_findings()[0]
    assert finding["total_occurrences"] == 2
    assert len(finding["occurrences"]) == 2


def test_same_secret_in_different_commits_remains_two_occurrences():
    engine = DeduplicationEngine(salt=b"x" * 32)

    add(engine, make_occurrence(offset=14, commit="commit-a"))
    add(engine, make_occurrence(offset=14, commit="commit-b", presence="HISTORICAL_ONLY"))

    finding = engine.get_findings()[0]
    assert finding["total_occurrences"] == 2
    assert finding["presence"] == "BOTH_CURRENT_AND_HISTORICAL"


def test_internal_offset_is_not_exposed_in_findings():
    engine = DeduplicationEngine(salt=b"x" * 32)
    add(engine, make_occurrence(offset=14))

    finding = engine.get_findings()[0]
    assert "_occurrence_keys" not in finding
    assert "_dedup_offset" not in finding["occurrences"][0]



def test_occurrences_without_offsets_preserve_legacy_counting():
    engine = DeduplicationEngine(salt=b"x" * 32)

    first = make_occurrence(offset=14)
    second = make_occurrence(offset=14)
    first.pop("_dedup_offset")
    second.pop("_dedup_offset")

    add(engine, first, "SEC-RULE-GEN-001")
    add(engine, second, "SEC-RULE-TEST-001")

    finding = engine.get_findings()[0]
    assert finding["total_occurrences"] == 2
    assert len(finding["occurrences"]) == 2
