"""Conservative AWS credential-pair assessment with structural boundaries."""
from __future__ import annotations

import json
import re
from bisect import bisect_right

AWS_ID_ASSIGNMENT = re.compile(
    r"(?i)\baws[_-]?access[_-]?key[_-]?id\b[^\r\n]{0,100}?\b(AKIA[0-9A-Z]{16})\b"
)
AWS_SECRET_ASSIGNMENT = re.compile(
    r"(?i)\baws[_-]?secret[_-]?access[_-]?key\b[^\r\n]{0,100}?\b([A-Za-z0-9/+=]{40})\b"
)
INI_SECTION_HEADER = re.compile(r'^\s*\[([^\]\r\n{}"]+)\]\s*(?:[;#].*)?$')
YAML_KEY_VALUE = re.compile(r"^(?:-\s*)?(?P<key>[^:#][^:]*?):(?:\s*(?P<value>.*))?$")

MAX_PAIR_LINE_DISTANCE = 3
NOT_APPLICABLE = "NOT_APPLICABLE"
IDENTIFIER_ONLY = "IDENTIFIER_ONLY"
SECRET_COMPONENT_ONLY = "SECRET_COMPONENT_ONLY"
COMPLETE_CREDENTIAL_PAIR = "COMPLETE_CREDENTIAL_PAIR"
PAIRING_UNASSESSED = "PAIRING_UNASSESSED"


def _line_number(content: str, offset: int) -> int:
    return content.count("\n", 0, offset)


def _json_scopes(content: str, offsets: list[int]) -> list[tuple[int, ...]] | None:
    try:
        json.loads(content)
    except (json.JSONDecodeError, TypeError):
        return None
    ordered = sorted(enumerate(offsets), key=lambda item: item[1])
    results: list[tuple[int, ...] | None] = [None] * len(offsets)
    stack: list[int] = []
    in_string = escaped = False
    target = 0
    for pos, char in enumerate(content):
        while target < len(ordered) and ordered[target][1] <= pos:
            index, _ = ordered[target]
            results[index] = tuple(stack)
            target += 1
        if in_string:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == '"':
                in_string = False
            continue
        if char == '"':
            in_string = True
        elif char == "{":
            stack.append(pos)
        elif char == "}":
            if not stack:
                return None
            stack.pop()
    while target < len(ordered):
        index, _ = ordered[target]
        results[index] = tuple(stack)
        target += 1
    if stack or any(scope is None for scope in results):
        return None
    return [scope for scope in results if scope is not None]


def _yaml_scopes(content: str, offsets: list[int]) -> list[tuple[int, ...]] | None:
    lines = content.splitlines(keepends=True)
    starts: list[int] = []
    cursor = 0
    for line in lines:
        starts.append(cursor)
        cursor += len(line)
    if "\t" in content:
        return None
    if any(token in content for token in ("&", "*", "<<:", "|", ">")) or re.search(r"[{}\[\]]", content):
        return None
    if not any(
        line.strip() in {"---", "..."}
        or YAML_KEY_VALUE.match(line.strip().split("#", 1)[0])
        for line in lines
    ):
        return None

    stack: list[tuple[int, int]] = []
    next_scope = 0
    document = 0
    scope_by_line: dict[int, tuple[int, ...]] = {}

    for line_no, raw in enumerate(lines):
        line = raw.rstrip("\r\n")
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            scope_by_line[line_no] = (document, *(sid for _, sid in stack))
            continue
        if stripped in {"---", "..."}:
            document += 1
            stack.clear()
            scope_by_line[line_no] = (document,)
            continue

        indent = len(line) - len(line.lstrip(" "))
        body = line[indent:].split("#", 1)[0].rstrip()
        while stack and indent <= stack[-1][0]:
            stack.pop()

        if body.startswith("- "):
            next_scope += 1
            stack.append((indent, next_scope))
            body = body[2:].lstrip()

        scope_by_line[line_no] = (document, *(sid for _, sid in stack))
        match = YAML_KEY_VALUE.match(body)
        if not match:
            if any(mark in body for mark in ("{", "}", "[", "]")):
                return None
            continue
        value = (match.group("value") or "").strip()
        if value == "":
            next_scope += 1
            stack.append((indent, next_scope))

    scopes = []
    for offset in offsets:
        line_no = bisect_right(starts, offset) - 1
        if line_no not in scope_by_line:
            return None
        scopes.append(scope_by_line[line_no])
    return scopes


def _scope_ids(content: str, offsets: list[int]) -> tuple[list[tuple[int, ...]] | None, str]:
    # INI profiles also begin with "[" (for example, [default]). Detect
    # section headers before JSON arrays, otherwise valid INI files are
    # incorrectly sent to json.loads() and become PAIRING_UNASSESSED.
    if any(INI_SECTION_HEADER.match(line) for line in content.splitlines()):
        section_ids = []
        current = 0
        for line in content.splitlines():
            if INI_SECTION_HEADER.match(line):
                current += 1
            section_ids.append((current,))
        result = []
        for offset in offsets:
            line_no = _line_number(content, offset)
            if line_no >= len(section_ids):
                return None, "ini"
            result.append(section_ids[line_no])
        return result, "ini"

    stripped = content.lstrip()
    if stripped.startswith("{") or stripped.startswith("["):
        return _json_scopes(content, offsets), "json"

    yaml = _yaml_scopes(content, offsets)
    if yaml is not None:
        return yaml, "yaml"
    if re.search(r"(?m)^\s*[^#\s][^:\r\n]*:\s*(?:$|[^ ])", content):
        return None, "yaml_ambiguous"
    return None, "plain"


def assess_aws_credential(
    content: str, match_start: int, rule_id: str, *, is_historical: bool
) -> str:
    """Assess explicit AWS assignments without pairing across known scopes."""
    if rule_id == "SEC-RULE-AWS-ID-001":
        counterparts = list(AWS_SECRET_ASSIGNMENT.finditer(content))
        standalone = IDENTIFIER_ONLY
    elif rule_id in {"SEC-RULE-AWS-001", "SEC-RULE-AWS-002"}:
        counterparts = list(AWS_ID_ASSIGNMENT.finditer(content))
        standalone = SECRET_COMPONENT_ONLY
    else:
        return NOT_APPLICABLE

    target_line = _line_number(content, match_start)
    nearby = [
        match for match in counterparts
        if abs(target_line - _line_number(content, match.start())) <= MAX_PAIR_LINE_DISTANCE
    ]
    if nearby:
        scopes, kind = _scope_ids(
            content, [match_start, *(match.start() for match in nearby)]
        )
        if kind == "plain":
            return COMPLETE_CREDENTIAL_PAIR
        if scopes is None:
            return PAIRING_UNASSESSED
        if any(scope == scopes[0] for scope in scopes[1:]):
            return COMPLETE_CREDENTIAL_PAIR

    if is_historical and "\n" not in content:
        return PAIRING_UNASSESSED
    return standalone
