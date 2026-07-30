"""Tabular views and comparison helpers for the Streamlit interface."""

from __future__ import annotations

from collections import Counter
from typing import Any, Iterable

from .model import HL7Message, Profile, ValidationIssue, ValidationResult


def segment_rows(message: HL7Message) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for segment in message.segments:
        rows.append(
            {
                "line": segment.line,
                "segment": segment.name,
                "occurrence": segment.occurrence,
                "field_count": segment.field_count(),
                "raw": segment.raw,
            }
        )
    return rows


def field_rows(message: HL7Message, segment_name: str, occurrence: int = 1) -> list[dict[str, Any]]:
    segment = message.segment(segment_name, occurrence)
    if not segment:
        return []
    rows: list[dict[str, Any]] = []
    start = 1
    end = segment.field_count()
    for field_number in range(start, end + 1):
        value = segment.get(field_number)
        repetitions = value.split(message.delimiters.repetition) if value else [""]
        rows.append(
            {
                "path": f"{segment.name}[{occurrence}]-{field_number}",
                "field": field_number,
                "repetitions": len(repetitions) if value else 0,
                "length": len(value),
                "value": value,
            }
        )
    return rows


def profile_segment_rows(profile: Profile) -> list[dict[str, Any]]:
    return [
        {
            "segment": rule.name,
            "name": rule.long_name,
            "usage": rule.usage,
            "min": rule.min_occurs,
            "max": "*" if rule.max_occurs is None else rule.max_occurs,
            "fields": len(rule.fields),
            "description": rule.description,
        }
        for rule in profile.segment_rules
    ]


def profile_field_rows(profile: Profile, segment_name: str | None = None) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for segment in profile.segment_rules:
        if segment_name and segment.name != segment_name:
            continue
        for rule in segment.fields:
            rows.append(
                {
                    "path": rule.path,
                    "name": rule.name,
                    "usage": rule.usage,
                    "cardinality": f"[{rule.min_repeats}..{'*' if rule.max_repeats is None else rule.max_repeats}]",
                    "datatype": rule.datatype,
                    "length": _length_text(rule.min_length, rule.max_length),
                    "table": rule.table or "",
                    "fixed": rule.fixed_value or "",
                    "allowed": ", ".join(rule.allowed_values),
                    "condition": str(dict(rule.condition)) if rule.condition else "",
                    "description": rule.description,
                }
            )
    return rows


def _length_text(minimum: int | None, maximum: int | None) -> str:
    if minimum is None and maximum is None:
        return ""
    if minimum is None:
        return f"≤ {maximum}"
    if maximum is None:
        return f"≥ {minimum}"
    return f"{minimum}..{maximum}"


def issue_rows(issues: Iterable[ValidationIssue]) -> list[dict[str, Any]]:
    return [issue.to_dict() for issue in issues]


def result_comparison(left: ValidationResult, right: ValidationResult) -> dict[str, Any]:
    left_set = {issue.fingerprint: issue for issue in left.issues}
    right_set = {issue.fingerprint: issue for issue in right.issues}
    added = [right_set[key] for key in sorted(right_set.keys() - left_set.keys())]
    resolved = [left_set[key] for key in sorted(left_set.keys() - right_set.keys())]
    shared = [right_set[key] for key in sorted(left_set.keys() & right_set.keys())]
    return {
        "summary": {
            "left_status": left.status,
            "right_status": right.status,
            "error_delta": right.errors - left.errors,
            "warning_delta": right.warnings - left.warnings,
            "info_delta": right.infos - left.infos,
            "added": len(added),
            "resolved": len(resolved),
            "unchanged": len(shared),
        },
        "added": added,
        "resolved": resolved,
        "unchanged": shared,
    }


def issue_category_counts(result: ValidationResult) -> list[dict[str, Any]]:
    counts = Counter((issue.severity, issue.category) for issue in result.issues)
    return [
        {"severity": severity, "category": category, "count": count}
        for (severity, category), count in sorted(counts.items())
    ]
