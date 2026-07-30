from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any, Iterable, Mapping, Sequence


USAGE_ORDER = {"R": 0, "RE": 1, "C": 2, "O": 3, "X": 4}
SEVERITY_ORDER = {"error": 0, "warning": 1, "info": 2}


@dataclass(frozen=True)
class Delimiters:
    field: str = "|"
    component: str = "^"
    repetition: str = "~"
    escape: str = "\\"
    subcomponent: str = "&"
    truncation: str = "#"

    @property
    def encoding_characters(self) -> str:
        return f"{self.component}{self.repetition}{self.escape}{self.subcomponent}"

    def as_dict(self) -> dict[str, str]:
        return asdict(self)


@dataclass
class HL7Segment:
    name: str
    fields: list[str]
    raw: str
    line: int
    occurrence: int = 1

    def get(self, field_number: int, default: str = "") -> str:
        """Return a one-based HL7 field, with special handling for MSH-1/MSH-2."""
        if field_number < 1:
            return default
        if self.name == "MSH":
            if field_number == 1:
                return self.raw[3:4] if len(self.raw) >= 4 else default
            index = field_number - 2
        else:
            index = field_number - 1
        return self.fields[index] if 0 <= index < len(self.fields) else default

    def field_count(self) -> int:
        return len(self.fields) + (1 if self.name == "MSH" else 0)


@dataclass
class HL7Message:
    raw: str
    normalized: str
    segments: list[HL7Segment]
    delimiters: Delimiters
    envelope_segments: list[str] = field(default_factory=list)
    parse_notices: list[str] = field(default_factory=list)
    source_name: str = "pasted message"
    message_index: int = 1

    def segment(self, name: str, occurrence: int = 1) -> HL7Segment | None:
        matches = [segment for segment in self.segments if segment.name == name]
        return matches[occurrence - 1] if 0 < occurrence <= len(matches) else None

    def segments_named(self, name: str) -> list[HL7Segment]:
        return [segment for segment in self.segments if segment.name == name]

    def first_value(
        self,
        segment_name: str,
        field_number: int,
        component: int | None = None,
        subcomponent: int | None = None,
        repetition: int = 1,
        segment_occurrence: int = 1,
    ) -> str:
        segment = self.segment(segment_name, segment_occurrence)
        if not segment:
            return ""
        field_value = segment.get(field_number)
        reps = field_value.split(self.delimiters.repetition)
        if repetition < 1 or repetition > len(reps):
            return ""
        value = reps[repetition - 1]
        if component is not None:
            components = value.split(self.delimiters.component)
            if component < 1 or component > len(components):
                return ""
            value = components[component - 1]
        if subcomponent is not None:
            subcomponents = value.split(self.delimiters.subcomponent)
            if subcomponent < 1 or subcomponent > len(subcomponents):
                return ""
            value = subcomponents[subcomponent - 1]
        return value

    @property
    def msh(self) -> HL7Segment | None:
        return self.segment("MSH")

    @property
    def message_code(self) -> str:
        return self.first_value("MSH", 9, component=1)

    @property
    def trigger_event(self) -> str:
        return self.first_value("MSH", 9, component=2)

    @property
    def message_structure(self) -> str:
        return self.first_value("MSH", 9, component=3)

    @property
    def version(self) -> str:
        return self.first_value("MSH", 12, component=1)

    @property
    def control_id(self) -> str:
        return self.first_value("MSH", 10)

    @property
    def profile_ids(self) -> list[tuple[str, str, str, str]]:
        msh = self.msh
        if not msh:
            return []
        raw = msh.get(21)
        result: list[tuple[str, str, str, str]] = []
        for repetition in raw.split(self.delimiters.repetition) if raw else []:
            parts = repetition.split(self.delimiters.component)
            result.append(tuple((parts + ["", "", "", ""])[:4]))
        return result

    def segment_counts(self) -> dict[str, int]:
        counts: dict[str, int] = {}
        for segment in self.segments:
            counts[segment.name] = counts.get(segment.name, 0) + 1
        return counts


@dataclass(frozen=True)
class ValueSet:
    id: str
    name: str
    codes: Mapping[str, str]
    case_sensitive: bool = True
    extensible: bool = False
    source: str = "Built-in"

    def contains(self, code: str) -> bool:
        if self.case_sensitive:
            return code in self.codes
        lowered = code.casefold()
        return any(candidate.casefold() == lowered for candidate in self.codes)

    def display_for(self, code: str) -> str | None:
        if self.case_sensitive:
            return self.codes.get(code)
        lowered = code.casefold()
        for candidate, display in self.codes.items():
            if candidate.casefold() == lowered:
                return display
        return None


@dataclass(frozen=True)
class FieldRule:
    segment: str
    field: int
    name: str
    usage: str = "O"
    min_repeats: int = 0
    max_repeats: int | None = 1
    datatype: str = "ST"
    min_length: int | None = None
    max_length: int | None = None
    table: str | None = None
    allowed_values: tuple[str, ...] = ()
    fixed_value: str | None = None
    pattern: str | None = None
    component: int | None = None
    subcomponent: int | None = None
    condition: Mapping[str, Any] | None = None
    description: str = ""

    @property
    def path(self) -> str:
        suffix = ""
        if self.component is not None:
            suffix += f".{self.component}"
        if self.subcomponent is not None:
            suffix += f".{self.subcomponent}"
        return f"{self.segment}-{self.field}{suffix}"


@dataclass(frozen=True)
class SegmentRule:
    name: str
    long_name: str
    usage: str = "O"
    min_occurs: int = 0
    max_occurs: int | None = None
    fields: tuple[FieldRule, ...] = ()
    description: str = ""


@dataclass(frozen=True)
class ConformanceStatement:
    id: str
    text: str
    severity: str = "error"
    category: str = "conformance"
    executable: bool = False


@dataclass(frozen=True)
class Profile:
    id: str
    name: str
    group: str
    oid: str
    version: str
    message_code: str
    trigger_event: str
    message_structure: str
    role: str
    release: str
    description: str
    segment_rules: tuple[SegmentRule, ...]
    value_sets: Mapping[str, ValueSet] = field(default_factory=dict)
    conformance_statements: tuple[ConformanceStatement, ...] = ()
    aliases: tuple[str, ...] = ()
    flags: Mapping[str, Any] = field(default_factory=dict)
    source: str = "Built-in clean-room profile"
    imported: bool = False

    @property
    def message_type(self) -> str:
        return "^".join(
            part for part in (self.message_code, self.trigger_event, self.message_structure) if part
        )

    def segment_rule(self, name: str) -> SegmentRule | None:
        return next((rule for rule in self.segment_rules if rule.name == name), None)

    def field_rules(self) -> list[FieldRule]:
        return [field_rule for segment in self.segment_rules for field_rule in segment.fields]

    def to_dict(self) -> dict[str, Any]:
        result = asdict(self)
        result["value_sets"] = {
            key: asdict(value_set) for key, value_set in self.value_sets.items()
        }
        return result


@dataclass(frozen=True)
class Location:
    line: int | None = None
    segment: str | None = None
    segment_occurrence: int | None = None
    field: int | None = None
    repetition: int | None = None
    component: int | None = None
    subcomponent: int | None = None

    @property
    def path(self) -> str:
        if not self.segment:
            return "MESSAGE"
        path = self.segment
        if self.segment_occurrence:
            path += f"[{self.segment_occurrence}]"
        if self.field:
            path += f"-{self.field}"
        if self.repetition:
            path += f"[{self.repetition}]"
        if self.component:
            path += f".{self.component}"
        if self.subcomponent:
            path += f".{self.subcomponent}"
        return path


@dataclass(frozen=True)
class ValidationIssue:
    severity: str
    code: str
    category: str
    message: str
    location: Location = field(default_factory=Location)
    value: str = ""
    expected: str = ""
    profile_rule: str = ""

    @property
    def fingerprint(self) -> str:
        return f"{self.severity}|{self.code}|{self.location.path}|{self.message}"

    def to_dict(self) -> dict[str, Any]:
        return {
            "severity": self.severity,
            "code": self.code,
            "category": self.category,
            "message": self.message,
            "path": self.location.path,
            "line": self.location.line,
            "segment": self.location.segment,
            "segment_occurrence": self.location.segment_occurrence,
            "field": self.location.field,
            "repetition": self.location.repetition,
            "component": self.location.component,
            "subcomponent": self.location.subcomponent,
            "value": self.value,
            "expected": self.expected,
            "profile_rule": self.profile_rule,
        }


@dataclass(frozen=True)
class ValidationOptions:
    require_profile_id: bool = True
    allow_unknown_segments: bool = False
    validate_structure: bool = True
    validate_datatypes: bool = True
    validate_value_sets: bool = True
    validate_lab_rules: bool = True
    validate_escapes: bool = True
    re_empty_as_info: bool = False
    max_issues: int = 500


@dataclass
class ValidationResult:
    profile: Profile
    message: HL7Message
    issues: list[ValidationIssue]
    options: ValidationOptions
    validated_at: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat(timespec="seconds")
    )
    duration_ms: float = 0.0

    @property
    def errors(self) -> int:
        return sum(issue.severity == "error" for issue in self.issues)

    @property
    def warnings(self) -> int:
        return sum(issue.severity == "warning" for issue in self.issues)

    @property
    def infos(self) -> int:
        return sum(issue.severity == "info" for issue in self.issues)

    @property
    def passed(self) -> bool:
        return self.errors == 0

    @property
    def status(self) -> str:
        return "PASS" if self.passed else "FAIL"

    def sorted_issues(self) -> list[ValidationIssue]:
        return sorted(
            self.issues,
            key=lambda issue: (
                SEVERITY_ORDER.get(issue.severity, 9),
                issue.location.line or 10**9,
                issue.location.field or 0,
                issue.code,
            ),
        )

    def summary(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "errors": self.errors,
            "warnings": self.warnings,
            "info": self.infos,
            "profile_id": self.profile.id,
            "profile_name": self.profile.name,
            "profile_oid": self.profile.oid,
            "message_control_id": self.message.control_id,
            "message_type": "^".join(
                part
                for part in (
                    self.message.message_code,
                    self.message.trigger_event,
                    self.message.message_structure,
                )
                if part
            ),
            "version": self.message.version,
            "validated_at": self.validated_at,
            "duration_ms": round(self.duration_ms, 2),
        }

    def to_dict(self, include_message: bool = True) -> dict[str, Any]:
        result: dict[str, Any] = {
            "summary": self.summary(),
            "profile": {
                "id": self.profile.id,
                "name": self.profile.name,
                "group": self.profile.group,
                "oid": self.profile.oid,
                "release": self.profile.release,
            },
            "options": asdict(self.options),
            "issues": [issue.to_dict() for issue in self.sorted_issues()],
        }
        if include_message:
            result["message"] = {
                "source_name": self.message.source_name,
                "message_index": self.message.message_index,
                "normalized": self.message.normalized,
                "delimiters": self.message.delimiters.as_dict(),
            }
        return result


def issue_rows(issues: Iterable[ValidationIssue]) -> list[dict[str, Any]]:
    return [issue.to_dict() for issue in issues]
