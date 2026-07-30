from __future__ import annotations

import re
import time
from collections import defaultdict
from dataclasses import dataclass
from typing import Any, Iterable, Iterator, Mapping

from .datatypes import (
    first_coded_parts,
    has_timezone,
    is_loinc,
    is_oid,
    looks_like_ucum,
    validate_datatype,
    validate_escape_sequences,
)
from .model import (
    FieldRule,
    HL7Message,
    HL7Segment,
    Location,
    Profile,
    ValidationIssue,
    ValidationOptions,
    ValidationResult,
)


@dataclass
class _Collector:
    max_issues: int

    def __post_init__(self) -> None:
        self.issues: list[ValidationIssue] = []
        self.truncated = False

    def add(
        self,
        severity: str,
        code: str,
        category: str,
        message: str,
        *,
        location: Location | None = None,
        value: str = "",
        expected: str = "",
        profile_rule: str = "",
    ) -> None:
        if len(self.issues) >= self.max_issues:
            if not self.truncated:
                self.issues.append(
                    ValidationIssue(
                        severity="warning",
                        code="REPORT_LIMIT",
                        category="processing",
                        message=(
                            f"Validation stopped reporting after {self.max_issues} issues. "
                            "Increase the issue limit to see additional findings."
                        ),
                    )
                )
                self.truncated = True
            return
        self.issues.append(
            ValidationIssue(
                severity=severity,
                code=code,
                category=category,
                message=message,
                location=location or Location(),
                value=_clip(value),
                expected=expected,
                profile_rule=profile_rule,
            )
        )


def _clip(value: str, maximum: int = 500) -> str:
    value = value or ""
    return value if len(value) <= maximum else value[: maximum - 1] + "…"


def _loc(
    segment: HL7Segment | None = None,
    field: int | None = None,
    repetition: int | None = None,
    component: int | None = None,
    subcomponent: int | None = None,
) -> Location:
    return Location(
        line=segment.line if segment else None,
        segment=segment.name if segment else None,
        segment_occurrence=segment.occurrence if segment else None,
        field=field,
        repetition=repetition,
        component=component,
        subcomponent=subcomponent,
    )


def _component(value: str, number: int, separator: str) -> str:
    parts = value.split(separator)
    return parts[number - 1] if 0 < number <= len(parts) else ""


def _subcomponent(value: str, number: int, separator: str) -> str:
    parts = value.split(separator)
    return parts[number - 1] if 0 < number <= len(parts) else ""


def _target_values(
    raw_field: str,
    rule: FieldRule,
    message: HL7Message,
) -> list[tuple[int, str]]:
    if rule.segment == "MSH" and rule.field in {1, 2}:
        # MSH-1 and MSH-2 define the delimiters themselves.  Their literal
        # separator characters are data here, not repetition/escape syntax.
        repetitions = [raw_field] if raw_field else []
    else:
        repetitions = raw_field.split(message.delimiters.repetition) if raw_field else []
    targets: list[tuple[int, str]] = []
    for repetition_index, repetition in enumerate(repetitions, start=1):
        value = repetition
        if rule.component is not None:
            value = _component(value, rule.component, message.delimiters.component)
        if rule.subcomponent is not None:
            value = _subcomponent(value, rule.subcomponent, message.delimiters.subcomponent)
        targets.append((repetition_index, value))
    return targets


def _condition_is_true(
    condition: Mapping[str, Any] | None,
    message: HL7Message,
    segment: HL7Segment,
) -> bool | None:
    if not condition:
        return None
    kind = str(condition.get("op", "")).lower()
    field = int(condition.get("field", 0) or 0)
    value = segment.get(field) if field else ""
    if kind == "present":
        return bool(value)
    if kind == "absent":
        return not value
    if kind == "equals":
        return value == str(condition.get("value", ""))
    if kind == "one_of":
        return value in {str(item) for item in condition.get("values", [])}
    if kind == "message_value":
        segment_name = str(condition.get("segment", segment.name))
        occurrence = int(condition.get("occurrence", 1))
        target = message.segment(segment_name, occurrence)
        target_value = target.get(field) if target and field else ""
        return target_value == str(condition.get("value", ""))
    return None


def _validate_header(
    message: HL7Message,
    profile: Profile,
    options: ValidationOptions,
    collector: _Collector,
) -> None:
    msh = message.msh
    if not msh:
        collector.add("error", "MSH_MISSING", "structure", "MSH segment is required.")
        return
    if message.segments[0].name != "MSH":
        collector.add(
            "error",
            "MSH_NOT_FIRST",
            "structure",
            "MSH must be the first segment in an HL7 message.",
            location=_loc(message.segments[0]),
        )

    actual = (message.message_code, message.trigger_event, message.message_structure)
    expected = (profile.message_code, profile.trigger_event, profile.message_structure)
    labels = ("message code", "trigger event", "message structure")
    components = (1, 2, 3)
    for actual_value, expected_value, label, component in zip(actual, expected, labels, components):
        if actual_value != expected_value:
            collector.add(
                "error",
                "MESSAGE_TYPE_MISMATCH",
                "profile",
                f"MSH-9 {label} does not match the selected profile.",
                location=_loc(msh, 9, component=component),
                value=actual_value,
                expected=expected_value,
                profile_rule="LAB-CF-001",
            )

    if message.version != profile.version:
        collector.add(
            "error",
            "VERSION_MISMATCH",
            "profile",
            "MSH-12 version does not match the selected profile.",
            location=_loc(msh, 12, component=1),
            value=message.version,
            expected=profile.version,
            profile_rule="LAB-CF-001",
        )

    if not message.control_id:
        collector.add(
            "error",
            "CONTROL_ID_MISSING",
            "content",
            "MSH-10 Message Control ID is required.",
            location=_loc(msh, 10),
        )

    if options.require_profile_id:
        profile_ids = message.profile_ids
        if not profile_ids:
            collector.add(
                "error",
                "PROFILE_ID_MISSING",
                "profile",
                "MSH-21 must identify the selected conformance profile.",
                location=_loc(msh, 21),
                expected=f"{profile.id} / {profile.oid}",
                profile_rule="LAB-CF-004",
            )
        else:
            normalized_aliases = {_normalize(alias) for alias in profile.aliases}
            oid_match = any(oid == profile.oid for _name, _namespace, oid, _type in profile_ids)
            name_match = any(_normalize(name) in normalized_aliases for name, *_rest in profile_ids if name)
            if not (oid_match or name_match):
                found = " ~ ".join("^".join(parts) for parts in profile_ids)
                collector.add(
                    "error",
                    "PROFILE_ID_MISMATCH",
                    "profile",
                    "MSH-21 does not identify the selected conformance profile.",
                    location=_loc(msh, 21),
                    value=found,
                    expected=f"{profile.id} / {profile.oid}",
                    profile_rule="LAB-CF-004",
                )

    if message.envelope_segments:
        if profile.flags.get("allow_batch"):
            collector.add(
                "info",
                "BATCH_ENVELOPE",
                "envelope",
                "The message was extracted from an HL7 file/batch envelope allowed by this profile.",
            )
        else:
            collector.add(
                "warning",
                "BATCH_ENVELOPE",
                "envelope",
                "A file/batch envelope was supplied; context-free findings apply to this enclosed message only.",
            )

    for notice in message.parse_notices:
        collector.add("info", "PARSER_NOTICE", "processing", notice)


def _validate_segments(
    message: HL7Message,
    profile: Profile,
    options: ValidationOptions,
    collector: _Collector,
) -> None:
    counts = message.segment_counts()
    rule_map = {rule.name: rule for rule in profile.segment_rules}
    allowed = set(rule_map)

    for segment in message.segments:
        rule = rule_map.get(segment.name)
        if not rule:
            severity = "warning" if options.allow_unknown_segments or segment.name.startswith("Z") else "error"
            collector.add(
                severity,
                "SEGMENT_NOT_ALLOWED",
                "structure",
                f"Segment {segment.name} is not defined in the selected profile.",
                location=_loc(segment),
                value=segment.raw,
            )
        elif rule.usage == "X":
            collector.add(
                "error",
                "SEGMENT_PROHIBITED",
                "structure",
                f"Segment {segment.name} is prohibited by the selected profile.",
                location=_loc(segment),
                value=segment.raw,
                profile_rule="LAB-CF-002",
            )

    for rule in profile.segment_rules:
        count = counts.get(rule.name, 0)
        if count < rule.min_occurs:
            collector.add(
                "error",
                "SEGMENT_REQUIRED",
                "structure",
                f"Required segment {rule.name} ({rule.long_name}) is missing.",
                expected=f"minimum cardinality {rule.min_occurs}",
                profile_rule="LAB-CF-002",
            )
        if rule.max_occurs is not None and count > rule.max_occurs:
            first_extra = message.segments_named(rule.name)[rule.max_occurs]
            collector.add(
                "error",
                "SEGMENT_CARDINALITY",
                "structure",
                f"Segment {rule.name} occurs {count} times but the profile permits at most {rule.max_occurs}.",
                location=_loc(first_extra),
                value=str(count),
                expected=str(rule.max_occurs),
            )

    transaction = str(profile.flags.get("transaction", ""))
    if transaction in {"result", "elr", "order"}:
        _validate_order_group_structure(message, transaction, profile, collector)
    elif transaction == "compendium":
        _validate_compendium_structure(message, collector)
    elif transaction in {"ack", "order_response", "compendium_response"}:
        _validate_response_structure(message, transaction, collector)


def _validate_order_group_structure(
    message: HL7Message,
    transaction: str,
    profile: Profile,
    collector: _Collector,
) -> None:
    current_orc: HL7Segment | None = None
    current_obr: HL7Segment | None = None
    groups: list[tuple[HL7Segment, list[HL7Segment]]] = []
    current_group_segments: list[HL7Segment] = []

    for segment in message.segments:
        if segment.name == "ORC":
            if current_obr:
                groups.append((current_obr, current_group_segments))
                current_obr = None
                current_group_segments = []
            current_orc = segment
        elif segment.name == "OBR":
            if current_obr:
                groups.append((current_obr, current_group_segments))
                current_group_segments = []
            if current_orc is None:
                collector.add(
                    "error",
                    "OBR_WITHOUT_ORC",
                    "structure",
                    "OBR must be associated with a preceding ORC in the order group.",
                    location=_loc(segment),
                )
            current_obr = segment
        elif segment.name in {"OBX", "SPM", "SAC", "TQ1", "TQ2", "CTD", "DG1", "NTE"}:
            if segment.name in {"OBX", "SPM", "SAC"} and current_obr is None:
                collector.add(
                    "error",
                    f"{segment.name}_WITHOUT_OBR",
                    "structure",
                    f"{segment.name} must be associated with a preceding OBR.",
                    location=_loc(segment),
                )
            if current_obr:
                current_group_segments.append(segment)
    if current_obr:
        groups.append((current_obr, current_group_segments))

    for obr, group_segments in groups:
        names = [segment.name for segment in group_segments]
        if transaction in {"result", "elr"} and "OBX" not in names:
            collector.add(
                "error",
                "OBR_OBX_REQUIRED",
                "structure",
                "Each result OBR group must contain at least one OBX segment.",
                location=_loc(obr),
                profile_rule="LRI result-group rule",
            )
        if profile.flags.get("require_specimen") or transaction == "order":
            if "SPM" not in names:
                collector.add(
                    "error",
                    "OBR_SPM_REQUIRED",
                    "structure",
                    "Each laboratory order/result group must contain a specimen (SPM).",
                    location=_loc(obr),
                )


def _validate_compendium_structure(message: HL7Message, collector: _Collector) -> None:
    mfi_seen = False
    current_mfe: HL7Segment | None = None
    current_has_om1 = False
    for segment in message.segments:
        if segment.name == "MFI":
            mfi_seen = True
        elif segment.name == "MFE":
            if not mfi_seen:
                collector.add(
                    "error",
                    "MFE_BEFORE_MFI",
                    "structure",
                    "MFI must precede all MFE records.",
                    location=_loc(segment),
                )
            if current_mfe and not current_has_om1:
                collector.add(
                    "error",
                    "MFE_OM1_REQUIRED",
                    "structure",
                    "Each MFE record must include an OM1 general definition.",
                    location=_loc(current_mfe),
                )
            current_mfe = segment
            current_has_om1 = False
        elif segment.name == "OM1":
            if current_mfe is None:
                collector.add(
                    "error",
                    "OM1_WITHOUT_MFE",
                    "structure",
                    "OM1 must be associated with a preceding MFE record.",
                    location=_loc(segment),
                )
            current_has_om1 = True
        elif segment.name in {"OM2", "OM3", "OM4", "OM5", "OM6", "OM7"} and not current_has_om1:
            collector.add(
                "error",
                "OM_DETAIL_WITHOUT_OM1",
                "structure",
                f"{segment.name} cannot appear before OM1 in a master-file record.",
                location=_loc(segment),
            )
    if current_mfe and not current_has_om1:
        collector.add(
            "error",
            "MFE_OM1_REQUIRED",
            "structure",
            "Each MFE record must include an OM1 general definition.",
            location=_loc(current_mfe),
        )


def _validate_response_structure(
    message: HL7Message,
    transaction: str,
    collector: _Collector,
) -> None:
    msa = message.segment("MSA")
    if msa:
        for err in message.segments_named("ERR"):
            if err.line < msa.line:
                collector.add(
                    "error",
                    "ERR_BEFORE_MSA",
                    "structure",
                    "ERR segments must follow MSA in an acknowledgment response.",
                    location=_loc(err),
                )
    if transaction == "compendium_response":
        mfi = message.segment("MFI")
        if msa and mfi and mfi.line < msa.line:
            collector.add(
                "error",
                "MFI_BEFORE_MSA",
                "structure",
                "MFI must follow MSA in an MFK response.",
                location=_loc(mfi),
            )


def _validate_fields(
    message: HL7Message,
    profile: Profile,
    options: ValidationOptions,
    collector: _Collector,
) -> None:
    for segment_rule in profile.segment_rules:
        segments = message.segments_named(segment_rule.name)
        for segment in segments:
            seen_field_level_escapes: set[int] = set()
            for rule in segment_rule.fields:
                raw_field = segment.get(rule.field)
                condition = _condition_is_true(rule.condition, message, segment)
                effective_required = rule.usage == "R" or (rule.usage == "C" and condition is True)
                targets = _target_values(raw_field, rule, message)
                target_nonempty = any(value != "" for _rep, value in targets)

                if effective_required and not target_nonempty:
                    collector.add(
                        "error",
                        "FIELD_REQUIRED",
                        "content",
                        f"{rule.path} {rule.name} is required.",
                        location=_loc(segment, rule.field, component=rule.component, subcomponent=rule.subcomponent),
                        expected=f"usage {rule.usage}",
                        profile_rule="LAB-CF-002",
                    )
                    continue
                if rule.usage == "X" and target_nonempty:
                    collector.add(
                        "error",
                        "FIELD_PROHIBITED",
                        "content",
                        f"{rule.path} {rule.name} is prohibited.",
                        location=_loc(segment, rule.field, component=rule.component, subcomponent=rule.subcomponent),
                        value=raw_field,
                        profile_rule="LAB-CF-002",
                    )
                    continue
                if not target_nonempty:
                    if rule.usage == "RE" and options.re_empty_as_info:
                        collector.add(
                            "info",
                            "RE_NOT_POPULATED",
                            "content",
                            f"{rule.path} is marked RE and was not populated.",
                            location=_loc(segment, rule.field, component=rule.component),
                        )
                    continue

                if rule.component is None and rule.subcomponent is None:
                    repeat_count = (
                        1
                        if rule.segment == "MSH" and rule.field in {1, 2}
                        else len(raw_field.split(message.delimiters.repetition))
                    )
                    if repeat_count < rule.min_repeats:
                        collector.add(
                            "error",
                            "FIELD_MIN_CARDINALITY",
                            "cardinality",
                            f"{rule.path} has {repeat_count} repetitions; at least {rule.min_repeats} are required.",
                            location=_loc(segment, rule.field),
                            value=str(repeat_count),
                            expected=str(rule.min_repeats),
                        )
                    if rule.max_repeats is not None and repeat_count > rule.max_repeats:
                        collector.add(
                            "error",
                            "FIELD_MAX_CARDINALITY",
                            "cardinality",
                            f"{rule.path} has {repeat_count} repetitions; at most {rule.max_repeats} are permitted.",
                            location=_loc(segment, rule.field),
                            value=str(repeat_count),
                            expected=str(rule.max_repeats),
                        )

                for repetition, value in targets:
                    if value == "":
                        if effective_required:
                            collector.add(
                                "error",
                                "REQUIRED_REPETITION_EMPTY",
                                "content",
                                f"Required {rule.path} value is empty in repetition {repetition}.",
                                location=_loc(
                                    segment,
                                    rule.field,
                                    repetition=repetition,
                                    component=rule.component,
                                    subcomponent=rule.subcomponent,
                                ),
                            )
                        continue
                    location = _loc(
                        segment,
                        rule.field,
                        repetition=repetition if len(targets) > 1 else None,
                        component=rule.component,
                        subcomponent=rule.subcomponent,
                    )
                    if rule.min_length is not None and len(value) < rule.min_length:
                        collector.add(
                            "error",
                            "VALUE_TOO_SHORT",
                            "length",
                            f"{rule.path} is shorter than the minimum length {rule.min_length}.",
                            location=location,
                            value=value,
                            expected=f">= {rule.min_length} characters",
                        )
                    if rule.max_length is not None and len(value) > rule.max_length:
                        collector.add(
                            "error",
                            "VALUE_TOO_LONG",
                            "length",
                            f"{rule.path} exceeds the maximum length {rule.max_length}.",
                            location=location,
                            value=value,
                            expected=f"<= {rule.max_length} characters",
                        )
                    if rule.fixed_value is not None and value != rule.fixed_value:
                        collector.add(
                            "error",
                            "FIXED_VALUE",
                            "content",
                            f"{rule.path} does not equal the fixed profile value.",
                            location=location,
                            value=value,
                            expected=rule.fixed_value,
                        )
                    if rule.pattern:
                        try:
                            matches = re.fullmatch(rule.pattern, value)
                        except re.error:
                            matches = True
                            collector.add(
                                "warning",
                                "PROFILE_PATTERN_INVALID",
                                "profile",
                                f"Imported rule {rule.path} contains an invalid regular expression and was skipped.",
                            )
                        if matches is None:
                            collector.add(
                                "error",
                                "PATTERN_MISMATCH",
                                "content",
                                f"{rule.path} does not match the profile pattern.",
                                location=location,
                                value=value,
                                expected=rule.pattern,
                            )

                    if options.validate_datatypes:
                        require_timezone = _timezone_required(profile, rule)
                        for detail in validate_datatype(
                            value,
                            rule.datatype,
                            message.delimiters,
                            require_timezone=require_timezone,
                        ):
                            collector.add(
                                "error",
                                "DATATYPE_INVALID",
                                "datatype",
                                f"{rule.path} {detail}.",
                                location=location,
                                value=value,
                                expected=rule.datatype,
                            )

                    if options.validate_value_sets:
                        _validate_value_set(value, rule, profile, message, segment, repetition, collector)

                if (
                    options.validate_escapes
                    and rule.component is None
                    and not (rule.segment == "MSH" and rule.field in {1, 2})
                    and rule.field not in seen_field_level_escapes
                ):
                    seen_field_level_escapes.add(rule.field)
                    for detail in validate_escape_sequences(raw_field, message.delimiters):
                        collector.add(
                            "error",
                            "ESCAPE_INVALID",
                            "encoding",
                            f"{rule.path} {detail}.",
                            location=_loc(segment, rule.field),
                            value=raw_field,
                        )


def _timezone_required(profile: Profile, rule: FieldRule) -> bool:
    if not profile.flags.get("require_timezone"):
        return False
    if rule.datatype.upper() not in {"DTM", "TS"}:
        return False
    return (rule.segment, rule.field) in {
        ("MSH", 7),
        ("ORC", 9),
        ("OBR", 7),
        ("OBR", 8),
        ("OBR", 14),
        ("OBR", 22),
        ("OBX", 14),
        ("OBX", 19),
        ("SPM", 18),
        ("MFI", 4),
        ("MFI", 5),
        ("OM1", 21),
    }


def _value_set_code(value: str, rule: FieldRule, message: HL7Message) -> str:
    datatype = rule.datatype.upper()
    if rule.component is not None:
        return value
    if datatype in {"CE", "CNE", "CWE", "CF"}:
        return _component(value, 1, message.delimiters.component)
    return value


def _validate_value_set(
    value: str,
    rule: FieldRule,
    profile: Profile,
    message: HL7Message,
    segment: HL7Segment,
    repetition: int,
    collector: _Collector,
) -> None:
    code = _value_set_code(value, rule, message)
    if not code:
        return
    location = _loc(
        segment,
        rule.field,
        repetition=repetition if message.delimiters.repetition in segment.get(rule.field) else None,
        component=rule.component,
        subcomponent=rule.subcomponent,
    )
    if rule.allowed_values and code not in rule.allowed_values:
        collector.add(
            "error",
            "CODE_NOT_ALLOWED",
            "value set",
            f"{rule.path} contains a value not permitted by the profile.",
            location=location,
            value=code,
            expected=", ".join(rule.allowed_values),
        )
    if rule.table:
        value_set = profile.value_sets.get(rule.table)
        if not value_set:
            collector.add(
                "warning",
                "VALUE_SET_UNAVAILABLE",
                "terminology",
                f"Value set {rule.table} referenced by {rule.path} is not available locally.",
                location=location,
                value=code,
            )
            return
        if not value_set.contains(code):
            severity = "warning" if value_set.extensible else "error"
            collector.add(
                severity,
                "VALUE_SET_MISMATCH",
                "value set",
                f"{rule.path} code is not in {value_set.id} ({value_set.name}).",
                location=location,
                value=code,
                expected=f"member of {value_set.id}",
                profile_rule="LAB-CF-003",
            )


def _validate_lab_rules(
    message: HL7Message,
    profile: Profile,
    collector: _Collector,
) -> None:
    transaction = str(profile.flags.get("transaction", ""))
    _validate_death_fields(message, collector)
    _validate_identifiers(message, profile, collector)
    _validate_set_ids(message, collector)

    if transaction in {"result", "elr", "order"}:
        _validate_orc_obr_consistency(message, profile, collector)
    if transaction in {"result", "elr"}:
        _validate_observations(message, profile, collector)
        _validate_result_uniqueness(message, profile, collector)
    elif transaction == "order":
        _validate_order_uniqueness(message, profile, collector)
    elif transaction == "compendium":
        _validate_compendium_content(message, profile, collector)
    elif transaction in {"ack", "order_response", "compendium_response"}:
        _validate_ack_content(message, collector)

    if transaction == "elr":
        _validate_elr(message, profile, collector)


def _validate_death_fields(message: HL7Message, collector: _Collector) -> None:
    pid = message.segment("PID")
    if not pid:
        return
    death_time = pid.get(29)
    death_indicator = pid.get(30)
    if death_time and not death_indicator:
        collector.add(
            "error",
            "PID_DEATH_INDICATOR_REQUIRED",
            "conformance",
            "PID-30 is required when PID-29 is populated.",
            location=_loc(pid, 30),
        )
    if death_indicator == "Y" and not death_time:
        collector.add(
            "error",
            "PID_DEATH_TIME_REQUIRED",
            "conformance",
            "PID-29 is required when PID-30 indicates that the patient is deceased.",
            location=_loc(pid, 29),
        )


def _validate_identifiers(message: HL7Message, profile: Profile, collector: _Collector) -> None:
    mode = str(profile.flags.get("identifier_mode", ""))
    if mode not in {"GU", "NG"}:
        return

    msh = message.msh
    if msh:
        for field in (3, 4, 5, 6):
            value = msh.get(field)
            if not value:
                continue
            _check_hd(value, mode, msh, field, message, collector)

    pid = message.segment("PID")
    if pid:
        for rep_index, repetition in enumerate(pid.get(3).split(message.delimiters.repetition), start=1):
            if not repetition:
                continue
            parts = repetition.split(message.delimiters.component)
            assigning_authority = parts[3] if len(parts) > 3 else ""
            if mode == "GU":
                if not assigning_authority:
                    collector.add(
                        "error",
                        "GU_ASSIGNING_AUTHORITY",
                        "identifier",
                        "A GU patient identifier must include an assigning authority in CX.4.",
                        location=_loc(pid, 3, repetition=rep_index, component=4),
                        value=repetition,
                    )
                else:
                    _check_hd_subcomponents(assigning_authority, pid, 3, rep_index, 4, message, collector)
            elif not assigning_authority:
                collector.add(
                    "warning",
                    "NG_ASSIGNING_AUTHORITY",
                    "identifier",
                    "A non-global patient identifier should include a local assigning authority in CX.4.",
                    location=_loc(pid, 3, repetition=rep_index, component=4),
                    value=repetition,
                )

    for segment_name, fields in {"ORC": (2, 3), "OBR": (2, 3)}.items():
        for segment in message.segments_named(segment_name):
            for field in fields:
                value = segment.get(field)
                if not value:
                    continue
                _check_ei(value, mode, segment, field, message, collector)

    for spm in message.segments_named("SPM"):
        value = spm.get(2)
        if mode == "GU" and value:
            # EIP embeds EI values. A practical check is that a universal ID and type appear.
            if not re.search(r"(?:\d+\.)+\d+", value) or "ISO" not in value:
                collector.add(
                    "warning",
                    "GU_SPECIMEN_ID",
                    "identifier",
                    "A GU specimen identifier should carry an ISO OID assigning authority.",
                    location=_loc(spm, 2),
                    value=value,
                )


def _check_hd(
    value: str,
    mode: str,
    segment: HL7Segment,
    field: int,
    message: HL7Message,
    collector: _Collector,
) -> None:
    parts = value.split(message.delimiters.component)
    namespace = parts[0] if parts else ""
    universal = parts[1] if len(parts) > 1 else ""
    universal_type = parts[2] if len(parts) > 2 else ""
    if mode == "GU":
        if not universal or not universal_type:
            collector.add(
                "error",
                "GU_HD_INCOMPLETE",
                "identifier",
                "A GU hierarchic designator must include universal ID and universal ID type.",
                location=_loc(segment, field),
                value=value,
                expected="namespace^universal ID^universal ID type",
            )
        elif universal_type == "ISO" and not is_oid(universal):
            collector.add(
                "error",
                "GU_HD_OID",
                "identifier",
                "An HD universal ID marked ISO must be a valid OID.",
                location=_loc(segment, field, component=2),
                value=universal,
            )
    elif not namespace:
        collector.add(
            "warning",
            "NG_HD_NAMESPACE",
            "identifier",
            "A non-global hierarchic designator should include a namespace ID.",
            location=_loc(segment, field, component=1),
            value=value,
        )


def _check_hd_subcomponents(
    value: str,
    segment: HL7Segment,
    field: int,
    repetition: int,
    component: int,
    message: HL7Message,
    collector: _Collector,
) -> None:
    parts = value.split(message.delimiters.subcomponent)
    universal = parts[1] if len(parts) > 1 else ""
    universal_type = parts[2] if len(parts) > 2 else ""
    if not universal or not universal_type:
        collector.add(
            "error",
            "GU_CX_AUTHORITY_INCOMPLETE",
            "identifier",
            "CX assigning authority must include universal ID and universal ID type for a GU profile.",
            location=_loc(segment, field, repetition=repetition, component=component),
            value=value,
        )
    elif universal_type == "ISO" and not is_oid(universal):
        collector.add(
            "error",
            "GU_CX_AUTHORITY_OID",
            "identifier",
            "CX assigning authority marked ISO must contain a valid OID.",
            location=_loc(segment, field, repetition=repetition, component=component, subcomponent=2),
            value=universal,
        )


def _check_ei(
    value: str,
    mode: str,
    segment: HL7Segment,
    field: int,
    message: HL7Message,
    collector: _Collector,
) -> None:
    parts = value.split(message.delimiters.component)
    entity = parts[0] if parts else ""
    namespace = parts[1] if len(parts) > 1 else ""
    universal = parts[2] if len(parts) > 2 else ""
    universal_type = parts[3] if len(parts) > 3 else ""
    if not entity:
        collector.add(
            "error",
            "EI_ENTITY_MISSING",
            "identifier",
            "Entity Identifier component 1 is required when an EI is populated.",
            location=_loc(segment, field, component=1),
            value=value,
        )
    if mode == "GU":
        if not universal or not universal_type:
            collector.add(
                "error",
                "GU_EI_INCOMPLETE",
                "identifier",
                "A GU entity identifier must include universal ID and universal ID type.",
                location=_loc(segment, field),
                value=value,
                expected="entity^namespace^universal ID^universal ID type",
            )
        elif universal_type == "ISO" and not is_oid(universal):
            collector.add(
                "error",
                "GU_EI_OID",
                "identifier",
                "An EI universal ID marked ISO must be a valid OID.",
                location=_loc(segment, field, component=3),
                value=universal,
            )
    elif not namespace:
        collector.add(
            "warning",
            "NG_EI_NAMESPACE",
            "identifier",
            "A non-global entity identifier should include a namespace in EI.2.",
            location=_loc(segment, field, component=2),
            value=value,
        )


def _validate_set_ids(message: HL7Message, collector: _Collector) -> None:
    for segment_name in ("PID", "OBR", "SPM"):
        segments = message.segments_named(segment_name)
        for expected, segment in enumerate(segments, start=1):
            value = segment.get(1)
            if value and value.isdigit() and int(value) != expected:
                collector.add(
                    "warning",
                    "SET_ID_SEQUENCE",
                    "content",
                    f"{segment_name}-1 is {value}; sequential numbering would be {expected}.",
                    location=_loc(segment, 1),
                    value=value,
                    expected=str(expected),
                )

    # OBX set IDs normally restart within each OBR group.
    expected = 0
    for segment in message.segments:
        if segment.name == "OBR":
            expected = 0
        elif segment.name == "OBX":
            expected += 1
            value = segment.get(1)
            if value and value.isdigit() and int(value) != expected:
                collector.add(
                    "warning",
                    "OBX_SET_ID_SEQUENCE",
                    "content",
                    f"OBX-1 is {value}; expected {expected} within the current OBR group.",
                    location=_loc(segment, 1),
                    value=value,
                    expected=str(expected),
                )


def _orc_for_obr(message: HL7Message) -> Iterator[tuple[HL7Segment | None, HL7Segment]]:
    current_orc: HL7Segment | None = None
    for segment in message.segments:
        if segment.name == "ORC":
            current_orc = segment
        elif segment.name == "OBR":
            yield current_orc, segment


def _normalized_ei(value: str, message: HL7Message) -> tuple[str, ...]:
    return tuple(part.strip() for part in value.split(message.delimiters.component))


def _provider_key(value: str, message: HL7Message) -> tuple[str, str, str]:
    parts = value.split(message.delimiters.component)
    return tuple((parts + ["", "", ""])[:3])


def _validate_orc_obr_consistency(
    message: HL7Message,
    profile: Profile,
    collector: _Collector,
) -> None:
    transaction = str(profile.flags.get("transaction", ""))
    for orc, obr in _orc_for_obr(message):
        if not orc:
            continue
        for field, label in ((2, "placer order number"), (3, "filler order number")):
            orc_value = orc.get(field)
            obr_value = obr.get(field)
            if orc_value and obr_value and _normalized_ei(orc_value, message) != _normalized_ei(obr_value, message):
                collector.add(
                    "error",
                    "ORC_OBR_ID_MISMATCH",
                    "conformance",
                    f"ORC-{field} and OBR-{field} {label} must agree within the order group.",
                    location=_loc(obr, field),
                    value=obr_value,
                    expected=orc_value,
                )
        orc_provider = orc.get(12)
        obr_provider = obr.get(16)
        if orc_provider and obr_provider and _provider_key(orc_provider, message) != _provider_key(obr_provider, message):
            collector.add(
                "warning",
                "ORDERING_PROVIDER_MISMATCH",
                "conformance",
                "ORC-12 and OBR-16 identify different ordering providers.",
                location=_loc(obr, 16),
                value=obr_provider,
                expected=orc_provider,
            )

        if transaction == "order" and not (orc.get(2) or obr.get(2)):
            collector.add(
                "error",
                "PLACER_ORDER_REQUIRED",
                "conformance",
                "A laboratory order must include a placer order number in ORC-2/OBR-2.",
                location=_loc(obr, 2),
            )
        if transaction in {"result", "elr"} and not (orc.get(3) or obr.get(3)):
            collector.add(
                "error",
                "FILLER_ORDER_REQUIRED",
                "conformance",
                "A laboratory result must include a filler order number in ORC-3/OBR-3.",
                location=_loc(obr, 3),
            )


def _identifier_entity(value: str, message: HL7Message) -> str:
    return _component(value, 1, message.delimiters.component).strip()


def _service_code(obr: HL7Segment, message: HL7Message) -> str:
    return _component(obr.get(4), 1, message.delimiters.component).strip()


def _validate_result_uniqueness(message: HL7Message, profile: Profile, collector: _Collector) -> None:
    mode = str(profile.flags.get("result_mode", ""))
    seen: dict[tuple[str, ...], HL7Segment] = {}
    for obr in message.segments_named("OBR"):
        filler = _identifier_entity(obr.get(3), message)
        service = _service_code(obr, message)
        if not filler:
            continue
        key = (filler,) if mode == "RU" else (filler, service)
        if mode == "RN" and not service:
            collector.add(
                "error",
                "RN_SERVICE_REQUIRED",
                "conformance",
                "The RN profile requires OBR-4 together with the filler order number to identify the test.",
                location=_loc(obr, 4),
            )
        if key in seen:
            collector.add(
                "error",
                "RESULT_IDENTIFIER_DUPLICATE",
                "conformance",
                "The result test identifier is duplicated under the selected RU/RN profile.",
                location=_loc(obr, 3),
                value=" | ".join(key),
                expected="unique within the message",
            )
        else:
            seen[key] = obr


def _validate_order_uniqueness(message: HL7Message, profile: Profile, collector: _Collector) -> None:
    mode = str(profile.flags.get("placer_mode", ""))
    seen: dict[tuple[str, ...], HL7Segment] = {}
    for obr in message.segments_named("OBR"):
        placer = _identifier_entity(obr.get(2), message)
        service = _service_code(obr, message)
        if not placer:
            continue
        key = (placer,) if mode == "PRU" else (placer, service)
        if mode == "PRN" and not service:
            collector.add(
                "error",
                "PRN_SERVICE_REQUIRED",
                "conformance",
                "The PRN profile requires OBR-4 together with the placer order number to identify the test.",
                location=_loc(obr, 4),
            )
        if key in seen:
            collector.add(
                "error",
                "ORDER_IDENTIFIER_DUPLICATE",
                "conformance",
                "The ordered test identifier is duplicated under the selected PRU/PRN profile.",
                location=_loc(obr, 2),
                value=" | ".join(key),
                expected="unique within the message",
            )
        else:
            seen[key] = obr


def _validate_observations(message: HL7Message, profile: Profile, collector: _Collector) -> None:
    for obx in message.segments_named("OBX"):
        value_type = obx.get(2).upper()
        observation_value = obx.get(5)
        repetitions = observation_value.split(message.delimiters.repetition) if observation_value else []
        if value_type and value_type != "ED":
            for repetition, value in enumerate(repetitions, start=1):
                for detail in validate_datatype(value, value_type, message.delimiters):
                    collector.add(
                        "error",
                        "OBX_VALUE_DATATYPE",
                        "conformance",
                        f"OBX-5 does not conform to the datatype declared in OBX-2: {detail}.",
                        location=_loc(obx, 5, repetition=repetition if len(repetitions) > 1 else None),
                        value=value,
                        expected=value_type,
                        profile_rule="LRI OBX value rule",
                    )

        identifier, _text, system = first_coded_parts(obx.get(3), message.delimiters)
        if identifier and not system:
            collector.add(
                "warning",
                "OBX_IDENTIFIER_SYSTEM",
                "terminology",
                "OBX-3 identifies an observation code but does not declare a coding system.",
                location=_loc(obx, 3, component=3),
                value=obx.get(3),
            )
        if system.upper() in {"LN", "LOINC"} and identifier:
            if not re.fullmatch(r"\d{1,5}-\d", identifier):
                collector.add(
                    "error",
                    "LOINC_SYNTAX",
                    "terminology",
                    "OBX-3 code marked as LOINC does not use LOINC code syntax.",
                    location=_loc(obx, 3, component=1),
                    value=identifier,
                    expected="1-5 digits, hyphen, check digit",
                )
            elif not is_loinc(identifier):
                collector.add(
                    "warning",
                    "LOINC_CHECK_DIGIT",
                    "terminology",
                    "OBX-3 LOINC code has an unexpected check digit.",
                    location=_loc(obx, 3, component=1),
                    value=identifier,
                )

        if value_type in {"CWE", "CNE", "CE"}:
            for repetition, value in enumerate(repetitions, start=1):
                code, _display, coding_system = first_coded_parts(value, message.delimiters)
                if code and not coding_system:
                    collector.add(
                        "error" if value_type in {"CNE", "CE"} else "warning",
                        "CODE_SYSTEM_MISSING",
                        "terminology",
                        f"A coded OBX-5 value of type {value_type} should declare its coding system.",
                        location=_loc(obx, 5, repetition=repetition if len(repetitions) > 1 else None, component=3),
                        value=value,
                    )

        if value_type in {"NM", "SN", "CQ"}:
            units = obx.get(6)
            if not units:
                collector.add(
                    "warning",
                    "UNITS_RECOMMENDED",
                    "conformance",
                    f"OBX-6 units should be populated for {value_type} observations when applicable.",
                    location=_loc(obx, 6),
                )
            else:
                unit_code, _display, unit_system = first_coded_parts(units, message.delimiters)
                if unit_system and unit_system.upper() != "UCUM":
                    collector.add(
                        "warning",
                        "UNITS_NOT_UCUM",
                        "terminology",
                        "OBX-6 units should identify UCUM as the coding system.",
                        location=_loc(obx, 6, component=3),
                        value=unit_system,
                        expected="UCUM",
                    )
                if unit_code and not looks_like_ucum(unit_code):
                    collector.add(
                        "warning",
                        "UCUM_SYNTAX",
                        "terminology",
                        "OBX-6 unit code does not look like a UCUM expression.",
                        location=_loc(obx, 6, component=1),
                        value=unit_code,
                    )

        status = obx.get(11)
        if status in {"F", "C"} and not obx.get(14):
            collector.add(
                "warning",
                "FINAL_OBSERVATION_TIME",
                "conformance",
                "A final/corrected observation should include OBX-14 Date/Time of Observation.",
                location=_loc(obx, 14),
            )


def _validate_compendium_content(message: HL7Message, profile: Profile, collector: _Collector) -> None:
    seen_keys: dict[str, HL7Segment] = {}
    current_mfe: HL7Segment | None = None
    for segment in message.segments:
        if segment.name == "MFE":
            current_mfe = segment
            key = _component(segment.get(4), 1, message.delimiters.repetition)
            if key:
                if key in seen_keys:
                    collector.add(
                        "error",
                        "MFE_PRIMARY_KEY_DUPLICATE",
                        "conformance",
                        "MFE-4 primary key is duplicated in the compendium message.",
                        location=_loc(segment, 4),
                        value=key,
                    )
                seen_keys[key] = segment
        elif segment.name == "OM1":
            service_code = _component(segment.get(2), 1, message.delimiters.component)
            if current_mfe:
                primary = _component(current_mfe.get(4), 1, message.delimiters.component)
                if primary and service_code and primary != service_code:
                    collector.add(
                        "warning",
                        "MFE_OM1_KEY_MISMATCH",
                        "conformance",
                        "MFE-4 primary key and OM1-2 service/test identifier differ.",
                        location=_loc(segment, 2),
                        value=service_code,
                        expected=primary,
                    )
            for datatype in segment.get(3).split(message.delimiters.repetition):
                if datatype and datatype not in profile.value_sets["OBX2"].codes:
                    collector.add(
                        "warning",
                        "OM1_DATATYPE_UNKNOWN",
                        "terminology",
                        "OM1-3 declares an observation datatype outside the local permitted-type subset.",
                        location=_loc(segment, 3),
                        value=datatype,
                    )
        elif segment.name == "OM2":
            units = segment.get(2)
            if units:
                _code, _display, system = first_coded_parts(units, message.delimiters)
                if system and system.upper() != "UCUM":
                    collector.add(
                        "warning",
                        "OM2_UNITS_NOT_UCUM",
                        "terminology",
                        "OM2-2 units should identify UCUM where a UCUM representation exists.",
                        location=_loc(segment, 2, component=3),
                        value=system,
                    )


def _validate_ack_content(message: HL7Message, collector: _Collector) -> None:
    msa = message.segment("MSA")
    if not msa:
        return
    code = msa.get(1)
    errs = message.segments_named("ERR")
    if code in {"AA", "CA"} and errs:
        collector.add(
            "warning",
            "SUCCESS_ACK_WITH_ERR",
            "conformance",
            "A successful acknowledgment contains ERR segments; confirm that they are informational only.",
            location=_loc(msa, 1),
            value=code,
        )
    if code in {"AE", "AR", "CE", "CR"} and not errs:
        collector.add(
            "warning",
            "ERROR_ACK_WITHOUT_ERR",
            "conformance",
            "An error/reject acknowledgment should include at least one ERR segment.",
            location=_loc(msa, 1),
            value=code,
        )


def _validate_elr(message: HL7Message, profile: Profile, collector: _Collector) -> None:
    msh = message.msh
    if msh:
        for field in (15, 16):
            if msh.get(field) and msh.get(field) != "NE":
                collector.add(
                    "warning",
                    "ELR_ACK_MODE",
                    "conformance",
                    f"Legacy ELR no-ack/batch profiles commonly use NE in MSH-{field}.",
                    location=_loc(msh, field),
                    value=msh.get(field),
                    expected="NE",
                )
        if msh.get(17) and msh.get(17) != "USA":
            collector.add(
                "warning",
                "ELR_COUNTRY",
                "conformance",
                "The US Realm ELR profile expects USA in MSH-17.",
                location=_loc(msh, 17),
                value=msh.get(17),
                expected="USA",
            )

    for obx in message.segments_named("OBX"):
        if obx.get(11) in {"F", "C"}:
            if not obx.get(23):
                collector.add(
                    "warning",
                    "ELR_PERFORMING_ORG",
                    "conformance",
                    "Final ELR observations should identify the performing organization in OBX-23.",
                    location=_loc(obx, 23),
                )
            if not obx.get(24):
                collector.add(
                    "warning",
                    "ELR_PERFORMING_ADDRESS",
                    "conformance",
                    "Final ELR observations should identify the performing organization address in OBX-24.",
                    location=_loc(obx, 24),
                )


def _normalize(value: str) -> str:
    return "".join(character for character in value.casefold() if character.isalnum())


def validate_message(
    message: HL7Message,
    profile: Profile,
    options: ValidationOptions | None = None,
) -> ValidationResult:
    options = options or ValidationOptions()
    collector = _Collector(max_issues=max(1, options.max_issues))
    started = time.perf_counter()

    _validate_header(message, profile, options, collector)
    if options.validate_structure:
        _validate_segments(message, profile, options, collector)
    _validate_fields(message, profile, options, collector)
    if options.validate_lab_rules:
        _validate_lab_rules(message, profile, collector)

    duration_ms = (time.perf_counter() - started) * 1000
    return ValidationResult(
        profile=profile,
        message=message,
        issues=collector.issues,
        options=options,
        duration_ms=duration_ms,
    )
