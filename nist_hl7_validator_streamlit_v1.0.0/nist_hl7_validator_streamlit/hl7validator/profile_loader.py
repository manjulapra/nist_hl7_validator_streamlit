"""Import native JSON/YAML profiles and common NIST/IGAMT HL7 v2 XML exports.

The XML importer is deliberately namespace-insensitive and tolerant of several
legacy export shapes.  It extracts executable segment/field constraints where
those constraints are present in the XML.  Narrative predicates that cannot be
reliably translated are retained as non-executable conformance statements.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable, Mapping

from defusedxml import ElementTree as SafeET

from .model import ConformanceStatement, FieldRule, Profile, SegmentRule, ValueSet

try:  # PyYAML is optional for users who only import JSON/XML.
    import yaml
except ImportError:  # pragma: no cover - exercised only in minimal installs
    yaml = None


@dataclass(frozen=True)
class LoadedProfiles:
    profiles: tuple[Profile, ...]
    warnings: tuple[str, ...] = ()
    detected_format: str = "unknown"


def _as_int(value: Any, default: int | None = None) -> int | None:
    if value is None or value == "":
        return default
    try:
        return int(str(value).strip())
    except (TypeError, ValueError):
        return default


def _max_occurs(value: Any, default: int | None = None) -> int | None:
    if value is None or value == "":
        return default
    text = str(value).strip().casefold()
    if text in {"*", "unbounded", "infinite", "inf", "n"}:
        return None
    return _as_int(text, default)


def _usage(value: Any, default: str = "O") -> str:
    text = str(value or default).strip().upper()
    aliases = {
        "REQUIRED": "R",
        "REQUIRED BUT MAY BE EMPTY": "RE",
        "REQUIRED_OR_EMPTY": "RE",
        "CONDITIONAL": "C",
        "OPTIONAL": "O",
        "NOT SUPPORTED": "X",
        "PROHIBITED": "X",
    }
    return aliases.get(text, text if text in {"R", "RE", "C", "O", "X"} else default)


def _mapping(value: Any) -> Mapping[str, Any]:
    return value if isinstance(value, Mapping) else {}


def _value_set_from_dict(value: Mapping[str, Any], fallback_id: str = "") -> ValueSet:
    identifier = str(value.get("id") or value.get("identifier") or fallback_id or "CUSTOM")
    codes_value = value.get("codes", {})
    if isinstance(codes_value, list):
        codes: dict[str, str] = {}
        for item in codes_value:
            if isinstance(item, Mapping):
                code = str(item.get("code") or item.get("value") or "")
                if code:
                    codes[code] = str(item.get("display") or item.get("label") or code)
            elif item not in (None, ""):
                codes[str(item)] = str(item)
    elif isinstance(codes_value, Mapping):
        codes = {str(code): str(display) for code, display in codes_value.items()}
    else:
        codes = {}
    return ValueSet(
        id=identifier,
        name=str(value.get("name") or value.get("title") or identifier),
        codes=codes,
        case_sensitive=bool(value.get("case_sensitive", True)),
        extensible=bool(value.get("extensible", False)),
        source=str(value.get("source") or "Imported profile"),
    )


def _field_from_dict(value: Mapping[str, Any], segment_name: str) -> FieldRule:
    field_number = _as_int(value.get("field", value.get("position")), 0) or 0
    allowed = value.get("allowed_values", value.get("allowedValues", ()))
    if isinstance(allowed, str):
        allowed_values = tuple(item.strip() for item in allowed.split(",") if item.strip())
    else:
        allowed_values = tuple(str(item) for item in (allowed or ()))
    condition = value.get("condition")
    return FieldRule(
        segment=str(value.get("segment") or segment_name).upper(),
        field=field_number,
        name=str(value.get("name") or f"Field {field_number}"),
        usage=_usage(value.get("usage")),
        min_repeats=_as_int(value.get("min_repeats", value.get("min")), 0) or 0,
        max_repeats=_max_occurs(value.get("max_repeats", value.get("max")), 1),
        datatype=str(value.get("datatype") or "ST").upper(),
        min_length=_as_int(value.get("min_length")),
        max_length=_as_int(value.get("max_length", value.get("length"))),
        table=(str(value.get("table")) if value.get("table") not in (None, "") else None),
        allowed_values=allowed_values,
        fixed_value=(
            str(value.get("fixed_value", value.get("constant")))
            if value.get("fixed_value", value.get("constant")) not in (None, "")
            else None
        ),
        pattern=(str(value.get("pattern")) if value.get("pattern") else None),
        component=_as_int(value.get("component")),
        subcomponent=_as_int(value.get("subcomponent")),
        condition=_mapping(condition) or None,
        description=str(value.get("description") or ""),
    )


def _segment_from_dict(value: Mapping[str, Any]) -> SegmentRule:
    name = str(value.get("name") or value.get("segment") or "UNK").upper()
    fields_value = value.get("fields", ())
    fields = tuple(
        _field_from_dict(field, name)
        for field in fields_value
        if isinstance(field, Mapping)
    )
    usage = _usage(value.get("usage"))
    min_occurs = _as_int(value.get("min_occurs", value.get("min")), 1 if usage == "R" else 0) or 0
    return SegmentRule(
        name=name,
        long_name=str(value.get("long_name") or value.get("longName") or value.get("description") or name),
        usage=usage,
        min_occurs=min_occurs,
        max_occurs=_max_occurs(value.get("max_occurs", value.get("max"))),
        fields=fields,
        description=str(value.get("description") or ""),
    )


def _statement_from_dict(value: Mapping[str, Any], index: int) -> ConformanceStatement:
    return ConformanceStatement(
        id=str(value.get("id") or f"IMPORTED-CS-{index:03d}"),
        text=str(value.get("text") or value.get("description") or "Imported conformance statement"),
        severity=str(value.get("severity") or "error").casefold(),
        category=str(value.get("category") or "conformance"),
        executable=bool(value.get("executable", False)),
    )


def profile_from_dict(value: Mapping[str, Any], *, source_name: str = "Imported profile") -> Profile:
    value_sets_value = value.get("value_sets", value.get("valueSets", {}))
    value_sets: dict[str, ValueSet] = {}
    if isinstance(value_sets_value, Mapping):
        for key, item in value_sets_value.items():
            if isinstance(item, Mapping):
                parsed = _value_set_from_dict(item, str(key))
                value_sets[parsed.id] = parsed
    elif isinstance(value_sets_value, list):
        for item in value_sets_value:
            if isinstance(item, Mapping):
                parsed = _value_set_from_dict(item)
                value_sets[parsed.id] = parsed

    segments = tuple(
        _segment_from_dict(segment)
        for segment in value.get("segment_rules", value.get("segments", ()))
        if isinstance(segment, Mapping)
    )
    statements = tuple(
        _statement_from_dict(statement, index)
        for index, statement in enumerate(
            value.get("conformance_statements", value.get("statements", ())), start=1
        )
        if isinstance(statement, Mapping)
    )
    identifier = str(value.get("id") or value.get("identifier") or value.get("name") or "CUSTOM_PROFILE")
    return Profile(
        id=identifier,
        name=str(value.get("name") or identifier),
        group=str(value.get("group") or "Imported"),
        oid=str(value.get("oid") or value.get("profile_oid") or ""),
        version=str(value.get("version") or "2.5.1"),
        message_code=str(value.get("message_code") or value.get("messageCode") or ""),
        trigger_event=str(value.get("trigger_event") or value.get("triggerEvent") or ""),
        message_structure=str(value.get("message_structure") or value.get("messageStructure") or ""),
        role=str(value.get("role") or "Imported profile"),
        release=str(value.get("release") or "Imported conformance profile"),
        description=str(value.get("description") or "Imported profile"),
        segment_rules=segments,
        value_sets=value_sets,
        conformance_statements=statements,
        aliases=tuple(str(item) for item in value.get("aliases", ()) if str(item)),
        flags=dict(_mapping(value.get("flags"))),
        source=str(value.get("source") or source_name),
        imported=True,
    )


def _local_name(tag: str) -> str:
    return tag.rsplit("}", 1)[-1].split(":")[-1]


def _attrs(element: Any) -> dict[str, str]:
    return {_local_name(key).casefold(): str(value) for key, value in element.attrib.items()}


def _attr(element: Any, *names: str, default: str = "") -> str:
    attributes = _attrs(element)
    for name in names:
        value = attributes.get(name.casefold())
        if value not in (None, ""):
            return value
    return default


def _text(element: Any) -> str:
    return " ".join(part.strip() for part in element.itertext() if part and part.strip())


def _descendants(element: Any, local_names: Iterable[str]) -> Iterable[Any]:
    expected = {name.casefold() for name in local_names}
    return (node for node in element.iter() if _local_name(node.tag).casefold() in expected)


def _xml_value_sets(root: Any) -> dict[str, ValueSet]:
    result: dict[str, ValueSet] = {}
    for node in _descendants(root, {"ValueSet", "Table", "CodeSystem", "Vocabulary"}):
        attributes = _attrs(node)
        identifier = (
            attributes.get("id")
            or attributes.get("identifier")
            or attributes.get("oid")
            or attributes.get("name")
            or ""
        )
        if not identifier:
            continue
        codes: dict[str, str] = {}
        for concept in _descendants(node, {"Concept", "Code", "Value", "Entry", "Item"}):
            concept_attrs = _attrs(concept)
            code = (
                concept_attrs.get("code")
                or concept_attrs.get("value")
                or concept_attrs.get("id")
                or ""
            )
            if not code:
                continue
            display = (
                concept_attrs.get("display")
                or concept_attrs.get("displayname")
                or concept_attrs.get("label")
                or concept_attrs.get("description")
                or _text(concept)
                or code
            )
            codes[code] = display
        if codes or _local_name(node.tag).casefold() in {"valueset", "table"}:
            result[identifier] = ValueSet(
                id=identifier,
                name=attributes.get("name") or attributes.get("title") or identifier,
                codes=codes,
                extensible=(attributes.get("extensible", "false").casefold() == "true"),
                source="Imported XML profile",
            )
    return result


def _xml_field(node: Any, segment_name: str, fallback_position: int) -> FieldRule:
    attributes = _attrs(node)
    position = _as_int(
        attributes.get("position")
        or attributes.get("field")
        or attributes.get("sequence")
        or attributes.get("seq"),
        fallback_position,
    ) or fallback_position
    usage = _usage(attributes.get("usage") or attributes.get("optionality"))
    min_repeats = _as_int(
        attributes.get("min") or attributes.get("minrepeats"),
        1 if usage == "R" else 0,
    ) or 0
    max_repeats = _max_occurs(
        attributes.get("max") or attributes.get("maxrepeats") or attributes.get("maxoccurs"),
        1,
    )
    table = (
        attributes.get("table")
        or attributes.get("valueset")
        or attributes.get("valuesetid")
        or attributes.get("binding")
    )
    datatype = attributes.get("datatype") or attributes.get("type") or "ST"
    name = attributes.get("name") or attributes.get("longname") or f"Field {position}"
    fixed_value = attributes.get("constantvalue") or attributes.get("fixedvalue") or attributes.get("constant")
    return FieldRule(
        segment=segment_name,
        field=position,
        name=name,
        usage=usage,
        min_repeats=min_repeats,
        max_repeats=max_repeats,
        datatype=datatype.upper(),
        min_length=_as_int(attributes.get("minlength")),
        max_length=_as_int(attributes.get("maxlength") or attributes.get("length")),
        table=table or None,
        fixed_value=fixed_value or None,
        description=attributes.get("description") or "",
    )


def _xml_segments(static_definition: Any) -> tuple[SegmentRule, ...]:
    segments: list[SegmentRule] = []
    occurrences: dict[str, int] = {}
    segment_tags = {"segment", "segref", "segmentref"}
    for node in static_definition.iter():
        if _local_name(node.tag).casefold() not in segment_tags:
            continue
        attributes = _attrs(node)
        name = (
            attributes.get("name")
            or attributes.get("segment")
            or attributes.get("ref")
            or attributes.get("id")
            or ""
        ).upper()
        # Reference IDs often look like "SEGMENT_123"; only accept plausible segment codes.
        if len(name) != 3 or not name.isalnum():
            continue
        usage = _usage(attributes.get("usage") or attributes.get("optionality"))
        min_occurs = _as_int(
            attributes.get("min") or attributes.get("minoccurs"),
            1 if usage == "R" else 0,
        ) or 0
        max_occurs = _max_occurs(attributes.get("max") or attributes.get("maxoccurs"))
        fields: list[FieldRule] = []
        field_index = 0
        for child in node.iter():
            if child is node or _local_name(child.tag).casefold() not in {"field", "fieldref"}:
                continue
            field_index += 1
            fields.append(_xml_field(child, name, field_index))
        occurrences[name] = occurrences.get(name, 0) + 1
        segments.append(
            SegmentRule(
                name=name,
                long_name=attributes.get("longname") or attributes.get("description") or name,
                usage=usage,
                min_occurs=min_occurs,
                max_occurs=max_occurs,
                fields=tuple(fields),
                description=attributes.get("description") or "",
            )
        )
    return tuple(segments)


def _xml_statements(profile_node: Any) -> tuple[ConformanceStatement, ...]:
    statements: list[ConformanceStatement] = []
    names = {"conformancestatement", "constraint", "predicate", "assertion", "statement"}
    for index, node in enumerate(_descendants(profile_node, names), start=1):
        attributes = _attrs(node)
        text = attributes.get("text") or attributes.get("description") or _text(node)
        if not text:
            continue
        statements.append(
            ConformanceStatement(
                id=attributes.get("id") or attributes.get("identifier") or f"IMPORTED-CS-{index:03d}",
                text=text,
                severity=(attributes.get("severity") or "error").casefold(),
                category="conformance",
                executable=False,
            )
        )
    return tuple(statements)


def _profile_nodes(root: Any) -> list[Any]:
    profile_names = {
        "conformanceprofile",
        "messageprofile",
        "hl7v2xconformanceprofile",
        "profile",
    }
    candidates = [node for node in root.iter() if _local_name(node.tag).casefold() in profile_names]
    if candidates:
        # Avoid nested duplicate profile wrappers by retaining outermost candidates only.
        candidate_ids = {id(node) for node in candidates}
        nested_ids: set[int] = set()
        for candidate in candidates:
            for descendant in candidate.iter():
                if descendant is not candidate and id(descendant) in candidate_ids:
                    nested_ids.add(id(descendant))
        outer = [node for node in candidates if id(node) not in nested_ids]
        return outer or candidates
    return [root]


def _profile_from_xml_node(
    profile_node: Any,
    root: Any,
    index: int,
    source_name: str,
) -> tuple[Profile, list[str]]:
    warnings: list[str] = []
    attributes = _attrs(profile_node)
    static_defs = list(
        _descendants(
            profile_node,
            {"HL7v2xStaticDef", "StaticDef", "Message", "MessageStructure", "MessageDefinition"},
        )
    )
    static_definition = static_defs[0] if static_defs else profile_node
    static_attributes = _attrs(static_definition)

    identifier = (
        attributes.get("id")
        or attributes.get("identifier")
        or attributes.get("profileid")
        or static_attributes.get("id")
        or f"IMPORTED_PROFILE_{index}"
    )
    name = attributes.get("name") or attributes.get("title") or identifier
    oid = (
        attributes.get("oid")
        or attributes.get("profileoid")
        or attributes.get("identifierroot")
        or ""
    )
    code = (
        static_attributes.get("msgtype")
        or static_attributes.get("messagecode")
        or static_attributes.get("messagetype")
        or attributes.get("msgtype")
        or ""
    )
    trigger = (
        static_attributes.get("eventtype")
        or static_attributes.get("triggerevent")
        or attributes.get("eventtype")
        or ""
    )
    structure = (
        static_attributes.get("msgstructid")
        or static_attributes.get("messagestructure")
        or static_attributes.get("structid")
        or ""
    )
    # Some exports store MSH-9 as one caret-delimited attribute.
    if "^" in code:
        parts = (code.split("^") + ["", "", ""])[:3]
        code, trigger, structure = parts

    segments = _xml_segments(static_definition)
    if not segments:
        warnings.append(f"{name}: no executable segment definitions were found in the XML.")
    if segments and not any(segment.fields for segment in segments):
        warnings.append(
            f"{name}: segment references were imported, but the XML did not embed field definitions."
        )

    value_sets = _xml_value_sets(root)
    statements = _xml_statements(profile_node)
    profile = Profile(
        id=identifier,
        name=name,
        group=attributes.get("group") or attributes.get("domain") or "Imported XML",
        oid=oid,
        version=(
            static_attributes.get("version")
            or attributes.get("hl7version")
            or attributes.get("version")
            or "2.5.1"
        ),
        message_code=code,
        trigger_event=trigger,
        message_structure=structure,
        role=attributes.get("role") or "Imported XML profile",
        release=attributes.get("release") or attributes.get("publication") or "Imported XML",
        description=attributes.get("description") or f"Imported from {source_name}",
        segment_rules=segments,
        value_sets=value_sets,
        conformance_statements=statements,
        aliases=tuple(filter(None, {identifier, name, oid})),
        flags={"import_format": "NIST/IGAMT XML", "narrative_statements_executable": False},
        source=source_name,
        imported=True,
    )
    return profile, warnings


def _load_xml(data: bytes, source_name: str) -> LoadedProfiles:
    try:
        root = SafeET.fromstring(data)
    except Exception as exc:  # defusedxml exposes several parser exception types
        raise ValueError(f"Unable to parse XML profile: {exc}") from exc
    profiles: list[Profile] = []
    warnings: list[str] = []
    for index, profile_node in enumerate(_profile_nodes(root), start=1):
        profile, profile_warnings = _profile_from_xml_node(profile_node, root, index, source_name)
        profiles.append(profile)
        warnings.extend(profile_warnings)
    return LoadedProfiles(tuple(profiles), tuple(warnings), "xml")


def _load_structured(data: bytes, source_name: str, format_name: str) -> LoadedProfiles:
    text = data.decode("utf-8-sig")
    if format_name == "json":
        parsed = json.loads(text)
    else:
        if yaml is None:
            raise ValueError("PyYAML is required to import YAML profiles.")
        parsed = yaml.safe_load(text)
    if isinstance(parsed, Mapping) and "profiles" in parsed:
        entries = parsed["profiles"]
    elif isinstance(parsed, list):
        entries = parsed
    else:
        entries = [parsed]
    profiles = tuple(
        profile_from_dict(entry, source_name=source_name)
        for entry in entries
        if isinstance(entry, Mapping)
    )
    if not profiles:
        raise ValueError("The profile document did not contain a profile object.")
    return LoadedProfiles(profiles, (), format_name)


def load_profiles(
    data: bytes | str,
    *,
    filename: str = "imported-profile",
    format_hint: str | None = None,
) -> LoadedProfiles:
    """Load one or more profiles from JSON, YAML, or NIST/IGAMT-style XML."""
    raw = data.encode("utf-8") if isinstance(data, str) else data
    if not raw.strip():
        raise ValueError("The imported profile is empty.")
    suffix = Path(filename).suffix.casefold()
    hint = (format_hint or suffix.lstrip(".")).casefold()
    stripped = raw.lstrip()
    if hint in {"xml", "profile"} or stripped.startswith(b"<"):
        return _load_xml(raw, filename)
    if hint in {"yaml", "yml"}:
        return _load_structured(raw, filename, "yaml")
    if hint == "json" or stripped.startswith((b"{", b"[")):
        return _load_structured(raw, filename, "json")
    # YAML is the most permissive final attempt.
    try:
        return _load_structured(raw, filename, "yaml")
    except Exception as exc:
        raise ValueError(f"Unsupported or invalid profile format: {exc}") from exc
