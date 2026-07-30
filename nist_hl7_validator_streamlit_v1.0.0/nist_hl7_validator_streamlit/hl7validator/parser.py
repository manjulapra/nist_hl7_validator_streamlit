from __future__ import annotations

import re
from collections import defaultdict
from dataclasses import dataclass

from .model import Delimiters, HL7Message, HL7Segment


class HL7ParseError(ValueError):
    """Raised when an ER7 message cannot be parsed safely."""


MLLP_START = "\x0b"
MLLP_END = "\x1c"
SEGMENT_SPLIT_RE = re.compile(r"\r\n|\n|\r")
SEGMENT_NAME_RE = re.compile(r"^[A-Z0-9]{3}$")


@dataclass(frozen=True)
class ParsedEnvelope:
    messages: list[list[str]]
    envelope_segments: list[str]
    notices: list[str]


def _decode_input(data: str | bytes) -> str:
    if isinstance(data, str):
        return data
    for encoding in ("utf-8-sig", "utf-8", "cp1252", "latin-1"):
        try:
            return data.decode(encoding)
        except UnicodeDecodeError:
            continue
    raise HL7ParseError("The uploaded file could not be decoded as text.")


def _normalize_physical_lines(text: str) -> tuple[list[str], list[str]]:
    notices: list[str] = []
    if not text or not text.strip("\x00\ufeff \t\r\n"):
        raise HL7ParseError("No HL7 message was supplied.")

    text = text.replace("\ufeff", "").replace("\x00", "")
    if MLLP_START in text or MLLP_END in text:
        notices.append("MLLP framing characters were removed before validation.")
        text = text.replace(MLLP_START, "").replace(MLLP_END, "")

    raw_lines = SEGMENT_SPLIT_RE.split(text)
    lines: list[str] = []
    for raw_line in raw_lines:
        line = raw_line.strip("\r\n")
        if not line.strip():
            continue
        # Preserve field whitespace, but tolerate indentation around copied messages.
        if not SEGMENT_NAME_RE.match(line[:3]) and SEGMENT_NAME_RE.match(line.lstrip()[:3]):
            line = line.lstrip()
            notices.append("Leading indentation was removed from one or more segments.")
        lines.append(line)

    if not lines:
        raise HL7ParseError("No HL7 segments were found.")
    return lines, notices


def _split_envelope(lines: list[str], notices: list[str]) -> ParsedEnvelope:
    envelope_segments: list[str] = []
    messages: list[list[str]] = []
    current: list[str] = []

    for line in lines:
        name = line[:3]
        if name in {"FHS", "BHS", "BTS", "FTS"}:
            envelope_segments.append(line)
            if current:
                messages.append(current)
                current = []
            continue
        if name == "MSH":
            if current:
                messages.append(current)
            current = [line]
        elif current:
            current.append(line)
        else:
            # Keep preamble content so the caller receives a useful parse error.
            current.append(line)

    if current:
        messages.append(current)

    if envelope_segments:
        notices.append(
            "A file/batch envelope was detected. Each enclosed MSH message was parsed separately."
        )
    if len(messages) > 1:
        notices.append(f"{len(messages)} HL7 messages were detected in the input.")
    return ParsedEnvelope(messages=messages, envelope_segments=envelope_segments, notices=notices)


def _delimiters_from_msh(msh: str) -> Delimiters:
    if not msh.startswith("MSH"):
        raise HL7ParseError("The first segment in a message must be MSH.")
    if len(msh) < 8:
        raise HL7ParseError("MSH is too short to declare field and encoding characters.")
    field = msh[3]
    if field in "\r\n\t " or field.isalnum():
        raise HL7ParseError("MSH-1 must be a non-alphanumeric field separator.")
    parts = msh.split(field)
    if len(parts) < 2 or len(parts[1]) < 4:
        raise HL7ParseError("MSH-2 must declare at least four encoding characters.")
    encoding = parts[1]
    chars = [field, *encoding[:4]]
    if len(set(chars)) != len(chars):
        raise HL7ParseError("MSH delimiter characters must be distinct.")
    truncation = encoding[4] if len(encoding) > 4 else "#"
    return Delimiters(
        field=field,
        component=encoding[0],
        repetition=encoding[1],
        escape=encoding[2],
        subcomponent=encoding[3],
        truncation=truncation,
    )


def _parse_single(
    lines: list[str],
    *,
    source_name: str,
    message_index: int,
    envelope_segments: list[str],
    notices: list[str],
) -> HL7Message:
    if not lines or not lines[0].startswith("MSH"):
        first = lines[0][:40] if lines else ""
        raise HL7ParseError(
            f"Message {message_index} does not begin with MSH (found {first!r})."
        )

    delimiters = _delimiters_from_msh(lines[0])
    occurrence_counter: defaultdict[str, int] = defaultdict(int)
    segments: list[HL7Segment] = []
    for line_number, raw in enumerate(lines, start=1):
        name = raw[:3]
        if not SEGMENT_NAME_RE.match(name):
            raise HL7ParseError(
                f"Line {line_number} has an invalid segment identifier: {name!r}."
            )
        if len(raw) < 4 or raw[3] != delimiters.field:
            raise HL7ParseError(
                f"Line {line_number} ({name}) does not use the MSH field separator "
                f"{delimiters.field!r}."
            )
        occurrence_counter[name] += 1
        parts = raw.split(delimiters.field)
        # For MSH, parts[1] is MSH-2. MSH-1 is represented by raw[3].
        fields = parts[1:]
        segments.append(
            HL7Segment(
                name=name,
                fields=fields,
                raw=raw,
                line=line_number,
                occurrence=occurrence_counter[name],
            )
        )

    normalized = "\r".join(segment.raw for segment in segments) + "\r"
    return HL7Message(
        raw="\r".join(lines),
        normalized=normalized,
        segments=segments,
        delimiters=delimiters,
        envelope_segments=list(envelope_segments),
        parse_notices=list(dict.fromkeys(notices)),
        source_name=source_name,
        message_index=message_index,
    )


def parse_er7_messages(
    data: str | bytes,
    *,
    source_name: str = "pasted message",
) -> list[HL7Message]:
    text = _decode_input(data)
    lines, notices = _normalize_physical_lines(text)
    envelope = _split_envelope(lines, notices)
    if not envelope.messages:
        raise HL7ParseError("No MSH-delimited HL7 message was found.")
    return [
        _parse_single(
            message_lines,
            source_name=source_name,
            message_index=index,
            envelope_segments=envelope.envelope_segments,
            notices=envelope.notices,
        )
        for index, message_lines in enumerate(envelope.messages, start=1)
    ]


def parse_er7(data: str | bytes, *, source_name: str = "pasted message") -> HL7Message:
    messages = parse_er7_messages(data, source_name=source_name)
    if len(messages) != 1:
        raise HL7ParseError(
            f"Expected one HL7 message but found {len(messages)}. Use parse_er7_messages for batches."
        )
    return messages[0]


def split_repetitions(value: str, delimiters: Delimiters) -> list[str]:
    return value.split(delimiters.repetition) if value else []


def split_components(value: str, delimiters: Delimiters) -> list[str]:
    return value.split(delimiters.component) if value else []


def split_subcomponents(value: str, delimiters: Delimiters) -> list[str]:
    return value.split(delimiters.subcomponent) if value else []


def field_components(value: str, delimiters: Delimiters) -> list[list[list[str]]]:
    """Return repetition -> component -> subcomponent arrays."""
    return [
        [component.split(delimiters.subcomponent) for component in repetition.split(delimiters.component)]
        for repetition in value.split(delimiters.repetition)
    ] if value else []
