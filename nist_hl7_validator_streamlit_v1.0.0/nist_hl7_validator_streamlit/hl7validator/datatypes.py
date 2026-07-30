from __future__ import annotations

import re
from datetime import datetime
from typing import Iterable

from .model import Delimiters


DTM_RE = re.compile(
    r"^(?P<digits>\d{4}(?:\d{2}(?:\d{2}(?:\d{2}(?:\d{2}(?:\d{2}(?:\.\d{1,4})?)?)?)?)?)?)(?P<zone>[+-]\d{4})?$"
)
DT_RE = re.compile(r"^\d{4}(?:\d{2}(?:\d{2})?)?$")
TM_RE = re.compile(r"^(?:[01]\d|2[0-3])(?:[0-5]\d(?:[0-5]\d(?:\.\d{1,4})?)?)?(?:[+-]\d{4})?$")
NM_RE = re.compile(r"^[+-]?(?:\d+(?:\.\d*)?|\.\d+)$")
SI_RE = re.compile(r"^\d+$")
OID_RE = re.compile(r"^(?:0|1)(?:\.\d+)+$|^2(?:\.(?:\d+)){1,}$")
UUID_RE = re.compile(
    r"^(?:urn:uuid:)?[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-5][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}$"
)
LOINC_RE = re.compile(r"^\d{1,5}-\d$")
PRINTABLE_RE = re.compile(r"^[\x20-\x7E\x80-\uFFFF]*$")
ID_RE = re.compile(r"^[^\x00-\x1F\x7F]*$")
HEX_RE = re.compile(r"^[0-9A-Fa-f]+$")


COMPOSITE_MAX_COMPONENTS: dict[str, int] = {
    "AD": 8,
    "CE": 6,
    "CF": 6,
    "CK": 2,
    "CN": 9,
    "CQ": 2,
    "CWE": 22,
    "CNE": 22,
    "CP": 6,
    "CX": 12,
    "DLN": 3,
    "DR": 2,
    "DTN": 2,
    "ED": 5,
    "EI": 4,
    "EIP": 2,
    "ELD": 4,
    "ERL": 6,
    "FC": 2,
    "FN": 5,
    "HD": 3,
    "JCC": 3,
    "LA1": 9,
    "LA2": 16,
    "MA": 6,
    "MO": 2,
    "MOC": 2,
    "MSG": 3,
    "NA": 4,
    "NDL": 11,
    "PL": 11,
    "PRL": 3,
    "PT": 2,
    "QIP": 2,
    "QSC": 4,
    "RCD": 3,
    "RI": 2,
    "RMC": 3,
    "RP": 4,
    "SAD": 3,
    "SCV": 2,
    "SN": 4,
    "SPD": 4,
    "SPS": 7,
    "SRT": 2,
    "TQ": 12,
    "UVC": 2,
    "VH": 4,
    "VID": 3,
    "VR": 2,
    "WVI": 2,
    "WVS": 2,
    "XAD": 14,
    "XCN": 23,
    "XON": 10,
    "XPN": 14,
    "XTN": 12,
}


DATATYPE_DESCRIPTIONS: dict[str, str] = {
    "AD": "Address",
    "CE": "Coded element",
    "CNE": "Coded with no exceptions",
    "CQ": "Composite quantity with units",
    "CWE": "Coded with exceptions",
    "CX": "Extended composite identifier",
    "DT": "Date",
    "DTM": "Date/time",
    "DR": "Date/time range",
    "ED": "Encapsulated data",
    "EI": "Entity identifier",
    "EIP": "Entity identifier pair",
    "FT": "Formatted text",
    "HD": "Hierarchic designator",
    "ID": "Coded value for HL7-defined table",
    "IS": "Coded value for user-defined table",
    "MSG": "Message type",
    "NM": "Numeric",
    "OID": "Object identifier",
    "PT": "Processing type",
    "SI": "Sequence identifier",
    "SN": "Structured numeric",
    "ST": "String",
    "TM": "Time",
    "TS": "Legacy timestamp (validated as DTM)",
    "TX": "Text",
    "VID": "Version identifier",
    "XAD": "Extended address",
    "XCN": "Extended composite ID and name",
    "XON": "Extended composite organization name",
    "XPN": "Extended person name",
    "XTN": "Extended telecommunication number",
    "VARIES": "Varies according to another field",
}


def is_oid(value: str) -> bool:
    if not OID_RE.fullmatch(value):
        return False
    arcs = value.split(".")
    if len(arcs) < 2:
        return False
    first, second = int(arcs[0]), int(arcs[1])
    return first in {0, 1, 2} and (first == 2 or second <= 39)


def is_uuid(value: str) -> bool:
    return bool(UUID_RE.fullmatch(value))


def is_loinc(value: str) -> bool:
    if not LOINC_RE.fullmatch(value):
        return False
    body, check = value.split("-")
    # Mod-10 check using the Luhn algorithm on a zero-padded five-digit body.
    digits = [int(char) for char in body.zfill(5)]
    total = 0
    parity = (len(digits) + 1) % 2
    for index, digit in enumerate(digits):
        if index % 2 == parity:
            digit *= 2
            if digit > 9:
                digit -= 9
        total += digit
    expected = (10 - total % 10) % 10
    return expected == int(check)


def looks_like_ucum(value: str) -> bool:
    # This is a lexical check, not a licensed/full terminology membership test.
    return bool(
        value
        and len(value) <= 64
        and re.fullmatch(r"[A-Za-z0-9%\[\]\{\}()./*+'_-]+", value)
        and " " not in value
    )


def _validate_calendar_parts(digits: str) -> list[str]:
    issues: list[str] = []
    plain = digits.split(".", 1)[0]
    try:
        if len(plain) >= 8:
            datetime.strptime(plain[:8], "%Y%m%d")
        elif len(plain) >= 6:
            month = int(plain[4:6])
            if not 1 <= month <= 12:
                issues.append("month must be between 01 and 12")
        if len(plain) >= 10 and not 0 <= int(plain[8:10]) <= 23:
            issues.append("hour must be between 00 and 23")
        if len(plain) >= 12 and not 0 <= int(plain[10:12]) <= 59:
            issues.append("minute must be between 00 and 59")
        if len(plain) >= 14 and not 0 <= int(plain[12:14]) <= 59:
            issues.append("second must be between 00 and 59")
    except ValueError:
        issues.append("contains an invalid calendar date")
    return issues


def _validate_zone(value: str) -> list[str]:
    match = re.search(r"([+-])(\d{2})(\d{2})$", value)
    if not match:
        return []
    hours = int(match.group(2))
    minutes = int(match.group(3))
    if hours > 14 or minutes > 59 or (hours == 14 and minutes != 0):
        return ["contains an invalid UTC offset"]
    return []


def validate_dtm(value: str, require_timezone: bool = False) -> list[str]:
    match = DTM_RE.fullmatch(value)
    if not match:
        return ["must use HL7 DTM syntax (YYYY[MM[DD[HH[MM[SS[.S...]]]]]][+/-ZZZZ])"]
    issues = _validate_calendar_parts(match.group("digits"))
    issues.extend(_validate_zone(value))
    if require_timezone and not match.group("zone"):
        issues.append("must include a UTC offset (+/-ZZZZ)")
    return issues


def validate_dt(value: str) -> list[str]:
    if not DT_RE.fullmatch(value):
        return ["must use HL7 date syntax YYYY, YYYYMM, or YYYYMMDD"]
    return _validate_calendar_parts(value)


def validate_tm(value: str) -> list[str]:
    if not TM_RE.fullmatch(value):
        return ["must use HL7 time syntax HH[MM[SS[.S...]]][+/-ZZZZ]"]
    return _validate_zone(value)


def _component_count_issues(value: str, datatype: str, delimiters: Delimiters) -> list[str]:
    maximum = COMPOSITE_MAX_COMPONENTS.get(datatype)
    if not maximum:
        return []
    count = len(value.split(delimiters.component))
    if count > maximum:
        return [f"has {count} components; datatype {datatype} permits at most {maximum}"]
    return []


def validate_datatype(
    value: str,
    datatype: str,
    delimiters: Delimiters,
    *,
    require_timezone: bool = False,
) -> list[str]:
    if value == "":
        return []
    datatype = (datatype or "ST").upper()
    issues: list[str] = []

    if datatype in {"ST", "TX", "FT", "GTS", "ID", "IS", "VARIES"}:
        if not ID_RE.fullmatch(value):
            issues.append("contains a prohibited control character")
    elif datatype in {"DTM", "TS"}:
        issues.extend(validate_dtm(value, require_timezone=require_timezone))
    elif datatype == "DT":
        issues.extend(validate_dt(value))
    elif datatype == "TM":
        issues.extend(validate_tm(value))
    elif datatype == "NM":
        if not NM_RE.fullmatch(value):
            issues.append("must be a decimal number without grouping separators")
    elif datatype == "SI":
        if not SI_RE.fullmatch(value):
            issues.append("must be a non-negative integer sequence identifier")
    elif datatype == "OID":
        if not is_oid(value):
            issues.append("must be a syntactically valid ISO object identifier")
    elif datatype == "UUID":
        if not is_uuid(value):
            issues.append("must be a syntactically valid UUID")
    elif datatype == "DR":
        parts = value.split(delimiters.component)
        if len(parts) > 2:
            issues.append("date/time range permits no more than two components")
        for index, part in enumerate(parts, start=1):
            if part:
                issues.extend(f"component {index} {item}" for item in validate_dtm(part))
    elif datatype == "CQ":
        parts = value.split(delimiters.component)
        if parts and parts[0] and not NM_RE.fullmatch(parts[0]):
            issues.append("quantity component must be numeric")
        issues.extend(_component_count_issues(value, datatype, delimiters))
    elif datatype == "SN":
        parts = value.split(delimiters.component)
        if len(parts) > 4:
            issues.append("structured numeric permits no more than four components")
        for index in (1, 3):
            if len(parts) >= index and parts[index - 1] and not NM_RE.fullmatch(parts[index - 1]):
                issues.append(f"numeric component {index} is not a valid number")
    elif datatype in COMPOSITE_MAX_COMPONENTS:
        issues.extend(_component_count_issues(value, datatype, delimiters))
        parts = value.split(delimiters.component)
        if datatype == "HD" and len(parts) >= 3 and parts[2] == "ISO" and parts[1] and not is_oid(parts[1]):
            issues.append("HD universal ID marked ISO must be an OID")
        if datatype == "EI" and len(parts) >= 4 and parts[3] == "ISO" and parts[2] and not is_oid(parts[2]):
            issues.append("EI universal ID marked ISO must be an OID")
        if datatype in {"CE", "CNE", "CWE"} and len(parts) >= 3:
            if parts[0] and not parts[2]:
                issues.append("a coded identifier should include a coding system in component 3")
    else:
        # Unknown imported datatypes remain visible in the profile viewer but are not guessed.
        pass

    if not PRINTABLE_RE.fullmatch(value):
        issues.append("contains a non-printable character")
    return list(dict.fromkeys(issues))


def validate_escape_sequences(value: str, delimiters: Delimiters) -> list[str]:
    escape = delimiters.escape
    if not value or escape not in value:
        return []
    pieces = value.split(escape)
    if len(pieces) % 2 == 0:
        return [f"contains an unbalanced {escape} escape delimiter"]

    issues: list[str] = []
    for index in range(1, len(pieces), 2):
        token = pieces[index]
        if token in {"F", "S", "R", "E", "T", "H", "N"}:
            continue
        if token.startswith("X"):
            payload = token[1:]
            if not payload or len(payload) % 2 or not HEX_RE.fullmatch(payload):
                issues.append(f"escape token {escape}{token}{escape} has invalid hexadecimal data")
            continue
        if token.startswith(("Z", ".", "C", "M")) and len(token) > 1:
            continue
        issues.append(f"escape token {escape}{token}{escape} is not recognized")
    return issues


def display_datatype(datatype: str) -> str:
    datatype = datatype.upper()
    description = DATATYPE_DESCRIPTIONS.get(datatype)
    return f"{datatype} — {description}" if description else datatype


def has_timezone(value: str) -> bool:
    return bool(re.search(r"[+-]\d{4}$", value))


def first_coded_parts(value: str, delimiters: Delimiters) -> tuple[str, str, str]:
    parts = value.split(delimiters.component)
    padded = (parts + ["", "", ""])[:3]
    return padded[0], padded[1], padded[2]
