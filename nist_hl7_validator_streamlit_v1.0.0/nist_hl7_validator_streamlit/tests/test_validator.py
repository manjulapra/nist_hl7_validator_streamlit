from __future__ import annotations

from dataclasses import replace

from hl7validator.model import ValidationOptions
from hl7validator.parser import parse_er7
from hl7validator.profiles import built_in_profiles
from hl7validator.samples import sample_message
from hl7validator.validator import validate_message


def _profile(profile_id: str):
    return next(profile for profile in built_in_profiles() if profile.id == profile_id)


def test_missing_required_pid_field_is_reported_at_location() -> None:
    profile = _profile("LRI_NG_RU_Profile")
    raw = sample_message(profile).replace("PID|1||P1000^^^LOCAL_LAB^MR|", "PID|1||||")
    result = validate_message(parse_er7(raw), profile)
    matching = [issue for issue in result.issues if issue.code == "FIELD_REQUIRED"]
    assert matching
    assert any(issue.location.path.startswith("PID[1]-3") for issue in matching)


def test_obx_declared_datatype_controls_obx5() -> None:
    profile = _profile("LRI_NG_RU_Profile")
    raw = sample_message(profile).replace("OBX|1|NM|718-7", "OBX|1|NM|718-7").replace("||13.2|g/dL", "||not-a-number|g/dL")
    result = validate_message(parse_er7(raw), profile)
    assert any(issue.code == "OBX_VALUE_DATATYPE" for issue in result.issues)


def test_gu_identifier_rule() -> None:
    profile = _profile("LRI_GU_RU_Profile")
    raw = sample_message(profile).replace(
        "PORD1000^LOCAL_EHR^1.3.6.1.4.1.55555.3^ISO",
        "PORD1000^LOCAL_EHR",
    )
    result = validate_message(parse_er7(raw), profile)
    assert any(issue.code == "GU_EI_INCOMPLETE" for issue in result.issues)


def test_unknown_z_segment_can_be_warning() -> None:
    profile = _profile("LRI_NG_RU_Profile")
    raw = sample_message(profile).replace("\rPID", "\rABC|unexpected segment\rPID")
    strict = validate_message(parse_er7(raw), profile)
    permissive = validate_message(
        parse_er7(raw),
        profile,
        replace(ValidationOptions(), allow_unknown_segments=True),
    )
    assert any(i.code == "SEGMENT_NOT_ALLOWED" and i.severity == "error" for i in strict.issues)
    assert any(i.code == "SEGMENT_NOT_ALLOWED" and i.severity == "warning" for i in permissive.issues)


def test_issue_limit_is_enforced() -> None:
    profile = _profile("LRI_NG_RU_Profile")
    raw = "MSH|^~\\&||||||||||||||||||||\r"
    result = validate_message(
        parse_er7(raw),
        profile,
        replace(ValidationOptions(), max_issues=5),
    )
    assert len(result.issues) <= 6
    assert any(issue.code == "REPORT_LIMIT" for issue in result.issues)
