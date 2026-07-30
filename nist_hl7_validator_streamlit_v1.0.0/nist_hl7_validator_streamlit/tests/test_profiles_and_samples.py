from __future__ import annotations

from hl7validator.parser import parse_er7
from hl7validator.profiles import built_in_profiles, detect_profiles
from hl7validator.samples import sample_message
from hl7validator.validator import validate_message


EXPECTED_OIDS = {
    "eDOS_GU_Profile": "2.16.840.1.113883.9.70",
    "eDOS_NG_Profile": "2.16.840.1.113883.9.71",
    "eDOS_GU_Response_Profile": "2.16.840.1.113883.9.75",
    "eDOS_NG_Response_Profile": "2.16.840.1.113883.9.76",
    "LOI_GU_PRU_Profile": "2.16.840.1.113883.9.85",
    "LOI_GU_PRN_Profile": "2.16.840.1.113883.9.86",
    "LOI_NG_PRU_Profile": "2.16.840.1.113883.9.87",
    "LOI_NG_PRN_Profile": "2.16.840.1.113883.9.88",
    "LOI_GU_Response_Profile": "2.16.840.1.113883.9.92",
    "LOI_NG_Response_Profile": "2.16.840.1.113883.9.93",
    "LRI_GU_RU_Profile": "2.16.840.1.113883.9.17",
    "LRI_GU_RN_Profile": "2.16.840.1.113883.9.18",
    "LRI_NG_RU_Profile": "2.16.840.1.113883.9.19",
    "LRI_NG_RN_Profile": "2.16.840.1.113883.9.20",
    "LRI_NG_Acknowledgement_Profile": "2.16.840.1.113883.9.27",
    "LRI_GU_Acknowledgement_Profile": "2.16.840.1.113883.9.28",
    "PHLabReportSender": "2.16.840.1.113883.9.10",
    "PHLabReportReceiver": "2.16.840.1.113883.9.11",
}


def test_catalog_contains_registered_profiles() -> None:
    profiles = built_in_profiles()
    assert len(profiles) == 18
    assert {profile.id: profile.oid for profile in profiles} == EXPECTED_OIDS
    assert {profile.group for profile in profiles} == {"eDOS", "LOI", "LRI", "ELR"}


def test_every_synthetic_sample_passes() -> None:
    for profile in built_in_profiles():
        message = parse_er7(sample_message(profile), source_name=profile.id)
        result = validate_message(message, profile)
        assert result.passed, (profile.id, [issue.to_dict() for issue in result.issues])


def test_profile_detection_prefers_exact_oid() -> None:
    profile = next(item for item in built_in_profiles() if item.id == "LRI_NG_RU_Profile")
    message = parse_er7(sample_message(profile))
    candidates = detect_profiles(message)
    assert candidates
    assert candidates[0][0].id == profile.id
    assert candidates[0][1] >= 100
    assert "MSH-21 OID" in candidates[0][2]


def test_selected_wrong_profile_fails() -> None:
    profiles = {profile.id: profile for profile in built_in_profiles()}
    message = parse_er7(sample_message(profiles["LRI_NG_RU_Profile"]))
    result = validate_message(message, profiles["LOI_NG_PRU_Profile"])
    codes = {issue.code for issue in result.issues}
    assert not result.passed
    assert "MESSAGE_TYPE_MISMATCH" in codes
    assert "PROFILE_ID_MISMATCH" in codes
