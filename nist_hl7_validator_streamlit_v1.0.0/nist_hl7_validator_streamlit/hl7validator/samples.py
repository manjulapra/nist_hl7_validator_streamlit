"""Synthetic, non-production sample messages for each built-in profile."""

from __future__ import annotations

from pathlib import Path

from .model import Profile
from .profiles import built_in_profiles

SAMPLE_TIMESTAMP = "20260727120000-0400"
SAMPLE_OBSERVATION_TIME = "20260727111500-0400"
SAMPLE_RECEIVED_TIME = "20260727110000-0400"


def _segment(name: str, values: dict[int, str]) -> str:
    maximum = max(values, default=0)
    fields = [""] * maximum
    for number, value in values.items():
        if number < 1:
            raise ValueError("HL7 field numbers are one-based")
        fields[number - 1] = value
    return name + "|" + "|".join(fields)


def _hd(namespace: str, oid: str, mode: str) -> str:
    return f"{namespace}^{oid}^ISO" if mode == "GU" else namespace


def _ei(entity: str, namespace: str, oid: str, mode: str) -> str:
    return f"{entity}^{namespace}^{oid}^ISO" if mode == "GU" else f"{entity}^{namespace}"


def _patient_id(mode: str) -> str:
    if mode == "GU":
        return "P1000^^^LOCAL_LAB&1.3.6.1.4.1.55555.2&ISO^MR"
    return "P1000^^^LOCAL_LAB^MR"


def _specimen_id(mode: str) -> str:
    if mode == "GU":
        return "S1000&LOCAL_LAB&1.3.6.1.4.1.55555.2&ISO"
    return "S1000&LOCAL_LAB"


def _msh(profile: Profile) -> str:
    mode = str(profile.flags.get("identifier_mode", "NG"))
    fields = {
        2: "^~\\&",
        3: _hd("LOCAL_LIS", "1.3.6.1.4.1.55555.1", mode),
        4: _hd("LOCAL_LAB", "1.3.6.1.4.1.55555.2", mode),
        5: _hd("LOCAL_EHR", "1.3.6.1.4.1.55555.3", mode),
        6: _hd("LOCAL_CLINIC", "1.3.6.1.4.1.55555.4", mode),
        7: SAMPLE_TIMESTAMP,
        9: f"{profile.message_code}^{profile.trigger_event}^{profile.message_structure}",
        10: f"SAMPLE-{profile.id}",
        11: "T",
        12: "2.5.1",
        15: "NE" if profile.flags.get("transaction") == "elr" else "AL",
        16: "NE" if profile.flags.get("transaction") == "elr" else "AL",
        17: "USA",
        21: f"{profile.id}^HL7^{profile.oid}^ISO",
    }
    # MSH is exceptional: MSH-1 is the separator and the first serialized value is MSH-2.
    maximum = max(fields)
    serialized = [fields.get(number, "") for number in range(2, maximum + 1)]
    return "MSH|" + "|".join(serialized)


def _pid(mode: str) -> str:
    return _segment(
        "PID",
        {
            1: "1",
            3: _patient_id(mode),
            5: "EXAMPLE^AVA^^^^^L",
            7: "19800101",
            8: "F",
            11: "100 TEST WAY^^EXAMPLE CITY^MD^20899^USA",
        },
    )


def _order_identifiers(mode: str) -> tuple[str, str]:
    placer = _ei("PORD1000", "LOCAL_EHR", "1.3.6.1.4.1.55555.3", mode)
    filler = _ei("FORD1000", "LOCAL_LAB", "1.3.6.1.4.1.55555.2", mode)
    return placer, filler


def _spm(mode: str) -> str:
    return _segment(
        "SPM",
        {
            1: "1",
            2: _specimen_id(mode),
            4: "BLD^Whole blood^L",
            17: f"{SAMPLE_RECEIVED_TIME}^{SAMPLE_RECEIVED_TIME}",
            18: SAMPLE_RECEIVED_TIME,
            26: "1",
        },
    )


def _order_message(profile: Profile) -> list[str]:
    mode = str(profile.flags.get("identifier_mode", "NG"))
    placer, _filler = _order_identifiers(mode)
    provider = "1234567890^ORDER^OLIVIA^^^^^^^NPI"
    return [
        _msh(profile),
        _pid(mode),
        _segment(
            "ORC",
            {
                1: "NW",
                2: placer,
                9: SAMPLE_TIMESTAMP,
                12: provider,
                21: "EXAMPLE CLINIC",
                22: "200 ORDER WAY^^EXAMPLE CITY^MD^20899^USA",
            },
        ),
        _segment(
            "OBR",
            {
                1: "1",
                2: placer,
                4: "HGB^Hemoglobin^L",
                16: provider,
                25: "O",
            },
        ),
        _spm(mode),
    ]


def _result_message(profile: Profile) -> list[str]:
    mode = str(profile.flags.get("identifier_mode", "NG"))
    placer, filler = _order_identifiers(mode)
    provider = "1234567890^ORDER^OLIVIA^^^^^^^NPI"
    obx_values = {
        1: "1",
        2: "NM",
        3: "718-7^Hemoglobin^LN",
        5: "13.2",
        6: "g/dL^gram per deciliter^UCUM",
        7: "12.0-16.0",
        11: "F",
        14: SAMPLE_OBSERVATION_TIME,
        19: SAMPLE_TIMESTAMP,
    }
    if profile.flags.get("transaction") == "elr":
        obx_values[23] = "EXAMPLE PUBLIC HEALTH LABORATORY"
        obx_values[24] = "300 LAB WAY^^EXAMPLE CITY^MD^20899^USA"
    return [
        _msh(profile),
        _pid(mode),
        _segment(
            "ORC",
            {
                1: "RE",
                2: placer,
                3: filler,
                9: SAMPLE_TIMESTAMP,
                12: provider,
            },
        ),
        _segment(
            "OBR",
            {
                1: "1",
                2: placer,
                3: filler,
                4: "718-7^Hemoglobin^LN",
                7: SAMPLE_OBSERVATION_TIME,
                14: SAMPLE_RECEIVED_TIME,
                16: provider,
                22: SAMPLE_TIMESTAMP,
                25: "F",
            },
        ),
        _segment("OBX", obx_values),
        _spm(mode),
    ]


def _compendium_message(profile: Profile) -> list[str]:
    return [
        _msh(profile),
        _segment(
            "MFI",
            {
                1: "LABTESTS^Laboratory test compendium^L",
                3: "REP",
                4: SAMPLE_TIMESTAMP,
                5: SAMPLE_TIMESTAMP,
                6: "NE",
            },
        ),
        _segment(
            "MFE",
            {
                1: "MUP",
                2: "MFE-1000",
                4: "718-7^Hemoglobin^LN",
                5: "CWE",
            },
        ),
        _segment(
            "OM1",
            {
                1: "1",
                2: "718-7^Hemoglobin^LN",
                3: "NM",
                4: "Y",
                6: "Hemoglobin concentration in blood",
                9: "Hemoglobin",
                10: "HGB",
                18: "A",
                21: SAMPLE_TIMESTAMP,
            },
        ),
        _segment(
            "OM2",
            {
                1: "1",
                2: "g/dL^gram per deciliter^UCUM",
                3: "1",
                6: "12.0-16.0",
            },
        ),
        _segment(
            "OM4",
            {
                1: "1",
                2: "N",
                6: "BLD^Whole blood^L",
            },
        ),
    ]


def _compendium_response(profile: Profile) -> list[str]:
    return [
        _msh(profile),
        _segment("MSA", {1: "AA", 2: "SAMPLE-MFN-CONTROL", 3: "Accepted"}),
        _segment(
            "MFI",
            {
                1: "LABTESTS^Laboratory test compendium^L",
                3: "REP",
                6: "NE",
            },
        ),
    ]


def _simple_response(profile: Profile) -> list[str]:
    return [
        _msh(profile),
        _segment("MSA", {1: "AA", 2: "SAMPLE-ORIGINAL-CONTROL", 3: "Accepted"}),
    ]


def sample_message(profile: Profile) -> str:
    """Return a synthetic ER7 message tailored to the selected profile."""
    transaction = str(profile.flags.get("transaction", ""))
    if transaction == "order":
        segments = _order_message(profile)
    elif transaction in {"result", "elr"}:
        segments = _result_message(profile)
    elif transaction == "compendium":
        segments = _compendium_message(profile)
    elif transaction == "compendium_response":
        segments = _compendium_response(profile)
    elif transaction in {"ack", "order_response"}:
        segments = _simple_response(profile)
    else:
        segments = [_msh(profile)]
    return "\r".join(segments) + "\r"


def write_samples(directory: str | Path) -> None:
    target = Path(directory)
    target.mkdir(parents=True, exist_ok=True)
    for profile in built_in_profiles():
        (target / f"{profile.id}.hl7").write_text(
            sample_message(profile).replace("\r", "\n"),
            encoding="utf-8",
        )
