from __future__ import annotations

import io
import json
import zipfile
from xml.etree import ElementTree as ET

from hl7validator.parser import parse_er7
from hl7validator.profiles import built_in_profiles
from hl7validator.reports import (
    batch_report_bundle,
    generated_ack,
    report_bundle,
    result_csv,
    result_html,
    result_json,
    result_text,
    result_xml,
)
from hl7validator.samples import sample_message
from hl7validator.validator import validate_message


def _result():
    profile = next(profile for profile in built_in_profiles() if profile.id == "LRI_NG_RU_Profile")
    return validate_message(parse_er7(sample_message(profile)), profile)


def test_all_report_formats_serialize() -> None:
    result = _result()
    assert json.loads(result_json(result))["summary"]["status"] == "PASS"
    assert result_csv(result).startswith("severity,code")
    assert "HL7 v2 Laboratory Validation Report" in result_html(result)
    assert "Status: PASS" in result_text(result)
    root = ET.fromstring(result_xml(result))
    assert root.attrib["status"] == "PASS"


def test_generated_ack_is_parseable() -> None:
    ack = generated_ack(_result())
    parsed = parse_er7(ack)
    assert parsed.message_code == "ACK"
    assert parsed.segment("MSA").get(1) == "AA"


def test_report_bundle_has_expected_files() -> None:
    data = report_bundle(_result())
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        names = archive.namelist()
    assert any(name.endswith("-report.json") for name in names)
    assert any(name.endswith("-ack.hl7") for name in names)


def test_batch_bundle_has_manifest() -> None:
    result = _result()
    data = batch_report_bundle([result, result])
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        manifest = json.loads(archive.read("manifest.json"))
    assert len(manifest) == 2
