from __future__ import annotations

import json

from hl7validator.profile_loader import load_profiles
from hl7validator.profiles import built_in_profiles, serialize_profile


def test_native_json_round_trip() -> None:
    original = built_in_profiles()[0]
    loaded = load_profiles(serialize_profile(original), filename="profile.json")
    profile = loaded.profiles[0]
    assert loaded.detected_format == "json"
    assert profile.id == original.id
    assert profile.message_type == original.message_type
    assert len(profile.segment_rules) == len(original.segment_rules)
    assert profile.imported


def test_profile_collection_json() -> None:
    document = {
        "profiles": [
            {
                "id": "CUSTOM_ACK",
                "name": "Custom ACK",
                "message_code": "ACK",
                "trigger_event": "R01",
                "message_structure": "ACK",
                "segments": [{"name": "MSH", "usage": "R", "min": 1, "max": 1}],
            }
        ]
    }
    loaded = load_profiles(json.dumps(document), filename="profiles.json")
    assert [profile.id for profile in loaded.profiles] == ["CUSTOM_ACK"]


def test_nist_igamt_style_xml_import() -> None:
    xml = b"""<?xml version='1.0'?>
    <ConformanceProfile ID='XML_ORU' Name='XML ORU' OID='2.16.840.1.113883.3.9999.1' HL7Version='2.5.1'>
      <HL7v2xStaticDef MsgType='ORU' EventType='R01' MsgStructID='ORU_R01'>
        <Segment Name='MSH' Usage='R' Min='1' Max='1'>
          <Field Position='10' Name='Message Control ID' Usage='R' Datatype='ST' Length='199'/>
        </Segment>
        <Segment Name='PID' Usage='R' Min='1' Max='1'>
          <Field Position='3' Name='Patient Identifier List' Usage='R' Datatype='CX'/>
        </Segment>
      </HL7v2xStaticDef>
      <ValueSet ID='LOCAL' Name='Local values'><Concept Code='A' DisplayName='Alpha'/></ValueSet>
      <ConformanceStatement ID='CS-1'>PID-3 SHALL be present.</ConformanceStatement>
    </ConformanceProfile>"""
    loaded = load_profiles(xml, filename="profile.xml")
    profile = loaded.profiles[0]
    assert loaded.detected_format == "xml"
    assert profile.id == "XML_ORU"
    assert profile.message_type == "ORU^R01^ORU_R01"
    assert profile.segment_rule("MSH").fields[0].field == 10
    assert profile.value_sets["LOCAL"].codes["A"] == "Alpha"
    assert profile.conformance_statements[0].executable is False
