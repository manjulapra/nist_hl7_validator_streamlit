from __future__ import annotations

import json
from dataclasses import replace
from functools import lru_cache
from pathlib import Path
from typing import Any, Iterable, Mapping

from .model import (
    ConformanceStatement,
    FieldRule,
    HL7Message,
    Profile,
    SegmentRule,
    ValueSet,
)


LAB_RELEASE = "HL7 v2.5.1 Laboratory Implementation Guide Suite (legacy DSTU R2)"


def _vs(
    id_: str,
    name: str,
    codes: Mapping[str, str],
    *,
    extensible: bool = False,
    source: str = "HL7 v2.5.1 subset used by this local validator",
) -> ValueSet:
    return ValueSet(id=id_, name=name, codes=dict(codes), extensible=extensible, source=source)


COMMON_VALUE_SETS: dict[str, ValueSet] = {
    "HL70001": _vs(
        "HL70001",
        "Administrative Sex",
        {
            "F": "Female",
            "M": "Male",
            "O": "Other",
            "U": "Unknown",
            "A": "Ambiguous",
            "N": "Not applicable",
        },
    ),
    "HL70103": _vs(
        "HL70103", "Processing ID", {"P": "Production", "T": "Training", "D": "Debugging"}
    ),
    "HL70155": _vs(
        "HL70155",
        "Accept/Application Acknowledgment Conditions",
        {
            "AL": "Always",
            "NE": "Never",
            "ER": "Error/reject only",
            "SU": "Successful completion only",
        },
    ),
    "HL70008": _vs(
        "HL70008",
        "Acknowledgment Code",
        {
            "AA": "Application accept",
            "AE": "Application error",
            "AR": "Application reject",
            "CA": "Commit accept",
            "CE": "Commit error",
            "CR": "Commit reject",
        },
    ),
    "HL70085": _vs(
        "HL70085",
        "Observation Result Status",
        {
            "C": "Record coming over is a correction",
            "D": "Deletes the observation",
            "F": "Final results",
            "I": "Specimen in lab; results pending",
            "N": "Not asked",
            "O": "Order detail description only",
            "P": "Preliminary results",
            "R": "Results entered, not verified",
            "S": "Partial results",
            "U": "Results status change to final without retransmission",
            "W": "Post original as wrong",
            "X": "Results cannot be obtained",
        },
    ),
    "HL70123": _vs(
        "HL70123",
        "Result Status",
        {
            "O": "Order received; specimen not yet received",
            "I": "No results available; specimen received",
            "S": "No results available; procedure scheduled",
            "A": "Some results available; no final results",
            "P": "Preliminary",
            "C": "Correction",
            "R": "Results stored; not verified",
            "F": "Final",
            "X": "No results available; order canceled",
            "Y": "No order on record",
            "Z": "No record of patient",
        },
    ),
    "HL70119": _vs(
        "HL70119",
        "Order Control Codes",
        {
            "NW": "New order",
            "CA": "Cancel order",
            "DC": "Discontinue order",
            "HD": "Hold order request",
            "RE": "Observations to follow",
            "RP": "Order replacement request",
            "SC": "Status changed",
            "SN": "Send order number",
            "XO": "Change order request",
            "OK": "Order accepted",
            "UA": "Unable to accept order",
        },
        extensible=True,
    ),
    "HL70364": _vs(
        "HL70364",
        "Comment Type",
        {
            "PI": "Patient instructions",
            "AI": "Ancillary instructions",
            "GI": "General instructions",
            "1R": "Primary reason",
            "2R": "Secondary reason",
            "RE": "Remark",
        },
        extensible=True,
    ),
    "HL70301": _vs(
        "HL70301",
        "Universal ID Type",
        {
            "DNS": "Internet dotted name",
            "GUID": "Globally unique identifier",
            "HCD": "CEN healthcare coding scheme designator",
            "ISO": "ISO object identifier",
            "L,M,N": "Local convention",
            "URI": "Uniform resource identifier",
            "UUID": "DCE universal unique identifier",
            "CLIA": "CLIA identifier",
        },
        extensible=True,
    ),
    "HL70203": _vs(
        "HL70203",
        "Identifier Type",
        {
            "AN": "Account number",
            "DL": "Driver license number",
            "MR": "Medical record number",
            "PI": "Patient internal identifier",
            "PT": "Patient external identifier",
            "SS": "Social Security number",
            "NPI": "National provider identifier",
            "XX": "Organization identifier",
        },
        extensible=True,
    ),
    "COUNTRY": _vs("COUNTRY", "Country", {"USA": "United States of America"}, extensible=True),
    "OBX2": _vs(
        "OBX2",
        "Permitted OBX Value Types",
        {
            "CWE": "Coded with exceptions",
            "CNE": "Coded with no exceptions",
            "CE": "Coded element",
            "CQ": "Composite quantity with units",
            "DT": "Date",
            "DTM": "Date/time",
            "ED": "Encapsulated data",
            "EI": "Entity identifier",
            "FT": "Formatted text",
            "NM": "Numeric",
            "RP": "Reference pointer",
            "SN": "Structured numeric",
            "ST": "String",
            "TM": "Time",
            "TX": "Text",
            "XAD": "Extended address",
            "XCN": "Extended composite ID and name",
            "XPN": "Extended person name",
        },
        extensible=True,
    ),
    "MSH9": _vs(
        "MSH9",
        "Laboratory Message Codes",
        {
            "ORU": "Unsolicited observation result",
            "OML": "Laboratory order",
            "ORL": "Laboratory order response",
            "MFN": "Master file notification",
            "MFK": "Master file acknowledgment",
            "ACK": "General acknowledgment",
        },
        extensible=True,
    ),
}


def fr(
    segment: str,
    field: int,
    name: str,
    usage: str = "O",
    datatype: str = "ST",
    *,
    min_repeats: int | None = None,
    max_repeats: int | None = 1,
    min_length: int | None = None,
    max_length: int | None = None,
    table: str | None = None,
    allowed_values: Iterable[str] = (),
    fixed_value: str | None = None,
    pattern: str | None = None,
    component: int | None = None,
    subcomponent: int | None = None,
    condition: Mapping[str, Any] | None = None,
    description: str = "",
) -> FieldRule:
    if min_repeats is None:
        min_repeats = 1 if usage == "R" else 0
    return FieldRule(
        segment=segment,
        field=field,
        name=name,
        usage=usage,
        min_repeats=min_repeats,
        max_repeats=max_repeats,
        datatype=datatype,
        min_length=min_length,
        max_length=max_length,
        table=table,
        allowed_values=tuple(allowed_values),
        fixed_value=fixed_value,
        pattern=pattern,
        component=component,
        subcomponent=subcomponent,
        condition=condition,
        description=description,
    )


def sr(
    name: str,
    long_name: str,
    usage: str = "O",
    min_occurs: int | None = None,
    max_occurs: int | None = None,
    fields: Iterable[FieldRule] = (),
    description: str = "",
) -> SegmentRule:
    if min_occurs is None:
        min_occurs = 1 if usage == "R" else 0
    return SegmentRule(
        name=name,
        long_name=long_name,
        usage=usage,
        min_occurs=min_occurs,
        max_occurs=max_occurs,
        fields=tuple(fields),
        description=description,
    )


def msh_fields(message_code: str, trigger: str, structure: str) -> tuple[FieldRule, ...]:
    return (
        fr("MSH", 1, "Field Separator", "R", "ST", min_length=1, max_length=1),
        fr("MSH", 2, "Encoding Characters", "R", "ST", min_length=4, max_length=5),
        fr("MSH", 3, "Sending Application", "R", "HD", max_length=227),
        fr("MSH", 4, "Sending Facility", "R", "HD", max_length=227),
        fr("MSH", 5, "Receiving Application", "R", "HD", max_length=227),
        fr("MSH", 6, "Receiving Facility", "R", "HD", max_length=227),
        fr("MSH", 7, "Date/Time of Message", "R", "DTM", max_length=26),
        fr("MSH", 9, "Message Type", "R", "MSG", max_length=15),
        fr("MSH", 9, "Message Code", "R", "ID", component=1, fixed_value=message_code, table="MSH9"),
        fr("MSH", 9, "Trigger Event", "R", "ID", component=2, fixed_value=trigger),
        fr("MSH", 9, "Message Structure", "R", "ID", component=3, fixed_value=structure),
        fr("MSH", 10, "Message Control ID", "R", "ST", max_length=199),
        fr("MSH", 11, "Processing ID", "R", "PT", max_length=3),
        fr("MSH", 11, "Processing Mode", "R", "ID", component=1, table="HL70103"),
        fr("MSH", 12, "Version ID", "R", "VID", max_length=60),
        fr("MSH", 12, "Version", "R", "ID", component=1, fixed_value="2.5.1"),
        fr("MSH", 15, "Accept Acknowledgment Type", "R", "ID", table="HL70155"),
        fr("MSH", 16, "Application Acknowledgment Type", "R", "ID", table="HL70155"),
        fr("MSH", 17, "Country Code", "RE", "ID", table="COUNTRY"),
        fr("MSH", 18, "Character Set", "RE", "ID", max_repeats=None),
        fr("MSH", 21, "Message Profile Identifier", "R", "EI", max_repeats=None),
    )


SEGMENT_FIELD_LIBRARY: dict[str, tuple[FieldRule, ...]] = {
    "SFT": (
        fr("SFT", 1, "Software Vendor Organization", "R", "XON", max_length=567),
        fr("SFT", 2, "Software Certified Version or Release Number", "R", "ST", max_length=15),
        fr("SFT", 3, "Software Product Name", "R", "ST", max_length=20),
        fr("SFT", 4, "Software Binary ID", "R", "ST", max_length=20),
        fr("SFT", 6, "Software Install Date", "RE", "DTM", max_length=26),
    ),
    "PID": (
        fr("PID", 1, "Set ID - PID", "R", "SI", max_length=4),
        fr("PID", 3, "Patient Identifier List", "R", "CX", max_repeats=None, max_length=250),
        fr("PID", 5, "Patient Name", "R", "XPN", max_repeats=None, max_length=250),
        fr("PID", 7, "Date/Time of Birth", "R", "DTM", max_length=26),
        fr("PID", 8, "Administrative Sex", "RE", "IS", table="HL70001", max_length=1),
        fr("PID", 10, "Race", "RE", "CWE", max_repeats=None),
        fr("PID", 11, "Patient Address", "RE", "XAD", max_repeats=None),
        fr("PID", 13, "Phone Number - Home", "RE", "XTN", max_repeats=None),
        fr("PID", 14, "Phone Number - Business", "RE", "XTN", max_repeats=None),
        fr("PID", 22, "Ethnic Group", "RE", "CWE", max_repeats=None),
        fr("PID", 29, "Patient Death Date and Time", "C", "DTM"),
        fr("PID", 30, "Patient Death Indicator", "C", "ID", allowed_values=("Y", "N")),
    ),
    "PD1": (
        fr("PD1", 3, "Patient Primary Facility", "RE", "XON", max_repeats=None),
        fr("PD1", 4, "Patient Primary Care Provider Name & ID No.", "RE", "XCN", max_repeats=None),
    ),
    "NK1": (
        fr("NK1", 1, "Set ID - NK1", "R", "SI"),
        fr("NK1", 2, "Name", "RE", "XPN", max_repeats=None),
        fr("NK1", 3, "Relationship", "RE", "CWE"),
        fr("NK1", 4, "Address", "RE", "XAD", max_repeats=None),
        fr("NK1", 5, "Phone Number", "RE", "XTN", max_repeats=None),
    ),
    "PV1": (
        fr("PV1", 1, "Set ID - PV1", "R", "SI"),
        fr("PV1", 2, "Patient Class", "RE", "IS"),
        fr("PV1", 3, "Assigned Patient Location", "RE", "PL"),
        fr("PV1", 7, "Attending Doctor", "RE", "XCN", max_repeats=None),
        fr("PV1", 19, "Visit Number", "RE", "CX"),
    ),
    "PV2": (
        fr("PV2", 3, "Admit Reason", "RE", "CWE"),
        fr("PV2", 9, "Expected Discharge Date/Time", "RE", "DTM"),
    ),
    "NTE": (
        fr("NTE", 1, "Set ID - NTE", "R", "SI"),
        fr("NTE", 2, "Source of Comment", "RE", "ID"),
        fr("NTE", 3, "Comment", "R", "FT", max_repeats=None, max_length=65536),
        fr("NTE", 4, "Comment Type", "RE", "CWE", table="HL70364"),
    ),
    "ORC": (
        fr("ORC", 1, "Order Control", "R", "ID", table="HL70119"),
        fr("ORC", 2, "Placer Order Number", "C", "EI"),
        fr("ORC", 3, "Filler Order Number", "C", "EI"),
        fr("ORC", 4, "Placer Group Number", "RE", "EI"),
        fr("ORC", 5, "Order Status", "RE", "ID"),
        fr("ORC", 9, "Date/Time of Transaction", "RE", "DTM"),
        fr("ORC", 12, "Ordering Provider", "RE", "XCN", max_repeats=None),
        fr("ORC", 14, "Call Back Phone Number", "RE", "XTN", max_repeats=None),
        fr("ORC", 21, "Ordering Facility Name", "RE", "XON", max_repeats=None),
        fr("ORC", 22, "Ordering Facility Address", "RE", "XAD", max_repeats=None),
        fr("ORC", 23, "Ordering Facility Phone Number", "RE", "XTN", max_repeats=None),
        fr("ORC", 24, "Ordering Provider Address", "RE", "XAD", max_repeats=None),
    ),
    "OBR": (
        fr("OBR", 1, "Set ID - OBR", "R", "SI"),
        fr("OBR", 2, "Placer Order Number", "C", "EI"),
        fr("OBR", 3, "Filler Order Number", "C", "EI"),
        fr("OBR", 4, "Universal Service Identifier", "R", "CWE"),
        fr("OBR", 7, "Observation Date/Time", "RE", "DTM"),
        fr("OBR", 8, "Observation End Date/Time", "RE", "DTM"),
        fr("OBR", 14, "Specimen Received Date/Time", "RE", "DTM"),
        fr("OBR", 16, "Ordering Provider", "RE", "XCN", max_repeats=None),
        fr("OBR", 22, "Results Rpt/Status Chng - Date/Time", "RE", "DTM"),
        fr("OBR", 25, "Result Status", "R", "ID", table="HL70123"),
        fr("OBR", 26, "Parent Result", "C", "PRL"),
        fr("OBR", 29, "Parent", "C", "EIP"),
        fr("OBR", 31, "Reason for Study", "RE", "CWE", max_repeats=None),
    ),
    "TQ1": (
        fr("TQ1", 1, "Set ID - TQ1", "R", "SI"),
        fr("TQ1", 2, "Quantity", "RE", "CQ"),
        fr("TQ1", 3, "Repeat Pattern", "RE", "RPT", max_repeats=None),
        fr("TQ1", 7, "Start Date/Time", "RE", "DTM"),
        fr("TQ1", 8, "End Date/Time", "RE", "DTM"),
        fr("TQ1", 9, "Priority", "RE", "CWE", max_repeats=None),
    ),
    "TQ2": (
        fr("TQ2", 1, "Set ID - TQ2", "R", "SI"),
        fr("TQ2", 2, "Sequence/Results Flag", "RE", "ID"),
    ),
    "CTD": (
        fr("CTD", 1, "Contact Role", "R", "CWE", max_repeats=None),
        fr("CTD", 2, "Contact Name", "RE", "XPN", max_repeats=None),
        fr("CTD", 5, "Contact Communication Information", "RE", "XTN", max_repeats=None),
    ),
    "DG1": (
        fr("DG1", 1, "Set ID - DG1", "R", "SI"),
        fr("DG1", 3, "Diagnosis Code", "R", "CWE"),
        fr("DG1", 5, "Diagnosis Date/Time", "RE", "DTM"),
        fr("DG1", 6, "Diagnosis Type", "RE", "IS"),
    ),
    "OBX": (
        fr("OBX", 1, "Set ID - OBX", "R", "SI"),
        fr("OBX", 2, "Value Type", "R", "ID", table="OBX2"),
        fr("OBX", 3, "Observation Identifier", "R", "CWE"),
        fr("OBX", 4, "Observation Sub-ID", "RE", "ST"),
        fr("OBX", 5, "Observation Value", "R", "VARIES", max_repeats=None, max_length=65536),
        fr("OBX", 6, "Units", "C", "CWE"),
        fr("OBX", 7, "References Range", "RE", "ST"),
        fr("OBX", 8, "Abnormal Flags", "RE", "IS", max_repeats=None),
        fr("OBX", 11, "Observation Result Status", "R", "ID", table="HL70085"),
        fr("OBX", 14, "Date/Time of Observation", "RE", "DTM"),
        fr("OBX", 15, "Producer's ID", "RE", "CWE"),
        fr("OBX", 17, "Observation Method", "RE", "CWE", max_repeats=None),
        fr("OBX", 18, "Equipment Instance Identifier", "RE", "EI", max_repeats=None),
        fr("OBX", 19, "Date/Time of Analysis", "RE", "DTM"),
        fr("OBX", 23, "Performing Organization Name", "RE", "XON"),
        fr("OBX", 24, "Performing Organization Address", "RE", "XAD"),
        fr("OBX", 25, "Performing Organization Medical Director", "RE", "XCN"),
    ),
    "SPM": (
        fr("SPM", 1, "Set ID - SPM", "R", "SI"),
        fr("SPM", 2, "Specimen ID", "R", "EIP"),
        fr("SPM", 3, "Specimen Parent IDs", "RE", "EIP", max_repeats=None),
        fr("SPM", 4, "Specimen Type", "R", "CWE"),
        fr("SPM", 7, "Specimen Collection Method", "RE", "CWE"),
        fr("SPM", 8, "Specimen Source Site", "RE", "CWE"),
        fr("SPM", 17, "Specimen Collection Date/Time", "RE", "DR"),
        fr("SPM", 18, "Specimen Received Date/Time", "RE", "DTM"),
        fr("SPM", 24, "Specimen Condition", "RE", "CWE", max_repeats=None),
        fr("SPM", 26, "Number of Specimen Containers", "RE", "NM"),
    ),
    "SAC": (
        fr("SAC", 3, "Container Identifier", "R", "EI"),
        fr("SAC", 4, "Primary (Parent) Container Identifier", "RE", "EI"),
        fr("SAC", 6, "Specimen Source", "RE", "SPS"),
    ),
    "MSA": (
        fr("MSA", 1, "Acknowledgment Code", "R", "ID", table="HL70008"),
        fr("MSA", 2, "Message Control ID", "R", "ST"),
        fr("MSA", 3, "Text Message", "RE", "ST"),
    ),
    "ERR": (
        fr("ERR", 2, "Error Location", "RE", "ERL", max_repeats=None),
        fr("ERR", 3, "HL7 Error Code", "R", "CWE"),
        fr("ERR", 4, "Severity", "R", "ID", allowed_values=("I", "W", "E", "F")),
        fr("ERR", 5, "Application Error Code", "RE", "CWE"),
        fr("ERR", 7, "Diagnostic Information", "RE", "TX"),
        fr("ERR", 8, "User Message", "RE", "TX"),
    ),
    "MFI": (
        fr("MFI", 1, "Master File Identifier", "R", "CWE"),
        fr("MFI", 2, "Master File Application Identifier", "RE", "HD"),
        fr("MFI", 3, "File-Level Event Code", "R", "ID", allowed_values=("REP", "UPD")),
        fr("MFI", 4, "Entered Date/Time", "RE", "DTM"),
        fr("MFI", 5, "Effective Date/Time", "RE", "DTM"),
        fr("MFI", 6, "Response Level Code", "R", "ID", allowed_values=("NE", "ER", "AL", "SU")),
    ),
    "MFE": (
        fr("MFE", 1, "Record-Level Event Code", "R", "ID", allowed_values=("MAD", "MDL", "MUP", "MDC")),
        fr("MFE", 2, "MFN Control ID", "RE", "ST"),
        fr("MFE", 4, "Primary Key Value - MFE", "R", "VARIES", max_repeats=None),
        fr("MFE", 5, "Primary Key Value Type", "R", "ID"),
    ),
    "MFA": (
        fr("MFA", 1, "Record-Level Event Code", "R", "ID"),
        fr("MFA", 2, "MFN Control ID", "RE", "ST"),
        fr("MFA", 3, "Event Completion Date/Time", "RE", "DTM"),
        fr("MFA", 4, "MFN Record Level Error Return", "R", "CWE"),
        fr("MFA", 5, "Primary Key Value - MFA", "R", "VARIES", max_repeats=None),
        fr("MFA", 6, "Primary Key Value Type - MFA", "R", "ID"),
    ),
    "OM1": (
        fr("OM1", 1, "Sequence Number - Test/Observation Master File", "R", "NM"),
        fr("OM1", 2, "Producer's Service/Test/Observation ID", "R", "CWE"),
        fr("OM1", 3, "Permitted Data Types", "R", "ID", max_repeats=None),
        fr("OM1", 4, "Specimen Required", "RE", "ID", allowed_values=("Y", "N")),
        fr("OM1", 5, "Producer ID", "RE", "CWE"),
        fr("OM1", 6, "Observation Description", "R", "TX"),
        fr("OM1", 9, "Preferred Report Name", "RE", "ST"),
        fr("OM1", 10, "Preferred Short Name or Mnemonic", "RE", "ST"),
        fr("OM1", 18, "Nature of Service/Test/Observation", "R", "IS"),
        fr("OM1", 19, "Report Subheader", "RE", "CWE"),
        fr("OM1", 20, "Report Display Order", "RE", "ST"),
        fr("OM1", 21, "Date/Time Stamp for Any Field Change", "R", "DTM"),
    ),
    "OM2": (
        fr("OM2", 1, "Sequence Number", "R", "NM"),
        fr("OM2", 2, "Units of Measure", "RE", "CWE"),
        fr("OM2", 3, "Range of Decimal Precision", "RE", "NM", max_repeats=None),
        fr("OM2", 4, "Corresponding SI Units", "RE", "CWE"),
        fr("OM2", 5, "SI Conversion Factor", "RE", "TX"),
        fr("OM2", 6, "Reference Range - Ordinal and Continuous Observations", "RE", "RFR", max_repeats=None),
    ),
    "OM3": (
        fr("OM3", 1, "Sequence Number", "R", "NM"),
        fr("OM3", 2, "Preferred Coding System", "RE", "CWE"),
        fr("OM3", 3, "Valid Coded Answers", "R", "CWE", max_repeats=None),
    ),
    "OM4": (
        fr("OM4", 1, "Sequence Number", "R", "NM"),
        fr("OM4", 2, "Derived Specimen", "RE", "ID", allowed_values=("Y", "N")),
        fr("OM4", 3, "Container Description", "RE", "TX"),
        fr("OM4", 4, "Container Volume", "RE", "NM"),
        fr("OM4", 5, "Container Units", "RE", "CWE"),
        fr("OM4", 6, "Specimen", "R", "CWE"),
        fr("OM4", 7, "Additive", "RE", "CWE"),
        fr("OM4", 8, "Preparation", "RE", "TX"),
        fr("OM4", 12, "Specimen Priorities", "RE", "ID", max_repeats=None),
    ),
    "OM5": (
        fr("OM5", 1, "Sequence Number", "R", "NM"),
        fr("OM5", 2, "Test/Observations Included Within an Ordered Test Battery", "R", "CWE", max_repeats=None),
    ),
    "OM6": (
        fr("OM6", 1, "Sequence Number", "R", "NM"),
        fr("OM6", 2, "Derivation Rule", "R", "TX"),
    ),
    "OM7": (
        fr("OM7", 1, "Sequence Number", "R", "NM"),
        fr("OM7", 2, "Universal Service Identifier", "R", "CWE"),
        fr("OM7", 3, "Category Identifier", "RE", "CWE", max_repeats=None),
        fr("OM7", 11, "Consent Indicator", "RE", "ID", allowed_values=("Y", "N")),
    ),
    "DSC": (fr("DSC", 1, "Continuation Pointer", "RE", "ST"),),
}


LONG_NAMES = {
    "MSH": "Message Header",
    "SFT": "Software Segment",
    "PID": "Patient Identification",
    "PD1": "Additional Demographics",
    "NK1": "Next of Kin / Associated Parties",
    "PV1": "Patient Visit",
    "PV2": "Patient Visit - Additional Information",
    "NTE": "Notes and Comments",
    "ORC": "Common Order",
    "OBR": "Observation Request",
    "TQ1": "Timing/Quantity",
    "TQ2": "Timing/Quantity Order Sequence",
    "CTD": "Contact Data",
    "DG1": "Diagnosis",
    "OBX": "Observation/Result",
    "SPM": "Specimen",
    "SAC": "Specimen Container Detail",
    "MSA": "Message Acknowledgment",
    "ERR": "Error",
    "MFI": "Master File Identification",
    "MFE": "Master File Entry",
    "MFA": "Master File Acknowledgment",
    "OM1": "General Segment",
    "OM2": "Numeric Observation",
    "OM3": "Categorical Service/Test/Observation",
    "OM4": "Specimen and Container Detail",
    "OM5": "Observation Batteries",
    "OM6": "Calculated Observations",
    "OM7": "Additional Basic Attributes",
    "DSC": "Continuation Pointer",
}


def _segment(name: str, usage: str = "O", min_occurs: int | None = None, max_occurs: int | None = None) -> SegmentRule:
    return sr(
        name,
        LONG_NAMES.get(name, name),
        usage,
        min_occurs,
        max_occurs,
        SEGMENT_FIELD_LIBRARY.get(name, ()),
    )


def _msh(message_code: str, trigger: str, structure: str) -> SegmentRule:
    return sr("MSH", LONG_NAMES["MSH"], "R", 1, 1, msh_fields(message_code, trigger, structure))


def result_structure(message_code: str = "ORU", trigger: str = "R01", structure: str = "ORU_R01") -> tuple[SegmentRule, ...]:
    return (
        _msh(message_code, trigger, structure),
        _segment("SFT", "RE", 0, None),
        _segment("PID", "R", 1, 1),
        _segment("PD1", "RE", 0, 1),
        _segment("NTE", "RE", 0, None),
        _segment("NK1", "RE", 0, None),
        _segment("PV1", "RE", 0, 1),
        _segment("PV2", "RE", 0, 1),
        _segment("ORC", "R", 1, None),
        _segment("OBR", "R", 1, None),
        _segment("TQ1", "RE", 0, None),
        _segment("TQ2", "RE", 0, None),
        _segment("CTD", "RE", 0, None),
        _segment("DG1", "RE", 0, None),
        _segment("OBX", "R", 1, None),
        _segment("SPM", "R", 1, None),
        _segment("SAC", "RE", 0, None),
        _segment("DSC", "X", 0, 0),
    )


def order_structure() -> tuple[SegmentRule, ...]:
    return (
        _msh("OML", "O21", "OML_O21"),
        _segment("SFT", "RE", 0, None),
        _segment("NTE", "RE", 0, None),
        _segment("PID", "R", 1, 1),
        _segment("PD1", "RE", 0, 1),
        _segment("NK1", "RE", 0, None),
        _segment("PV1", "RE", 0, 1),
        _segment("PV2", "RE", 0, 1),
        _segment("ORC", "R", 1, None),
        _segment("TQ1", "RE", 0, None),
        _segment("TQ2", "RE", 0, None),
        _segment("OBR", "R", 1, None),
        _segment("CTD", "RE", 0, None),
        _segment("DG1", "RE", 0, None),
        _segment("OBX", "RE", 0, None),
        _segment("SPM", "R", 1, None),
        _segment("SAC", "RE", 0, None),
    )


def order_response_structure() -> tuple[SegmentRule, ...]:
    return (
        _msh("ORL", "O22", "ORL_O22"),
        _segment("SFT", "RE", 0, None),
        _segment("MSA", "R", 1, 1),
        _segment("ERR", "RE", 0, None),
        _segment("NTE", "RE", 0, None),
        _segment("PID", "RE", 0, 1),
        _segment("ORC", "RE", 0, None),
        _segment("OBR", "RE", 0, None),
        _segment("SPM", "RE", 0, None),
    )


def compendium_structure() -> tuple[SegmentRule, ...]:
    return (
        _msh("MFN", "M16", "MFN_M16"),
        _segment("SFT", "RE", 0, None),
        _segment("MFI", "R", 1, 1),
        _segment("MFE", "R", 1, None),
        _segment("OM1", "R", 1, None),
        _segment("OM2", "RE", 0, None),
        _segment("OM3", "RE", 0, None),
        _segment("OM4", "RE", 0, None),
        _segment("OM5", "RE", 0, None),
        _segment("OM6", "RE", 0, None),
        _segment("OM7", "RE", 0, None),
        _segment("NTE", "RE", 0, None),
    )


def compendium_response_structure() -> tuple[SegmentRule, ...]:
    return (
        _msh("MFK", "M16", "MFK_M16"),
        _segment("SFT", "RE", 0, None),
        _segment("MSA", "R", 1, 1),
        _segment("ERR", "RE", 0, None),
        _segment("MFI", "R", 1, 1),
        _segment("MFA", "RE", 0, None),
    )


def ack_structure(trigger: str = "R01") -> tuple[SegmentRule, ...]:
    return (
        _msh("ACK", trigger, "ACK"),
        _segment("SFT", "RE", 0, None),
        _segment("MSA", "R", 1, 1),
        _segment("ERR", "RE", 0, None),
    )


COMMON_STATEMENTS = (
    ConformanceStatement(
        "LAB-CF-001",
        "The message type, trigger event, structure, and HL7 version must match the selected profile.",
        executable=True,
    ),
    ConformanceStatement(
        "LAB-CF-002",
        "Required segments and required fields must be populated; fields marked X must not be sent.",
        executable=True,
    ),
    ConformanceStatement(
        "LAB-CF-003",
        "Coded elements must use the required table when the table is closed.",
        executable=True,
    ),
    ConformanceStatement(
        "LAB-CF-004",
        "MSH-21 should identify the selected conformance profile by registered OID.",
        executable=True,
    ),
)


def _profile(
    *,
    id_: str,
    name: str,
    group: str,
    oid: str,
    code: str,
    trigger: str,
    structure: str,
    role: str,
    description: str,
    segments: tuple[SegmentRule, ...],
    aliases: Iterable[str] = (),
    flags: Mapping[str, Any] | None = None,
    statements: Iterable[ConformanceStatement] = (),
) -> Profile:
    return Profile(
        id=id_,
        name=name,
        group=group,
        oid=oid,
        version="2.5.1",
        message_code=code,
        trigger_event=trigger,
        message_structure=structure,
        role=role,
        release=LAB_RELEASE,
        description=description,
        segment_rules=segments,
        value_sets=COMMON_VALUE_SETS,
        conformance_statements=tuple(COMMON_STATEMENTS) + tuple(statements),
        aliases=tuple(dict.fromkeys([id_, name, *aliases])),
        flags=dict(flags or {}),
    )


@lru_cache(maxsize=1)
def built_in_profiles() -> tuple[Profile, ...]:
    profiles: list[Profile] = []

    # eDOS R2 DSTU R2 profiles and responses.
    for mode, oid, label in (
        ("GU", "2.16.840.1.113883.9.70", "Globally Unique Identifiers"),
        ("NG", "2.16.840.1.113883.9.71", "Non-Globally Unique Identifiers"),
    ):
        profiles.append(
            _profile(
                id_=f"eDOS_{mode}_Profile",
                name=f"eDOS {mode} — {label}",
                group="eDOS",
                oid=oid,
                code="MFN",
                trigger="M16",
                structure="MFN_M16",
                role="Test compendium sender",
                description=(
                    "Laboratory test compendium notification using the eDOS common component "
                    f"and the {mode} identifier component."
                ),
                segments=compendium_structure(),
                aliases=(f"edos{mode.title()}Profile", f"eDOS {mode} Profile"),
                flags={
                    "transaction": "compendium",
                    "identifier_mode": mode,
                    "require_timezone": True,
                    "profile_family": "eDOS R2 DSTU R2",
                },
                statements=(
                    ConformanceStatement(
                        f"EDOS-{mode}-001",
                        "Each MFE record must be followed by a general OM1 definition before optional detail segments.",
                        executable=True,
                    ),
                    ConformanceStatement(
                        f"EDOS-{mode}-002",
                        "The primary key and the test identifier must be internally consistent within each master-file record.",
                        executable=True,
                    ),
                ),
            )
        )

    for mode, oid, label in (
        ("GU", "2.16.840.1.113883.9.75", "Globally Unique Identifiers"),
        ("NG", "2.16.840.1.113883.9.76", "Non-Globally Unique Identifiers"),
    ):
        profiles.append(
            _profile(
                id_=f"eDOS_{mode}_Response_Profile",
                name=f"eDOS {mode} Response — {label}",
                group="eDOS",
                oid=oid,
                code="MFK",
                trigger="M16",
                structure="MFK_M16",
                role="Test compendium receiver response",
                description="Application response to an eDOS master-file notification.",
                segments=compendium_response_structure(),
                aliases=(f"edos{mode.title()}ResponseProfile",),
                flags={
                    "transaction": "compendium_response",
                    "identifier_mode": mode,
                    "require_timezone": True,
                    "profile_family": "eDOS R2 DSTU R2",
                },
            )
        )

    # LOI R1 DSTU R2 order profiles and responses.
    loi_variants = (
        ("GU", "PRU", "2.16.840.1.113883.9.85", "Globally unique IDs; placer order number uniquely identifies the test"),
        ("GU", "PRN", "2.16.840.1.113883.9.86", "Globally unique IDs; placer order plus service identifier identifies the test"),
        ("NG", "PRU", "2.16.840.1.113883.9.87", "Non-globally unique IDs; placer order number uniquely identifies the test"),
        ("NG", "PRN", "2.16.840.1.113883.9.88", "Non-globally unique IDs; placer order plus service identifier identifies the test"),
    )
    for mode, placer_mode, oid, label in loi_variants:
        profiles.append(
            _profile(
                id_=f"LOI_{mode}_{placer_mode}_Profile",
                name=f"LOI {mode} {placer_mode} — {label}",
                group="LOI",
                oid=oid,
                code="OML",
                trigger="O21",
                structure="OML_O21",
                role="Laboratory order sender",
                description="Laboratory order from an EHR to a laboratory using a pre-coordinated LOI profile.",
                segments=order_structure(),
                aliases=(f"loi{mode.title()}{placer_mode.title()}Profile",),
                flags={
                    "transaction": "order",
                    "identifier_mode": mode,
                    "placer_mode": placer_mode,
                    "require_timezone": True,
                    "profile_family": "LOI R1 DSTU R2",
                },
                statements=(
                    ConformanceStatement(
                        f"LOI-{mode}-{placer_mode}-001",
                        "ORC and OBR placer/filler identifiers must agree within the same order group when both are sent.",
                        executable=True,
                    ),
                    ConformanceStatement(
                        f"LOI-{mode}-{placer_mode}-002",
                        "Every requested test must identify a specimen and a universal service identifier.",
                        executable=True,
                    ),
                ),
            )
        )

    for mode, oid, label in (
        ("GU", "2.16.840.1.113883.9.92", "Globally Unique Identifiers"),
        ("NG", "2.16.840.1.113883.9.93", "Non-Globally Unique Identifiers"),
    ):
        profiles.append(
            _profile(
                id_=f"LOI_{mode}_Response_Profile",
                name=f"LOI {mode} Response — {label}",
                group="LOI",
                oid=oid,
                code="ORL",
                trigger="O22",
                structure="ORL_O22",
                role="Laboratory order receiver response",
                description="Application-level laboratory order response.",
                segments=order_response_structure(),
                aliases=(f"loi{mode.title()}ResponseProfile",),
                flags={
                    "transaction": "order_response",
                    "identifier_mode": mode,
                    "require_timezone": True,
                    "profile_family": "LOI R1 DSTU R2",
                },
            )
        )

    # LRI R1 DSTU R2 result profiles and acknowledgments.
    lri_variants = (
        ("GU", "RU", "2.16.840.1.113883.9.17", "Globally unique IDs; order number uniquely identifies the test"),
        ("GU", "RN", "2.16.840.1.113883.9.18", "Globally unique IDs; order plus service identifier identifies the test"),
        ("NG", "RU", "2.16.840.1.113883.9.19", "Non-globally unique IDs; order number uniquely identifies the test"),
        ("NG", "RN", "2.16.840.1.113883.9.20", "Non-globally unique IDs; order plus service identifier identifies the test"),
    )
    for mode, result_mode, oid, label in lri_variants:
        profiles.append(
            _profile(
                id_=f"LRI_{mode}_{result_mode}_Profile",
                name=f"LRI {mode} {result_mode} — {label}",
                group="LRI",
                oid=oid,
                code="ORU",
                trigger="R01",
                structure="ORU_R01",
                role="Laboratory result sender",
                description="Laboratory result interface profile for an unsolicited ORU_R01 result message.",
                segments=result_structure(),
                aliases=(f"lriCommon{mode.title()}{result_mode.title()}ProfileR1",),
                flags={
                    "transaction": "result",
                    "identifier_mode": mode,
                    "result_mode": result_mode,
                    "require_timezone": True,
                    "require_specimen": True,
                    "profile_family": "LRI R1 DSTU R2",
                },
                statements=(
                    ConformanceStatement(
                        f"LRI-{mode}-{result_mode}-001",
                        "Every observation request group must contain at least one OBX and a specimen description.",
                        executable=True,
                    ),
                    ConformanceStatement(
                        f"LRI-{mode}-{result_mode}-002",
                        "OBX-5 must conform to the datatype declared in OBX-2.",
                        executable=True,
                    ),
                    ConformanceStatement(
                        f"LRI-{mode}-{result_mode}-003",
                        "Numeric and structured numeric observations should identify units using UCUM when units are applicable.",
                        severity="warning",
                        executable=True,
                    ),
                ),
            )
        )

    for mode, oid in (
        ("NG", "2.16.840.1.113883.9.27"),
        ("GU", "2.16.840.1.113883.9.28"),
    ):
        profiles.append(
            _profile(
                id_=f"LRI_{mode}_Acknowledgement_Profile",
                name=f"LRI {mode} Acknowledgement",
                group="LRI",
                oid=oid,
                code="ACK",
                trigger="R01",
                structure="ACK",
                role="Laboratory result receiver response",
                description="Application acknowledgment for an LRI ORU_R01 result message.",
                segments=ack_structure("R01"),
                aliases=(f"lri{mode.title()}AcknowledgementProfileR1",),
                flags={
                    "transaction": "ack",
                    "identifier_mode": mode,
                    "require_timezone": True,
                    "profile_family": "LRI R1 DSTU R2",
                },
            )
        )

    # Legacy ELR sender/receiver registered profiles.
    profiles.append(
        _profile(
            id_="PHLabReportSender",
            name="ELR Public Health Laboratory Result — Sender",
            group="ELR",
            oid="2.16.840.1.113883.9.10",
            code="ORU",
            trigger="R01",
            structure="ORU_R01",
            role="Electronic laboratory report sender",
            description="HL7 v2.5.1 electronic laboratory reporting message sent to public health.",
            segments=result_structure(),
            aliases=("PHLabReportNoAck", "PHLabReport-NoAck", "phLabResultsELRv251Sender"),
            flags={
                "transaction": "elr",
                "identifier_mode": "GU",
                "result_mode": "RN",
                "require_timezone": True,
                "require_specimen": True,
                "require_elr_reporting_facility": True,
                "profile_family": "ELR v2.5.1",
            },
            statements=(
                ConformanceStatement(
                    "ELR-001",
                    "The reporting laboratory, performing laboratory, patient, ordered test, result, and specimen must be identifiable.",
                    executable=True,
                ),
                ConformanceStatement(
                    "ELR-002",
                    "Coded public-health observations should declare their coding system and version when available.",
                    severity="warning",
                    executable=True,
                ),
            ),
        )
    )
    profiles.append(
        _profile(
            id_="PHLabReportReceiver",
            name="ELR Public Health Laboratory Result — Receiver/Batch",
            group="ELR",
            oid="2.16.840.1.113883.9.11",
            code="ORU",
            trigger="R01",
            structure="ORU_R01",
            role="Electronic laboratory report receiver profile",
            description="Legacy receiver-side electronic laboratory reporting profile, including batch-profile identifiers.",
            segments=result_structure(),
            aliases=(
                "PHLabReportBatch",
                "PHLabReport-Batch",
                "PHLabReport-NoAck",
                "phLabResultsELRv251Receiver",
            ),
            flags={
                "transaction": "elr",
                "identifier_mode": "GU",
                "result_mode": "RN",
                "require_timezone": True,
                "require_specimen": True,
                "allow_batch": True,
                "require_elr_reporting_facility": True,
                "profile_family": "ELR v2.5.1",
            },
        )
    )

    return tuple(profiles)


def profile_map(profiles: Iterable[Profile] | None = None) -> dict[str, Profile]:
    return {profile.id: profile for profile in (profiles or built_in_profiles())}


def profiles_by_group(profiles: Iterable[Profile] | None = None) -> dict[str, list[Profile]]:
    result: dict[str, list[Profile]] = {}
    for profile in profiles or built_in_profiles():
        result.setdefault(profile.group, []).append(profile)
    for group_profiles in result.values():
        group_profiles.sort(key=lambda profile: profile.name)
    return result


def _normalize_identifier(value: str) -> str:
    return "".join(character for character in value.casefold() if character.isalnum())


def detect_profiles(message: HL7Message, profiles: Iterable[Profile] | None = None) -> list[tuple[Profile, int, list[str]]]:
    candidates: list[tuple[Profile, int, list[str]]] = []
    profile_ids = message.profile_ids
    normalized_names = {
        _normalize_identifier(name)
        for name, _namespace, _oid, _oid_type in profile_ids
        if name
    }
    oids = {oid for _name, _namespace, oid, _oid_type in profile_ids if oid}

    for profile in profiles or built_in_profiles():
        score = 0
        reasons: list[str] = []
        if profile.oid and profile.oid in oids:
            score += 100
            reasons.append("MSH-21 OID")
        aliases = {_normalize_identifier(alias) for alias in profile.aliases}
        if normalized_names & aliases:
            score += 70
            reasons.append("MSH-21 profile name")
        if message.message_code == profile.message_code:
            score += 20
            reasons.append("message code")
        if message.trigger_event == profile.trigger_event:
            score += 15
            reasons.append("trigger event")
        if not message.message_structure or message.message_structure == profile.message_structure:
            score += 10
            reasons.append("message structure")
        if message.version == profile.version:
            score += 5
            reasons.append("version")
        if score >= 40:
            candidates.append((profile, score, reasons))
    return sorted(candidates, key=lambda item: (-item[1], item[0].group, item[0].name))


def serialize_profile(profile: Profile, *, indent: int = 2) -> str:
    return json.dumps(profile.to_dict(), indent=indent, ensure_ascii=False)


def catalog_manifest() -> list[dict[str, str]]:
    return [
        {
            "id": profile.id,
            "name": profile.name,
            "group": profile.group,
            "oid": profile.oid,
            "message_type": profile.message_type,
            "role": profile.role,
            "release": profile.release,
        }
        for profile in built_in_profiles()
    ]


def write_catalog_manifest(path: str | Path) -> None:
    Path(path).write_text(
        json.dumps(catalog_manifest(), indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
