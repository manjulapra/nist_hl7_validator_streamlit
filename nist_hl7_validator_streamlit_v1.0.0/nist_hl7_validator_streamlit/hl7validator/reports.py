"""Validation report serialization and local acknowledgment generation."""

from __future__ import annotations

import csv
import html
import io
import json
import zipfile
from datetime import datetime, timezone
from xml.etree import ElementTree as ET

from .model import ValidationIssue, ValidationResult


def result_json(result: ValidationResult, *, include_message: bool = True) -> str:
    return json.dumps(result.to_dict(include_message=include_message), indent=2, ensure_ascii=False) + "\n"


def result_csv(result: ValidationResult) -> str:
    output = io.StringIO(newline="")
    fieldnames = [
        "severity",
        "code",
        "category",
        "message",
        "path",
        "line",
        "segment",
        "segment_occurrence",
        "field",
        "repetition",
        "component",
        "subcomponent",
        "value",
        "expected",
        "profile_rule",
    ]
    writer = csv.DictWriter(output, fieldnames=fieldnames)
    writer.writeheader()
    for issue in result.sorted_issues():
        writer.writerow(issue.to_dict())
    return output.getvalue()


def _issue_xml(parent: ET.Element, issue: ValidationIssue) -> None:
    element = ET.SubElement(
        parent,
        "issue",
        {
            "severity": issue.severity,
            "code": issue.code,
            "category": issue.category,
            "path": issue.location.path,
        },
    )
    for name, value in (
        ("message", issue.message),
        ("value", issue.value),
        ("expected", issue.expected),
        ("profileRule", issue.profile_rule),
    ):
        child = ET.SubElement(element, name)
        child.text = value
    location = ET.SubElement(element, "location")
    for name, value in issue.to_dict().items():
        if name in {
            "line",
            "segment",
            "segment_occurrence",
            "field",
            "repetition",
            "component",
            "subcomponent",
        } and value is not None:
            location.set(name, str(value))


def result_xml(result: ValidationResult, *, include_message: bool = True) -> str:
    root = ET.Element("hl7ValidationReport", {"status": result.status})
    summary = ET.SubElement(root, "summary")
    for name, value in result.summary().items():
        child = ET.SubElement(summary, name)
        child.text = str(value)
    profile = ET.SubElement(root, "profile")
    for name, value in (
        ("id", result.profile.id),
        ("name", result.profile.name),
        ("group", result.profile.group),
        ("oid", result.profile.oid),
        ("release", result.profile.release),
    ):
        child = ET.SubElement(profile, name)
        child.text = value
    issues = ET.SubElement(root, "issues", {"count": str(len(result.issues))})
    for issue in result.sorted_issues():
        _issue_xml(issues, issue)
    if include_message:
        message = ET.SubElement(
            root,
            "message",
            {
                "source": result.message.source_name,
                "index": str(result.message.message_index),
            },
        )
        message.text = result.message.normalized
    ET.indent(root, space="  ")
    return ET.tostring(root, encoding="unicode", xml_declaration=True) + "\n"


def result_text(result: ValidationResult, *, include_message: bool = False) -> str:
    summary = result.summary()
    lines = [
        "HL7 v2 Laboratory Validation Report",
        "=" * 39,
        f"Status: {summary['status']}",
        f"Profile: {summary['profile_name']} ({summary['profile_id']})",
        f"Profile OID: {summary['profile_oid']}",
        f"Message: {summary['message_type']} / {summary['message_control_id']}",
        f"Version: {summary['version']}",
        f"Validated: {summary['validated_at']}",
        f"Errors: {summary['errors']}  Warnings: {summary['warnings']}  Info: {summary['info']}",
        "",
        "Issues",
        "------",
    ]
    if not result.issues:
        lines.append("No validation issues were reported.")
    for index, issue in enumerate(result.sorted_issues(), start=1):
        lines.extend(
            [
                f"{index}. [{issue.severity.upper()}] {issue.code} at {issue.location.path}",
                f"   {issue.message}",
            ]
        )
        if issue.value:
            lines.append(f"   Value: {issue.value}")
        if issue.expected:
            lines.append(f"   Expected: {issue.expected}")
    if include_message:
        lines.extend(["", "Normalized message", "------------------", result.message.normalized])
    return "\n".join(lines).rstrip() + "\n"


def result_html(result: ValidationResult, *, include_message: bool = True) -> str:
    summary = result.summary()
    issue_rows = []
    for issue in result.sorted_issues():
        issue_rows.append(
            "<tr>"
            f"<td><span class='sev {html.escape(issue.severity)}'>{html.escape(issue.severity.upper())}</span></td>"
            f"<td><code>{html.escape(issue.code)}</code></td>"
            f"<td><code>{html.escape(issue.location.path)}</code></td>"
            f"<td>{html.escape(issue.category)}</td>"
            f"<td>{html.escape(issue.message)}</td>"
            f"<td>{html.escape(issue.value)}</td>"
            f"<td>{html.escape(issue.expected)}</td>"
            "</tr>"
        )
    if not issue_rows:
        issue_rows.append("<tr><td colspan='7'>No validation issues were reported.</td></tr>")
    message_html = ""
    if include_message:
        message_html = (
            "<section><h2>Normalized message</h2>"
            f"<pre>{html.escape(result.message.normalized)}</pre></section>"
        )
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>HL7 validation report — {html.escape(summary['message_control_id'])}</title>
<style>
body {{ font-family: system-ui, -apple-system, Segoe UI, sans-serif; margin: 2rem; color: #182331; }}
h1 {{ border-bottom: 4px solid #d8a52b; padding-bottom: .5rem; }}
.metrics {{ display: grid; grid-template-columns: repeat(4, minmax(8rem, 1fr)); gap: .75rem; margin: 1rem 0 2rem; }}
.metric {{ border: 1px solid #ccd4dc; border-radius: 4px; padding: .75rem; background: #f7f9fb; }}
.metric strong {{ display: block; font-size: 1.5rem; }}
table {{ border-collapse: collapse; width: 100%; font-size: .9rem; }}
th, td {{ border: 1px solid #ccd4dc; padding: .5rem; text-align: left; vertical-align: top; }}
th {{ background: #e9eef3; }}
.sev {{ font-weight: 700; }} .error {{ color: #a11212; }} .warning {{ color: #7c5700; }} .info {{ color: #1f5b7a; }}
pre {{ white-space: pre-wrap; overflow-wrap: anywhere; background: #111b27; color: #edf2f7; padding: 1rem; border-radius: 4px; }}
code {{ font-family: ui-monospace, SFMono-Regular, Consolas, monospace; }}
small {{ color: #566573; }}
</style>
</head>
<body>
<h1>HL7 v2 Laboratory Validation Report</h1>
<p><strong>{html.escape(summary['status'])}</strong> — {html.escape(summary['profile_name'])}</p>
<div class="metrics">
<div class="metric"><small>Status</small><strong>{html.escape(summary['status'])}</strong></div>
<div class="metric"><small>Errors</small><strong>{summary['errors']}</strong></div>
<div class="metric"><small>Warnings</small><strong>{summary['warnings']}</strong></div>
<div class="metric"><small>Information</small><strong>{summary['info']}</strong></div>
</div>
<section>
<h2>Validation context</h2>
<table><tbody>
<tr><th>Profile</th><td>{html.escape(summary['profile_id'])}</td></tr>
<tr><th>Profile OID</th><td>{html.escape(summary['profile_oid'])}</td></tr>
<tr><th>Message</th><td>{html.escape(summary['message_type'])}</td></tr>
<tr><th>Control ID</th><td>{html.escape(summary['message_control_id'])}</td></tr>
<tr><th>Version</th><td>{html.escape(summary['version'])}</td></tr>
<tr><th>Validated</th><td>{html.escape(summary['validated_at'])}</td></tr>
</tbody></table>
</section>
<section><h2>Issues</h2>
<table><thead><tr><th>Severity</th><th>Code</th><th>Location</th><th>Category</th><th>Message</th><th>Value</th><th>Expected</th></tr></thead>
<tbody>{''.join(issue_rows)}</tbody></table></section>
{message_html}
</body></html>"""


def _escape_hl7(value: str, escape: str = "\\") -> str:
    replacements = {
        escape: f"{escape}E{escape}",
        "|": f"{escape}F{escape}",
        "^": f"{escape}S{escape}",
        "~": f"{escape}R{escape}",
        "&": f"{escape}T{escape}",
        "\r": f"{escape}.br{escape}",
        "\n": f"{escape}.br{escape}",
    }
    result = value
    for original, replacement in replacements.items():
        result = result.replace(original, replacement)
    return result


def generated_ack(result: ValidationResult) -> str:
    """Generate a deterministic HL7 v2.5.1 application ACK for local testing."""
    message = result.message
    delimiters = message.delimiters
    field = delimiters.field
    component = delimiters.component
    original = message.msh
    timestamp = datetime.now(timezone.utc).strftime("%Y%m%d%H%M%S+0000")
    sending_application = original.get(5) if original else "LOCAL_VALIDATOR"
    sending_facility = original.get(6) if original else "LOCAL"
    receiving_application = original.get(3) if original else "SOURCE"
    receiving_facility = original.get(4) if original else "SOURCE"
    trigger = message.trigger_event or "R01"
    ack_control_id = f"ACK-{message.control_id or 'UNKNOWN'}"
    encoding = delimiters.encoding_characters
    msh_fields = [
        encoding,
        sending_application,
        sending_facility,
        receiving_application,
        receiving_facility,
        timestamp,
        "",
        component.join(["ACK", trigger, "ACK"]),
        ack_control_id,
        "T",
        "2.5.1",
        "",
        "",
        "NE",
        "NE",
        "USA",
    ]
    segments = ["MSH" + field + field.join(msh_fields)]
    acknowledgment_code = "AA" if result.passed else "AE"
    text = "Message accepted" if result.passed else f"Validation failed with {result.errors} error(s)"
    segments.append(
        field.join(
            [
                "MSA",
                acknowledgment_code,
                message.control_id,
                _escape_hl7(text, delimiters.escape),
            ]
        )
    )
    for issue in result.sorted_issues():
        if issue.severity != "error":
            continue
        location = issue.location.path
        # ERR-2 ERL, ERR-3 CWE, ERR-4 severity, ERR-8 user message.
        err = [
            "ERR",
            "",
            _escape_hl7(location, delimiters.escape),
            component.join([issue.code, issue.message, "L"]),
            "E",
            "",
            "",
            "",
            _escape_hl7(issue.message, delimiters.escape),
        ]
        segments.append(field.join(err))
    return "\r".join(segments) + "\r"


def report_bundle(result: ValidationResult, *, include_message: bool = True) -> bytes:
    """Create a ZIP containing every report format and a generated ACK."""
    buffer = io.BytesIO()
    stem = result.message.control_id or f"message-{result.message.message_index}"
    safe_stem = "".join(char if char.isalnum() or char in "-_" else "_" for char in stem)
    with zipfile.ZipFile(buffer, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        archive.writestr(f"{safe_stem}-report.json", result_json(result, include_message=include_message))
        archive.writestr(f"{safe_stem}-issues.csv", result_csv(result))
        archive.writestr(f"{safe_stem}-report.xml", result_xml(result, include_message=include_message))
        archive.writestr(f"{safe_stem}-report.html", result_html(result, include_message=include_message))
        archive.writestr(f"{safe_stem}-report.txt", result_text(result, include_message=include_message))
        archive.writestr(f"{safe_stem}-ack.hl7", generated_ack(result))
    return buffer.getvalue()


def batch_report_bundle(
    results: list[ValidationResult] | tuple[ValidationResult, ...],
    *,
    include_message: bool = True,
) -> bytes:
    """Create one ZIP with report bundles for multiple parsed messages."""
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        manifest: list[dict[str, object]] = []
        for index, result in enumerate(results, start=1):
            stem = result.message.control_id or f"message-{index}"
            safe_stem = "".join(char if char.isalnum() or char in "-_" else "_" for char in stem)
            folder = f"{index:03d}-{safe_stem}"
            archive.writestr(f"{folder}/report.json", result_json(result, include_message=include_message))
            archive.writestr(f"{folder}/issues.csv", result_csv(result))
            archive.writestr(f"{folder}/report.xml", result_xml(result, include_message=include_message))
            archive.writestr(f"{folder}/report.html", result_html(result, include_message=include_message))
            archive.writestr(f"{folder}/report.txt", result_text(result, include_message=include_message))
            archive.writestr(f"{folder}/ack.hl7", generated_ack(result))
            manifest.append(result.summary())
        archive.writestr("manifest.json", json.dumps(manifest, indent=2, ensure_ascii=False) + "\n")
    return buffer.getvalue()
