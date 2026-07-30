"""Streamlit interface for the local HL7 v2 laboratory validator."""

from __future__ import annotations

import hashlib
import html
import json
from dataclasses import asdict
from datetime import datetime, timezone
from typing import Any

import pandas as pd
import streamlit as st

from hl7validator.inspector import (
    field_rows,
    issue_rows,
    profile_field_rows,
    profile_segment_rows,
    result_comparison,
    segment_rows,
)
from hl7validator.model import Profile, ValidationOptions, ValidationResult
from hl7validator.parser import HL7ParseError, parse_er7_messages
from hl7validator.profile_loader import load_profiles
from hl7validator.profiles import built_in_profiles, detect_profiles, serialize_profile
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


APP_VERSION = "1.0.0"
AUTO_PROFILE = "__AUTO__"
MAX_HISTORY = 30

st.set_page_config(
    page_title="HL7 v2 Laboratory Validator",
    layout="wide",
    initial_sidebar_state="expanded",
)


CUSTOM_CSS = """
<style>
:root {
  --lab-navy: #17324d;
  --lab-navy-dark: #0f2538;
  --lab-gold: #d5a52d;
  --lab-blue: #2d6f9f;
  --lab-ink: #182733;
  --lab-muted: #596b78;
  --lab-line: #cbd5dd;
  --lab-panel: #ffffff;
  --lab-bg: #f1f4f6;
  --lab-error: #a51d21;
  --lab-warning: #8a5b00;
  --lab-success: #27633f;
}
html, body, [class*="css"] { color: var(--lab-ink); }
.stApp { background: var(--lab-bg); }
[data-testid="stHeader"] { background: rgba(241,244,246,.94); }
[data-testid="stSidebar"] { background: #e8edf1; border-right: 1px solid var(--lab-line); }
[data-testid="stSidebar"] h1, [data-testid="stSidebar"] h2, [data-testid="stSidebar"] h3 { color: var(--lab-navy); }
.block-container { max-width: 1500px; padding-top: 1rem; padding-bottom: 2rem; }
.lab-banner {
  background: var(--lab-navy-dark); color: #fff; border-bottom: 5px solid var(--lab-gold);
  padding: .6rem 1rem; font-size: .84rem; letter-spacing: .02em; margin: -1rem -1rem 1rem;
}
.lab-header {
  background: linear-gradient(110deg, var(--lab-navy-dark), var(--lab-navy)); color: #fff;
  padding: 1.25rem 1.5rem; border-radius: 5px; border-left: 7px solid var(--lab-gold);
  box-shadow: 0 2px 7px rgba(15,37,56,.16); margin-bottom: 1rem;
}
.lab-header h1 { color: #fff; margin: 0; font-size: 2rem; font-weight: 650; }
.lab-header p { margin: .35rem 0 0; color: #e8eff5; }
.lab-kicker { text-transform: uppercase; letter-spacing: .12em; font-size: .72rem; color: #f0cf75; font-weight: 700; }
.lab-card {
  background: var(--lab-panel); border: 1px solid var(--lab-line); border-radius: 5px;
  padding: 1rem 1.1rem; box-shadow: 0 1px 3px rgba(15,37,56,.06); margin-bottom: .8rem;
}
.lab-status { border-left: 7px solid; padding: .8rem 1rem; border-radius: 4px; margin: .6rem 0 1rem; font-weight: 650; }
.lab-status.pass { color: var(--lab-success); background: #edf7f1; border-color: var(--lab-success); }
.lab-status.fail { color: var(--lab-error); background: #fbefef; border-color: var(--lab-error); }
.lab-status.neutral { color: var(--lab-navy); background: #edf3f7; border-color: var(--lab-blue); }
.lab-small { color: var(--lab-muted); font-size: .84rem; }
.lab-meta { display: grid; grid-template-columns: repeat(auto-fit,minmax(180px,1fr)); gap: .6rem; margin: .5rem 0 1rem; }
.lab-meta > div { background: #f7f9fa; border: 1px solid var(--lab-line); padding: .65rem .75rem; border-radius: 4px; }
.lab-meta b { display: block; color: var(--lab-navy); font-size: .78rem; text-transform: uppercase; letter-spacing: .04em; margin-bottom: .2rem; }
.lab-footer { border-top: 1px solid var(--lab-line); margin-top: 2rem; padding-top: .8rem; color: var(--lab-muted); font-size: .78rem; }
code { color: #17324d; }
.stButton > button, .stDownloadButton > button { border-radius: 3px; font-weight: 600; }
.stButton > button[kind="primary"] { background: var(--lab-navy); border-color: var(--lab-navy); }
[data-baseweb="tab-list"] { gap: .25rem; }
[data-baseweb="tab"] { background: #e5ebef; border-radius: 3px 3px 0 0; padding-left: 1rem; padding-right: 1rem; }
[data-baseweb="tab"][aria-selected="true"] { background: var(--lab-panel); color: var(--lab-navy); border-top: 3px solid var(--lab-gold); }
</style>
"""
st.markdown(CUSTOM_CSS, unsafe_allow_html=True)


def _initialize_state() -> None:
    defaults: dict[str, Any] = {
        "message_editor": "",
        "uploaded_digest": "",
        "imported_profiles": [],
        "import_notices": [],
        "last_results": [],
        "last_messages": [],
        "last_detections": [],
        "last_unmatched": [],
        "history": [],
        "validation_run": 0,
    }
    for key, value in defaults.items():
        if key not in st.session_state:
            st.session_state[key] = value


def _all_profiles() -> list[Profile]:
    profiles = list(built_in_profiles())
    known = {profile.id for profile in profiles}
    for profile in st.session_state.imported_profiles:
        if profile.id not in known:
            profiles.append(profile)
            known.add(profile.id)
    return profiles


def _profile_label(profile: Profile) -> str:
    imported = " · imported" if profile.imported else ""
    return f"{profile.name}  [{profile.id}]{imported}"


def _safe_name(value: str, fallback: str = "message") -> str:
    cleaned = "".join(character if character.isalnum() or character in "-_" else "_" for character in value)
    return cleaned.strip("_") or fallback


def _h(value: Any) -> str:
    return html.escape(str(value or "—"))


def _history_label(entry: dict[str, Any]) -> str:
    result: ValidationResult = entry["result"]
    return (
        f"{entry['sequence']:02d} · {result.status} · {result.message.control_id or 'no control ID'} "
        f"· {result.profile.id} · {entry['created_at']}"
    )


def _add_history(results: list[ValidationResult]) -> None:
    history: list[dict[str, Any]] = st.session_state.history
    for result in results:
        st.session_state.validation_run += 1
        history.append(
            {
                "id": f"run-{st.session_state.validation_run}",
                "sequence": st.session_state.validation_run,
                "created_at": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%SZ"),
                "result": result,
            }
        )
    st.session_state.history = history[-MAX_HISTORY:]


def _decode_uploaded_message(uploaded: Any) -> None:
    if uploaded is None:
        return
    raw = uploaded.getvalue()
    digest = hashlib.sha256(raw).hexdigest()
    if digest == st.session_state.uploaded_digest:
        return
    for encoding in ("utf-8-sig", "utf-8", "cp1252", "latin-1"):
        try:
            st.session_state.message_editor = raw.decode(encoding)
            st.session_state.uploaded_digest = digest
            st.session_state.message_source_name = uploaded.name
            return
        except UnicodeDecodeError:
            continue
    st.error("The uploaded message could not be decoded as text.")


def _validation_options_from_sidebar() -> ValidationOptions:
    return ValidationOptions(
        require_profile_id=st.session_state.opt_require_profile,
        allow_unknown_segments=st.session_state.opt_allow_unknown,
        validate_structure=st.session_state.opt_structure,
        validate_datatypes=st.session_state.opt_datatypes,
        validate_value_sets=st.session_state.opt_valuesets,
        validate_lab_rules=st.session_state.opt_lab_rules,
        validate_escapes=st.session_state.opt_escapes,
        re_empty_as_info=st.session_state.opt_re_info,
        max_issues=st.session_state.opt_max_issues,
    )


def _run_validation(raw_message: str, profile_choice: str, profiles: list[Profile]) -> None:
    source_name = st.session_state.get("message_source_name", "pasted message")
    try:
        messages = parse_er7_messages(raw_message, source_name=source_name)
    except HL7ParseError as exc:
        st.session_state.last_results = []
        st.session_state.last_messages = []
        st.session_state.last_detections = []
        st.session_state.last_unmatched = [str(exc)]
        return

    profile_lookup = {profile.id: profile for profile in profiles}
    results: list[ValidationResult] = []
    detections: list[dict[str, Any]] = []
    unmatched: list[str] = []
    options = _validation_options_from_sidebar()

    for message in messages:
        if profile_choice == AUTO_PROFILE:
            candidates = detect_profiles(message, profiles)
            if not candidates:
                unmatched.append(
                    f"Message {message.message_index} ({message.control_id or 'no control ID'}): "
                    "no profile reached the detection threshold. Select a profile explicitly."
                )
                continue
            profile, score, reasons = candidates[0]
            detections.append(
                {
                    "message_index": message.message_index,
                    "selected_profile": profile.id,
                    "score": score,
                    "reasons": reasons,
                    "alternatives": [
                        {
                            "profile": candidate.id,
                            "score": candidate_score,
                            "reasons": candidate_reasons,
                        }
                        for candidate, candidate_score, candidate_reasons in candidates[1:6]
                    ],
                }
            )
        else:
            profile = profile_lookup[profile_choice]
        results.append(validate_message(message, profile, options))

    st.session_state.last_messages = messages
    st.session_state.last_results = results
    st.session_state.last_detections = detections
    st.session_state.last_unmatched = unmatched
    if results:
        _add_history(results)


def _render_status(result: ValidationResult) -> None:
    css_class = "pass" if result.passed else "fail"
    details = (
        f"{result.errors} error(s), {result.warnings} warning(s), {result.infos} informational finding(s)"
    )
    st.markdown(
        f"<div class='lab-status {css_class}'>{result.status} — {details}</div>",
        unsafe_allow_html=True,
    )


def _render_issue_table(result: ValidationResult) -> None:
    st.subheader("Validation findings")
    if not result.issues:
        st.success("No validation issues were reported for the selected profile and options.")
        return

    all_severities = [severity for severity in ("error", "warning", "info") if any(i.severity == severity for i in result.issues)]
    all_categories = sorted({issue.category for issue in result.issues})
    filter_columns = st.columns([1.2, 1.5, 2.3])
    severities = filter_columns[0].multiselect(
        "Severity",
        all_severities,
        default=all_severities,
        key=f"severity_filter_{result.message.message_index}_{result.profile.id}_{result.validated_at}",
    )
    categories = filter_columns[1].multiselect(
        "Category",
        all_categories,
        default=all_categories,
        key=f"category_filter_{result.message.message_index}_{result.profile.id}_{result.validated_at}",
    )
    query = filter_columns[2].text_input(
        "Search findings",
        placeholder="Code, location, message, value…",
        key=f"issue_query_{result.message.message_index}_{result.profile.id}_{result.validated_at}",
    ).casefold()

    filtered = []
    for issue in result.sorted_issues():
        searchable = " ".join(
            [issue.code, issue.location.path, issue.category, issue.message, issue.value, issue.expected]
        ).casefold()
        if issue.severity in severities and issue.category in categories and (not query or query in searchable):
            filtered.append(issue)

    rows = issue_rows(filtered)
    display_columns = ["severity", "code", "path", "category", "message", "value", "expected"]
    st.dataframe(
        pd.DataFrame(rows, columns=display_columns),
        hide_index=True,
        use_container_width=True,
        height=min(520, 82 + 35 * max(1, min(len(rows), 12))),
    )
    st.caption(f"Showing {len(rows)} of {len(result.issues)} findings.")

    if filtered:
        labels = [
            f"{index:03d} · {issue.severity.upper()} · {issue.code} · {issue.location.path}"
            for index, issue in enumerate(filtered, start=1)
        ]
        selected_label = st.selectbox(
            "Finding details",
            labels,
            key=f"issue_detail_{result.message.message_index}_{result.profile.id}_{result.validated_at}",
        )
        issue = filtered[labels.index(selected_label)]
        detail_columns = st.columns([2, 1])
        with detail_columns[0]:
            st.markdown(f"**{issue.message}**")
            st.markdown(
                f"- **Code:** `{issue.code}`\n"
                f"- **Location:** `{issue.location.path}`\n"
                f"- **Category:** {issue.category}\n"
                f"- **Profile rule:** {issue.profile_rule or '—'}"
            )
            if issue.value:
                st.markdown("**Actual value**")
                st.code(issue.value, language=None)
            if issue.expected:
                st.markdown("**Expected**")
                st.code(issue.expected, language=None)
        with detail_columns[1]:
            if issue.location.segment:
                segment = result.message.segment(
                    issue.location.segment, issue.location.segment_occurrence or 1
                )
                if segment:
                    st.markdown("**Source segment**")
                    st.code(segment.raw, language=None)
                    st.caption(f"Input line {segment.line}")


def _render_report_downloads(result: ValidationResult, include_message: bool) -> None:
    stem = _safe_name(result.message.control_id, f"message-{result.message.message_index}")
    st.subheader("Export")
    row1 = st.columns(4)
    row1[0].download_button(
        "JSON report",
        result_json(result, include_message=include_message),
        file_name=f"{stem}-report.json",
        mime="application/json",
        use_container_width=True,
    )
    row1[1].download_button(
        "CSV findings",
        result_csv(result),
        file_name=f"{stem}-issues.csv",
        mime="text/csv",
        use_container_width=True,
    )
    row1[2].download_button(
        "XML report",
        result_xml(result, include_message=include_message),
        file_name=f"{stem}-report.xml",
        mime="application/xml",
        use_container_width=True,
    )
    row1[3].download_button(
        "HTML report",
        result_html(result, include_message=include_message),
        file_name=f"{stem}-report.html",
        mime="text/html",
        use_container_width=True,
    )
    row2 = st.columns(4)
    row2[0].download_button(
        "Text report",
        result_text(result, include_message=include_message),
        file_name=f"{stem}-report.txt",
        mime="text/plain",
        use_container_width=True,
    )
    row2[1].download_button(
        "Generated ACK",
        generated_ack(result),
        file_name=f"{stem}-ack.hl7",
        mime="text/plain",
        use_container_width=True,
    )
    row2[2].download_button(
        "Complete ZIP",
        report_bundle(result, include_message=include_message),
        file_name=f"{stem}-validation-bundle.zip",
        mime="application/zip",
        use_container_width=True,
    )
    row2[3].download_button(
        "Normalized ER7",
        result.message.normalized,
        file_name=f"{stem}-normalized.hl7",
        mime="text/plain",
        use_container_width=True,
    )


def _render_validation_results() -> None:
    results: list[ValidationResult] = st.session_state.last_results
    unmatched: list[str] = st.session_state.last_unmatched
    if unmatched:
        for item in unmatched:
            st.error(item)
    if not results:
        st.markdown(
            "<div class='lab-card'><b>No validation result yet.</b><br>Load or paste an ER7 message, select a profile, and run validation.</div>",
            unsafe_allow_html=True,
        )
        return

    if len(results) > 1:
        batch_errors = sum(result.errors for result in results)
        batch_warnings = sum(result.warnings for result in results)
        batch_columns = st.columns(4)
        batch_columns[0].metric("Messages", len(results))
        batch_columns[1].metric("Passed", sum(result.passed for result in results))
        batch_columns[2].metric("Errors", batch_errors)
        batch_columns[3].metric("Warnings", batch_warnings)
        st.download_button(
            "Download all message reports",
            batch_report_bundle(results, include_message=True),
            file_name="hl7-batch-validation-reports.zip",
            mime="application/zip",
        )

    labels = [
        f"Message {result.message.message_index}: {result.message.control_id or 'no control ID'} · {result.profile.id}"
        for result in results
    ]
    selected_label = st.selectbox("Result message", labels, key="result_message_selector")
    result = results[labels.index(selected_label)]

    _render_status(result)
    metrics = st.columns(5)
    metrics[0].metric("Errors", result.errors)
    metrics[1].metric("Warnings", result.warnings)
    metrics[2].metric("Information", result.infos)
    metrics[3].metric("Segments", len(result.message.segments))
    metrics[4].metric("Runtime", f"{result.duration_ms:.2f} ms")

    st.markdown(
        "<div class='lab-meta'>"
        f"<div><b>Profile</b>{_h(result.profile.name)}</div>"
        f"<div><b>Profile ID</b><code>{_h(result.profile.id)}</code></div>"
        f"<div><b>Profile OID</b><code>{_h(result.profile.oid)}</code></div>"
        f"<div><b>Message type</b><code>{_h(result.profile.message_type)}</code></div>"
        f"<div><b>Control ID</b><code>{_h(result.message.control_id)}</code></div>"
        f"<div><b>HL7 version</b><code>{_h(result.message.version)}</code></div>"
        "</div>",
        unsafe_allow_html=True,
    )

    for detection in st.session_state.last_detections:
        if detection["message_index"] == result.message.message_index:
            with st.expander("Profile auto-detection details"):
                st.write(
                    f"Selected **{detection['selected_profile']}** with score **{detection['score']}** "
                    f"from: {', '.join(detection['reasons'])}."
                )
                if detection["alternatives"]:
                    st.dataframe(
                        pd.DataFrame(detection["alternatives"]),
                        hide_index=True,
                        use_container_width=True,
                    )

    _render_issue_table(result)
    include_message = st.checkbox(
        "Include normalized message content in exported reports",
        value=True,
        key=f"include_message_{result.message.message_index}_{result.validated_at}",
        help="Turn this off before sharing reports that should not contain message data.",
    )
    _render_report_downloads(result, include_message)
    with st.expander("Normalized ER7 message"):
        st.code(result.message.normalized.replace("\r", "\n"), language=None)


def _render_message_inspector() -> None:
    messages = st.session_state.last_messages
    if not messages:
        raw = st.session_state.message_editor
        if raw.strip():
            try:
                messages = parse_er7_messages(raw, source_name="editor")
            except HL7ParseError as exc:
                st.warning(f"The editor content is not currently parseable: {exc}")
                return
        else:
            st.info("Load a message in the Validation tab to inspect its segments and fields.")
            return

    message_labels = [
        f"Message {message.message_index}: {message.control_id or 'no control ID'} · "
        f"{message.message_code}^{message.trigger_event}^{message.message_structure}"
        for message in messages
    ]
    selected = st.selectbox("Message", message_labels, key="inspector_message")
    message = messages[message_labels.index(selected)]

    metrics = st.columns(4)
    metrics[0].metric("Segments", len(message.segments))
    metrics[1].metric("Unique segment types", len(message.segment_counts()))
    metrics[2].metric("Version", message.version or "—")
    metrics[3].metric("Profile IDs", len(message.profile_ids))

    st.markdown("#### Declared delimiters")
    delimiter_rows = [
        {"role": key, "character": value, "escaped representation": repr(value)}
        for key, value in message.delimiters.as_dict().items()
    ]
    st.dataframe(pd.DataFrame(delimiter_rows), hide_index=True, use_container_width=True)

    st.markdown("#### Segment map")
    st.dataframe(
        pd.DataFrame(segment_rows(message)),
        hide_index=True,
        use_container_width=True,
        height=min(520, 82 + 35 * min(len(message.segments), 12)),
    )

    segment_labels = [
        f"Line {segment.line}: {segment.name}[{segment.occurrence}]"
        for segment in message.segments
    ]
    selected_segment_label = st.selectbox("Inspect segment", segment_labels, key="inspector_segment")
    segment = message.segments[segment_labels.index(selected_segment_label)]
    st.code(segment.raw, language=None)
    st.dataframe(
        pd.DataFrame(field_rows(message, segment.name, segment.occurrence)),
        hide_index=True,
        use_container_width=True,
    )

    populated_fields = [
        number for number in range(1, segment.field_count() + 1) if segment.get(number)
    ]
    if populated_fields:
        field_number = st.selectbox(
            "Decompose populated field",
            populated_fields,
            format_func=lambda number: f"{segment.name}[{segment.occurrence}]-{number}",
            key="inspector_decompose_field",
        )
        raw_value = segment.get(field_number)
        decomposition: list[dict[str, Any]] = []
        for repetition_index, repetition in enumerate(
            raw_value.split(message.delimiters.repetition), start=1
        ):
            for component_index, component in enumerate(
                repetition.split(message.delimiters.component), start=1
            ):
                for subcomponent_index, subcomponent in enumerate(
                    component.split(message.delimiters.subcomponent), start=1
                ):
                    decomposition.append(
                        {
                            "repetition": repetition_index,
                            "component": component_index,
                            "subcomponent": subcomponent_index,
                            "value": subcomponent,
                        }
                    )
        st.dataframe(pd.DataFrame(decomposition), hide_index=True, use_container_width=True)

    if message.profile_ids:
        st.markdown("#### MSH-21 profile identifiers")
        st.dataframe(
            pd.DataFrame(
                message.profile_ids,
                columns=["profile name", "namespace", "universal ID / OID", "universal ID type"],
            ),
            hide_index=True,
            use_container_width=True,
        )
    if message.parse_notices:
        st.markdown("#### Parser notices")
        for notice in message.parse_notices:
            st.info(notice)


def _render_profile_viewer(profiles: list[Profile], default_id: str | None) -> None:
    profile_ids = [profile.id for profile in profiles]
    default_index = profile_ids.index(default_id) if default_id in profile_ids else 0
    selected_id = st.selectbox(
        "Conformance profile",
        profile_ids,
        index=default_index,
        format_func=lambda identifier: _profile_label(next(p for p in profiles if p.id == identifier)),
        key="viewer_profile",
    )
    profile = next(profile for profile in profiles if profile.id == selected_id)

    st.markdown(
        "<div class='lab-meta'>"
        f"<div><b>Family</b>{_h(profile.group)}</div>"
        f"<div><b>Message type</b><code>{_h(profile.message_type)}</code></div>"
        f"<div><b>Role</b>{_h(profile.role)}</div>"
        f"<div><b>OID</b><code>{_h(profile.oid)}</code></div>"
        f"<div><b>Version</b>{_h(profile.version)}</div>"
        f"<div><b>Source</b>{_h(profile.source)}</div>"
        "</div>",
        unsafe_allow_html=True,
    )
    st.write(profile.description)
    st.caption(profile.release)

    st.markdown("#### Message structure")
    segment_table = pd.DataFrame(profile_segment_rows(profile))
    st.dataframe(segment_table, hide_index=True, use_container_width=True)

    segment_names = [rule.name for rule in profile.segment_rules]
    selected_segment = st.selectbox("Segment field constraints", segment_names, key="viewer_segment")
    field_table = pd.DataFrame(profile_field_rows(profile, selected_segment))
    st.dataframe(field_table, hide_index=True, use_container_width=True, height=520)

    statement_rows = [
        {
            "id": statement.id,
            "severity": statement.severity,
            "executable": statement.executable,
            "category": statement.category,
            "statement": statement.text,
        }
        for statement in profile.conformance_statements
    ]
    st.markdown("#### Conformance statements")
    if statement_rows:
        st.dataframe(pd.DataFrame(statement_rows), hide_index=True, use_container_width=True)
    else:
        st.info("This imported profile contains no retained conformance statements.")

    st.download_button(
        "Download profile JSON",
        serialize_profile(profile),
        file_name=f"{_safe_name(profile.id, 'profile')}.json",
        mime="application/json",
    )


def _render_value_sets(profiles: list[Profile], default_id: str | None) -> None:
    profile_ids = [profile.id for profile in profiles]
    default_index = profile_ids.index(default_id) if default_id in profile_ids else 0
    selected_id = st.selectbox(
        "Profile",
        profile_ids,
        index=default_index,
        format_func=lambda identifier: _profile_label(next(p for p in profiles if p.id == identifier)),
        key="valueset_profile",
    )
    profile = next(profile for profile in profiles if profile.id == selected_id)
    if not profile.value_sets:
        st.info("No local value sets are attached to this profile.")
        return
    value_set_ids = sorted(profile.value_sets)
    selected_table = st.selectbox(
        "Value set",
        value_set_ids,
        format_func=lambda identifier: f"{identifier} — {profile.value_sets[identifier].name}",
        key="valueset_id",
    )
    value_set = profile.value_sets[selected_table]
    query = st.text_input("Search code or display", key="valueset_search").casefold()
    rows = [
        {"code": code, "display": display}
        for code, display in value_set.codes.items()
        if not query or query in code.casefold() or query in display.casefold()
    ]
    meta = st.columns(4)
    meta[0].metric("Codes", len(value_set.codes))
    meta[1].metric("Displayed", len(rows))
    meta[2].metric("Binding", "Extensible" if value_set.extensible else "Closed")
    meta[3].metric("Case", "Sensitive" if value_set.case_sensitive else "Insensitive")
    st.caption(value_set.source)
    st.dataframe(pd.DataFrame(rows), hide_index=True, use_container_width=True, height=520)
    st.download_button(
        "Download value set JSON",
        json.dumps(asdict(value_set), indent=2, ensure_ascii=False) + "\n",
        file_name=f"{_safe_name(value_set.id, 'value-set')}.json",
        mime="application/json",
    )


def _render_history() -> None:
    history: list[dict[str, Any]] = st.session_state.history
    action_columns = st.columns([1, 4])
    if action_columns[0].button("Clear history", disabled=not history):
        st.session_state.history = []
        st.rerun()
    action_columns[1].caption(
        f"History is held only in this Streamlit session; the most recent {MAX_HISTORY} message results are retained."
    )
    if not history:
        st.info("No validation history is available in this session.")
        return

    summary_rows = []
    for entry in reversed(history):
        result: ValidationResult = entry["result"]
        summary_rows.append(
            {
                "run": entry["sequence"],
                "time (UTC)": entry["created_at"],
                "status": result.status,
                "control ID": result.message.control_id,
                "profile": result.profile.id,
                "errors": result.errors,
                "warnings": result.warnings,
                "info": result.infos,
            }
        )
    st.dataframe(pd.DataFrame(summary_rows), hide_index=True, use_container_width=True)

    entries_by_label = {_history_label(entry): entry for entry in history}
    st.markdown("#### Restore a run")
    restore_label = st.selectbox("History run", list(reversed(entries_by_label)), key="history_restore")
    restore_entry = entries_by_label[restore_label]
    if st.button("Load this message into the editor"):
        st.session_state.message_editor = restore_entry["result"].message.normalized.replace("\r", "\n")
        st.session_state.message_source_name = "restored history"
        st.session_state.uploaded_digest = ""
        st.success("The message has been loaded into the Validation editor.")

    if len(history) >= 2:
        st.markdown("#### Compare validation runs")
        labels = list(reversed(entries_by_label))
        compare_columns = st.columns(2)
        left_label = compare_columns[0].selectbox("Baseline", labels, index=min(1, len(labels) - 1), key="compare_left")
        right_label = compare_columns[1].selectbox("Comparison", labels, index=0, key="compare_right")
        if left_label == right_label:
            st.info("Select two different runs to compare findings.")
        else:
            left_result = entries_by_label[left_label]["result"]
            right_result = entries_by_label[right_label]["result"]
            comparison = result_comparison(left_result, right_result)
            summary = comparison["summary"]
            delta_columns = st.columns(5)
            delta_columns[0].metric("Error delta", summary["error_delta"])
            delta_columns[1].metric("Warning delta", summary["warning_delta"])
            delta_columns[2].metric("Added", summary["added"])
            delta_columns[3].metric("Resolved", summary["resolved"])
            delta_columns[4].metric("Unchanged", summary["unchanged"])
            comparison_tabs = st.tabs(["Added", "Resolved", "Unchanged"])
            for tab, key in zip(comparison_tabs, ("added", "resolved", "unchanged")):
                with tab:
                    rows = issue_rows(comparison[key])
                    if rows:
                        st.dataframe(
                            pd.DataFrame(rows)[["severity", "code", "path", "message"]],
                            hide_index=True,
                            use_container_width=True,
                        )
                    else:
                        st.caption(f"No {key} findings.")


def _render_help(profiles: list[Profile]) -> None:
    st.markdown(
        """
### Local workflow

This application performs context-free validation of HL7 v2 ER7 messages against a selected laboratory conformance profile. It accepts pasted text, uploaded text/ER7 files, MLLP-framed messages, and file or batch envelopes containing multiple `MSH` messages. Validation is performed entirely in the local Python process.

### Validation layers

The engine checks parsing and delimiters, message type and version, profile identification in `MSH-21`, segment and field usage/cardinality, fixed values, lengths, datatype syntax, locally available value-set bindings, escape sequences, laboratory identifier modes, order/result grouping, ORC/OBR consistency, RU/RN and PRU/PRN uniqueness, observation datatype alignment, specimen rules, acknowledgment consistency, eDOS master-file structure, and ELR-specific recommendations.

### Important scope boundary

The bundled profiles reproduce the registered legacy laboratory profile families and their principal computable constraints in a clean-room implementation. They are not a byte-for-byte copy of the retired NIST runtime or a certification determination. Full external terminology validation is intentionally not bundled; imported official XML profiles may add constraints, while narrative predicates that cannot be translated safely remain visible as non-executable statements.

### Privacy

No server-side database is used. Messages, reports, imported profiles, and history remain in Streamlit session memory unless you explicitly download a file. A local deployment can still be exposed to other machines if Streamlit is configured to listen on a non-loopback network interface, so use normal access controls for messages containing protected health information.
        """
    )

    st.markdown("### Included profile catalog")
    catalog_rows = [
        {
            "family": profile.group,
            "profile ID": profile.id,
            "OID": profile.oid,
            "message type": profile.message_type,
            "role": profile.role,
        }
        for profile in profiles
        if not profile.imported
    ]
    st.dataframe(pd.DataFrame(catalog_rows), hide_index=True, use_container_width=True, height=560)

    st.markdown("### Native custom-profile shape")
    st.code(
        """{
  "id": "CUSTOM_ORU_PROFILE",
  "name": "Custom ORU profile",
  "group": "Imported",
  "oid": "2.16.840.1.113883.3.9999.1",
  "version": "2.5.1",
  "message_code": "ORU",
  "trigger_event": "R01",
  "message_structure": "ORU_R01",
  "segment_rules": [
    {
      "name": "MSH", "usage": "R", "min_occurs": 1, "max_occurs": 1,
      "fields": [
        {"field": 10, "name": "Message Control ID", "usage": "R", "datatype": "ST"}
      ]
    }
  ],
  "value_sets": {
    "LOCAL_STATUS": {"name": "Local status", "codes": {"F": "Final"}}
  }
}""",
        language="json",
    )
    st.caption(
        "JSON, YAML, and namespace-qualified NIST/IGAMT-style XML are accepted. XML imports are best-effort because historical export schemas vary."
    )


_initialize_state()

st.markdown(
    "<div class='lab-banner'>LOCAL CONFORMANCE WORKSPACE · HL7 v2.5.1 LABORATORY MESSAGING</div>",
    unsafe_allow_html=True,
)
st.markdown(
    """
<div class="lab-header">
  <div class="lab-kicker">Independent local implementation</div>
  <h1>HL7 v2 Laboratory Validator</h1>
  <p>Context-free message validation, profile inspection, terminology lookup, comparison, and report export.</p>
</div>
""",
    unsafe_allow_html=True,
)

profiles = _all_profiles()
profiles_by_id = {profile.id: profile for profile in profiles}
groups = sorted({profile.group for profile in profiles})

with st.sidebar:
    st.header("Validation context")
    mode = st.radio(
        "Profile selection",
        ["Select profile", "Auto-detect from MSH-21"],
        help="Auto-detection prioritizes an exact registered OID, then profile name and message metadata.",
    )
    selected_profile_id: str
    selected_group: str | None = None
    if mode == "Auto-detect from MSH-21":
        selected_profile_id = AUTO_PROFILE
        st.info("Each parsed message may be matched to a different profile.")
    else:
        selected_group = st.selectbox("Profile family", groups)
        group_profiles = [profile for profile in profiles if profile.group == selected_group]
        selected_profile_id = st.selectbox(
            "Conformance profile",
            [profile.id for profile in group_profiles],
            format_func=lambda identifier: _profile_label(profiles_by_id[identifier]),
        )
        selected_profile = profiles_by_id[selected_profile_id]
        st.caption(f"{selected_profile.message_type} · {selected_profile.oid or 'no OID'}")

    with st.expander("Validation options", expanded=False):
        st.checkbox("Require matching MSH-21 profile ID", value=True, key="opt_require_profile")
        st.checkbox("Validate segment structure", value=True, key="opt_structure")
        st.checkbox("Validate datatype syntax", value=True, key="opt_datatypes")
        st.checkbox("Validate local value sets", value=True, key="opt_valuesets")
        st.checkbox("Apply laboratory conformance rules", value=True, key="opt_lab_rules")
        st.checkbox("Validate HL7 escape sequences", value=True, key="opt_escapes")
        st.checkbox("Allow unknown segments as warnings", value=False, key="opt_allow_unknown")
        st.checkbox("Report empty RE fields as information", value=False, key="opt_re_info")
        st.number_input(
            "Maximum findings per message",
            min_value=25,
            max_value=5000,
            value=500,
            step=25,
            key="opt_max_issues",
        )

    with st.expander("Import custom profile", expanded=False):
        custom_profile_file = st.file_uploader(
            "JSON, YAML, or NIST/IGAMT XML",
            type=["json", "yaml", "yml", "xml", "profile"],
            key="custom_profile_uploader",
        )
        if st.button("Import profile", disabled=custom_profile_file is None, use_container_width=True):
            try:
                loaded = load_profiles(
                    custom_profile_file.getvalue(),
                    filename=custom_profile_file.name,
                )
                built_in_ids = {profile.id for profile in built_in_profiles()}
                imported = [
                    profile for profile in st.session_state.imported_profiles if profile.id not in {p.id for p in loaded.profiles}
                ]
                skipped = []
                for profile in loaded.profiles:
                    if profile.id in built_in_ids:
                        skipped.append(profile.id)
                    else:
                        imported.append(profile)
                st.session_state.imported_profiles = imported
                st.session_state.import_notices = list(loaded.warnings)
                if skipped:
                    st.warning("Built-in profile IDs were not replaced: " + ", ".join(skipped))
                if loaded.profiles and len(skipped) < len(loaded.profiles):
                    st.success(
                        f"Imported {len(loaded.profiles) - len(skipped)} profile(s) from {loaded.detected_format.upper()}."
                    )
                for warning in loaded.warnings:
                    st.warning(warning)
                st.rerun()
            except Exception as exc:
                st.error(str(exc))
        if st.session_state.imported_profiles:
            st.caption(f"{len(st.session_state.imported_profiles)} imported profile(s) active in this session.")
            if st.button("Remove imported profiles", use_container_width=True):
                st.session_state.imported_profiles = []
                st.session_state.import_notices = []
                st.rerun()

    st.divider()
    st.caption(f"Local validator {APP_VERSION}")

validation_tab, inspector_tab, profile_tab, valueset_tab, history_tab, help_tab = st.tabs(
    ["Validate", "Message Inspector", "Profile Viewer", "Value Sets", "History & Compare", "Help"]
)

with validation_tab:
    control_columns = st.columns([2.4, 1, 1])
    uploaded_message = control_columns[0].file_uploader(
        "Upload ER7/HL7 text",
        type=["hl7", "er7", "txt", "msg", "dat"],
        key="message_uploader",
        help="The parser also accepts MLLP framing and FHS/BHS batch envelopes.",
    )
    _decode_uploaded_message(uploaded_message)

    sample_disabled = selected_profile_id == AUTO_PROFILE
    if control_columns[1].button(
        "Load profile sample",
        disabled=sample_disabled,
        use_container_width=True,
        help="Samples are synthetic and contain no real patient data.",
    ):
        st.session_state.message_editor = sample_message(profiles_by_id[selected_profile_id]).replace("\r", "\n")
        st.session_state.message_source_name = f"synthetic sample: {selected_profile_id}"
        st.session_state.uploaded_digest = ""
        st.rerun()
    if control_columns[2].button("Clear editor", use_container_width=True):
        st.session_state.message_editor = ""
        st.session_state.message_source_name = "pasted message"
        st.session_state.uploaded_digest = ""
        st.session_state.last_results = []
        st.session_state.last_messages = []
        st.session_state.last_detections = []
        st.session_state.last_unmatched = []
        st.rerun()

    message_text = st.text_area(
        "HL7 ER7 message",
        key="message_editor",
        height=330,
        placeholder="MSH|^~\\&|...",
        help="Paste one message or multiple MSH-delimited messages. Segment terminators may be CR, LF, or CRLF.",
    )
    validate_columns = st.columns([1.2, 4])
    if validate_columns[0].button(
        "Validate message",
        type="primary",
        use_container_width=True,
        disabled=not message_text.strip(),
    ):
        _run_validation(message_text, selected_profile_id, profiles)
        st.rerun()
    validate_columns[1].caption(
        "Context-free validation checks the supplied message against technical profile constraints; it does not execute a directed test case."
    )
    _render_validation_results()

with inspector_tab:
    _render_message_inspector()

with profile_tab:
    default_profile = selected_profile_id if selected_profile_id != AUTO_PROFILE else None
    _render_profile_viewer(profiles, default_profile)

with valueset_tab:
    default_profile = selected_profile_id if selected_profile_id != AUTO_PROFILE else None
    _render_value_sets(profiles, default_profile)

with history_tab:
    _render_history()

with help_tab:
    _render_help(profiles)

st.markdown(
    f"<div class='lab-footer'>HL7 v2 Laboratory Validator {APP_VERSION} · Clean-room local implementation · No external service calls are made by the application.</div>",
    unsafe_allow_html=True,
)
