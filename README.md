# HL7 v2 Laboratory Validator — local Streamlit app

A local, independent Streamlit recreation of the **context-free laboratory
HL7 v2 validator workflow** associated with the legacy NIST Laboratory Test
Suite. It supports the eDOS, LOI, LRI, and ELR profile families, provides a
profile/value-set browser, and exports detailed validation reports without
sending message data to an external service. Created using chatGPT.

> **Scope:** This is a clean-room compatibility implementation, not a
> byte-for-byte copy of the retired NIST runtime and not a certification
> decision. The registered profile IDs/OIDs and principal computable
> constraints are included. Official NIST/IGAMT XML profiles can be imported
> to refine or extend the local model.

## Included functions

### Context-free validation

- Paste or upload ER7/HL7 text.
- Parse CR, LF, or CRLF segment terminators.
- Remove MLLP framing (`VT ... FS CR`).
- Parse multiple `MSH` messages and FHS/BHS/BTS/FTS file or batch envelopes.
- Select a profile manually or auto-detect it from `MSH-21`, message type,
  structure, and version.
- Validate message metadata, segment usage/cardinality, field
  usage/cardinality, fixed values, lengths, datatype syntax, escape sequences,
  and locally available value-set bindings.
- Apply laboratory-specific checks for GU/NG identifiers, PRU/PRN and RU/RN
  uniqueness, ORC/OBR consistency, specimens, OBX datatype alignment, eDOS
  master-file groups, acknowledgments, and legacy ELR recommendations.
- Filter findings by severity/category and inspect the exact segment and field
  location.
- Control validation layers and report limits from the sidebar.

### Inspection and export

- Segment map, field grid, delimiter display, and repetition/component/
  subcomponent decomposition.
- Profile metadata, segment definitions, field constraints, and conformance
  statements.
- Value-set search and JSON export.
- In-session validation history, restore, and finding-to-finding comparison.
- JSON, CSV, XML, HTML, and plain-text reports.
- Normalized ER7 export, generated application ACK, per-message ZIP, and batch
  ZIP bundles.
- Native JSON/YAML profile import and best-effort namespace-insensitive import
  of common NIST/IGAMT XML export shapes.

## Included registered profile catalog

| Family | Profile ID | Registered OID | Message type |
|---|---|---:|---|
| eDOS | `eDOS_GU_Profile` | `2.16.840.1.113883.9.70` | `MFN^M16^MFN_M16` |
| eDOS | `eDOS_NG_Profile` | `2.16.840.1.113883.9.71` | `MFN^M16^MFN_M16` |
| eDOS | `eDOS_GU_Response_Profile` | `2.16.840.1.113883.9.75` | `MFK^M16^MFK_M16` |
| eDOS | `eDOS_NG_Response_Profile` | `2.16.840.1.113883.9.76` | `MFK^M16^MFK_M16` |
| LOI | `LOI_GU_PRU_Profile` | `2.16.840.1.113883.9.85` | `OML^O21^OML_O21` |
| LOI | `LOI_GU_PRN_Profile` | `2.16.840.1.113883.9.86` | `OML^O21^OML_O21` |
| LOI | `LOI_NG_PRU_Profile` | `2.16.840.1.113883.9.87` | `OML^O21^OML_O21` |
| LOI | `LOI_NG_PRN_Profile` | `2.16.840.1.113883.9.88` | `OML^O21^OML_O21` |
| LOI | `LOI_GU_Response_Profile` | `2.16.840.1.113883.9.92` | `ORL^O22^ORL_O22` |
| LOI | `LOI_NG_Response_Profile` | `2.16.840.1.113883.9.93` | `ORL^O22^ORL_O22` |
| LRI | `LRI_GU_RU_Profile` | `2.16.840.1.113883.9.17` | `ORU^R01^ORU_R01` |
| LRI | `LRI_GU_RN_Profile` | `2.16.840.1.113883.9.18` | `ORU^R01^ORU_R01` |
| LRI | `LRI_NG_RU_Profile` | `2.16.840.1.113883.9.19` | `ORU^R01^ORU_R01` |
| LRI | `LRI_NG_RN_Profile` | `2.16.840.1.113883.9.20` | `ORU^R01^ORU_R01` |
| LRI | `LRI_NG_Acknowledgement_Profile` | `2.16.840.1.113883.9.27` | `ACK^R01^ACK` |
| LRI | `LRI_GU_Acknowledgement_Profile` | `2.16.840.1.113883.9.28` | `ACK^R01^ACK` |
| ELR | `PHLabReportSender` | `2.16.840.1.113883.9.10` | `ORU^R01^ORU_R01` |
| ELR | `PHLabReportReceiver` | `2.16.840.1.113883.9.11` | `ORU^R01^ORU_R01` |

Each profile has a synthetic, non-production sample in `samples/` and through
**Load profile sample** in the app.

## Run locally

Python 3.10 or newer is recommended.

### macOS/Linux

```bash
cd nist_hl7_validator_streamlit
python3 -m venv .venv
. .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
python -m streamlit run app.py --server.address=127.0.0.1
```

Or, after installing dependencies:

```bash
./run.sh
```

### Windows PowerShell

```powershell
cd nist_hl7_validator_streamlit
py -m venv .venv
.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
python -m streamlit run app.py --server.address=127.0.0.1
```

`run.bat` is also included.

The terminal prints the local browser address, normally
`http://127.0.0.1:8501`.

## Docker

```bash
docker build -t local-hl7-lab-validator .
docker run --rm -p 127.0.0.1:8501:8501 local-hl7-lab-validator
```

Open `http://127.0.0.1:8501`.

## Tests

```bash
python -m pip install -r requirements-dev.txt
pytest -q
```

The test suite covers delimiter parsing, MLLP/batches, all 18 profile samples,
auto-detection, validation errors and locations, GU identifiers, custom
profile import, datatype helpers, report formats, generated ACKs, ZIP bundles,
and a Streamlit startup smoke test.

## Custom profiles

Use **Import custom profile** in the sidebar. Accepted formats:

- Native JSON or YAML matching the dataclasses exposed in
  `hl7validator/model.py`.
- Namespace-qualified XML with common NIST/IGAMT elements such as
  `ConformanceProfile`, `HL7v2xStaticDef`, `Segment`, `Field`, `ValueSet`, and
  `ConformanceStatement`.

Historical XML export schemas vary. The importer extracts executable
segment/field constraints when present and retains untranslatable narrative
predicates as non-executable statements. Import warnings are shown rather than
silently inventing constraints.

A minimal native profile:

```json
{
  "id": "CUSTOM_ACK",
  "name": "Custom ACK",
  "group": "Imported",
  "version": "2.5.1",
  "message_code": "ACK",
  "trigger_event": "R01",
  "message_structure": "ACK",
  "segment_rules": [
    {
      "name": "MSH",
      "usage": "R",
      "min_occurs": 1,
      "max_occurs": 1,
      "fields": [
        {
          "field": 10,
          "name": "Message Control ID",
          "usage": "R",
          "datatype": "ST"
        }
      ]
    }
  ]
}
```

## Privacy and deployment

- The app has no database and makes no external application calls.
- Message text, imported profiles, results, and history remain in Streamlit
  session memory unless downloaded.
- Exported reports include the normalized message by default; clear the
  checkbox before sharing a report that should exclude message content.
- `.streamlit/config.toml` binds the default local run to `127.0.0.1`.
- Do not change the server address to `0.0.0.0` for messages containing PHI
  without authentication, TLS, network controls, and an appropriate security
  review.

## Known limits

- The bundled constraints are a clean-room profile model, not the original
  NIST XML bytes. Edge-case findings can differ from the legacy service.
- The application performs context-free validation only; it does not recreate
  directed context-based test cases, transport transactions, or certification
  program decisions.
- Complete external terminology releases are not bundled. Local value-set
  checks cover the included subsets and imported value sets.
- Imported XML predicates that cannot be translated deterministically are
  displayed but not executed.
- Generated ACKs are convenient local test artifacts, not a replacement for an
  application's acknowledgment policy.

## Project layout

```text
app.py                         Streamlit interface
hl7validator/model.py          typed profile/message/result model
hl7validator/parser.py         ER7, MLLP, and batch parser
hl7validator/datatypes.py      datatype and lexical checks
hl7validator/profiles.py       18 built-in laboratory profiles
hl7validator/validator.py      validation engine and lab assertions
hl7validator/profile_loader.py JSON/YAML/XML profile importer
hl7validator/reports.py        report and ACK generation
hl7validator/inspector.py      tabular inspection/comparison helpers
hl7validator/samples.py        synthetic sample generator
profiles/catalog_manifest.json machine-readable profile catalog
samples/                       one sample per built-in profile
tests/                         automated test suite
```
