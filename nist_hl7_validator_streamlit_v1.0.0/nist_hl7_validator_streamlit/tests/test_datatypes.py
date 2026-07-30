from __future__ import annotations

from hl7validator.datatypes import is_loinc, is_oid, validate_dtm, validate_escape_sequences
from hl7validator.model import Delimiters


def test_oid_and_loinc_checks() -> None:
    assert is_oid("2.16.840.1.113883.9.19")
    assert not is_oid("3.1.2")
    assert is_loinc("718-7")
    assert not is_loinc("718-8")


def test_timezone_requirement() -> None:
    assert validate_dtm("20260727120000-0400", require_timezone=True) == []
    assert validate_dtm("20260727120000", require_timezone=True)


def test_escape_validation() -> None:
    delimiters = Delimiters()
    assert validate_escape_sequences("A\\F\\B", delimiters) == []
    assert validate_escape_sequences("A\\BAD\\B", delimiters)
