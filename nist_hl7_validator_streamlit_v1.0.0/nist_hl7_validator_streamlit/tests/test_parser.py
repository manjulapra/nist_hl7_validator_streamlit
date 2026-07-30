from __future__ import annotations

import pytest

from hl7validator.parser import HL7ParseError, parse_er7, parse_er7_messages


BASIC = "MSH|^~\\&|A|B|C|D|20260727120000-0400||ACK^R01^ACK|1|T|2.5.1\rMSA|AA|ORIGINAL\r"


def test_parse_basic_message() -> None:
    message = parse_er7(BASIC)
    assert message.message_code == "ACK"
    assert message.trigger_event == "R01"
    assert message.message_structure == "ACK"
    assert message.version == "2.5.1"
    assert message.control_id == "1"
    assert message.segment("MSA").get(1) == "AA"


def test_mllp_and_lf_are_tolerated() -> None:
    framed = "\x0b" + BASIC.replace("\r", "\n") + "\x1c\r"
    message = parse_er7(framed)
    assert message.control_id == "1"
    assert any("MLLP" in notice for notice in message.parse_notices)


def test_batch_envelope_and_multiple_messages() -> None:
    second = BASIC.replace("|1|T|", "|2|T|")
    data = "FHS|^~\\&|FILE\rBHS|^~\\&|BATCH\r" + BASIC + second + "BTS|2\rFTS|1\r"
    messages = parse_er7_messages(data)
    assert [message.control_id for message in messages] == ["1", "2"]
    assert all(message.envelope_segments for message in messages)


def test_custom_delimiters() -> None:
    data = "MSH*$%!?*A*B*C*D*20260727120000-0400**ACK$R01$ACK*3*T*2.5.1\rMSA*AA*ORIGINAL\r"
    message = parse_er7(data)
    assert message.delimiters.field == "*"
    assert message.delimiters.component == "$"
    assert message.message_structure == "ACK"


def test_invalid_delimiters_raise() -> None:
    with pytest.raises(HL7ParseError):
        parse_er7("MSH|^|\\&|A\r")


def test_parse_er7_rejects_multi_message_input() -> None:
    with pytest.raises(HL7ParseError, match="Expected one"):
        parse_er7(BASIC + BASIC)
