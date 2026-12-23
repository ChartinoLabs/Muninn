"""Down and backup pseudowires in IOS-XR 'show l2vpn xconnect detail'."""

from pathlib import Path

import pytest

from muninn import Muninn, ParseError

FIXTURES = Path(__file__).parent / "parsers/cisco_iosxr/show_l2vpn_xconnect_detail"
COMMAND = "show l2vpn xconnect detail"


def test_reason_after_pseudowire_state() -> None:
    """The reason is worded as in 'show l2vpn bridge-domain detail' captures."""
    output = (FIXTURES / "007_no_remote_end/input.txt").read_text()
    state = "state is down ( local ready )"
    assert state in output
    output = output.replace(state, f"{state} (Transport LSP Down)")
    groups = Muninn().parse("iosxr", COMMAND, output)["groups"]
    pw = groups["LAB"]["PW300"]["segment_2"]
    assert pw["state_detail"] == "local ready"
    assert pw["state_reason"] == "Transport LSP Down"


def test_second_backup_is_an_error() -> None:
    """A second backup doesn't replace the first."""
    output = (FIXTURES / "005_pw_class_and_backup/input.txt").read_text()
    start = output.index("Backup PW:")
    end = output.index("Group polis")
    with pytest.raises(ParseError, match="not attributable"):
        Muninn().parse("iosxr", COMMAND, output[:end] + output[start:])
