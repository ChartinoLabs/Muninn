"""Down and backup pseudowires in IOS-XR 'show l2vpn xconnect detail'."""

import re
from pathlib import Path

import pytest

from muninn import Muninn, ParseError

FIXTURES = Path(__file__).parent / "parsers/cisco_iosxr/show_l2vpn_xconnect_detail"
COMMAND = "show l2vpn xconnect detail"


def _down_output() -> str:
    """Edit a capture so its AC and pseudowire are down.

    The state lines are worded as in 'show l2vpn bridge-domain detail' captures.
    """
    output = (FIXTURES / "003_vccv_types/input.txt").read_text()
    for old, new in (
        ("XC PW300, state is up", "XC PW300, state is down"),
        ("0.301, state is up", "0.301, state is down (Segment-down)"),
        (
            "state is up ( established )",
            "state is down ( local ready ) (Transport LSP Down)",
        ),
        ("24006  ", "unknown"),
        ("GigabitEthernet0/0/0/0.302", "unknown".ljust(26)),
    ):
        assert old in output
        output = output.replace(old, new)
    output, count = re.subn(
        r"(?m)^( +(?:MTU|Control word|PW type) +\S+ +)(?:1504|disabled|Ethernet) *$",
        r"\1unknown",
        output,
    )
    assert count == 3
    return output


def test_down_pseudowire() -> None:
    """A down pseudowire keeps its reason and leaves out unknown values."""
    xconnect = Muninn().parse("iosxr", COMMAND, _down_output())["groups"]["LAB"][
        "PW300"
    ]
    assert xconnect["state"] == "down"
    ac, pw = xconnect["segment_1"], xconnect["segment_2"]
    assert (ac["state"], ac["state_reason"]) == ("down", "Segment-down")
    assert (pw["neighbor"], pw["pw_id"]) == ("10.255.0.2", 300)
    assert (pw["state"], pw["state_detail"]) == ("down", "local ready")
    assert pw["state_reason"] == "Transport LSP Down"
    assert pw["local"]["label"] == 24007
    assert not {"label", "interface", "mtu", "control_word", "pw_type"} & set(
        pw["remote"]
    )


def test_second_backup_is_an_error() -> None:
    """A second backup doesn't replace the first."""
    output = (FIXTURES / "005_pw_class_and_backup/input.txt").read_text()
    start = output.index("Backup PW:")
    end = output.index("Group polis")
    with pytest.raises(ParseError, match="not attributable"):
        Muninn().parse("iosxr", COMMAND, output[:end] + output[start:])
