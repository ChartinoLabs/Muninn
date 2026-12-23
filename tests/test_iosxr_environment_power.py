"""Power supply rows in IOS-XR 'admin show environment power'."""

from pathlib import Path

import pytest

from muninn import Muninn, ParseError

COMMAND = "admin show environment power"
OUTPUT = (
    Path(__file__).parent
    / "parsers/cisco_iosxr/admin_show_environment_power/001_basic/input.txt"
).read_text()


def test_unreadable_supply_is_an_error() -> None:
    """A supply row in another form isn't skipped."""
    assert "54.0/54.0" in OUTPUT
    with pytest.raises(ParseError, match="Unreadable power supply: 0/PM0"):
        Muninn().parse("iosxr", COMMAND, OUTPUT.replace("54.0/54.0", "54.0", 1))
